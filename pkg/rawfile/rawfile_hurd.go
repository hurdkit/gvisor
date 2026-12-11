// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hurd

// Package rawfile for Hurd: same API as the Linux implementation,
// backed by the standard syscall package (libc wrappers) instead
// of raw SYS_* traps, which do not exist on Hurd.
//
// Differences from Linux (see stuff/runsc_plan.md §4.1):
//   - sendmmsg/recvmmsg are link stubs in Hurd glibc, so the
//     multi-message operations loop singular sendmsg/recvmsg.
//   - BlockingPoll uses poll() via a cgo helper (std syscall has
//     no exported Poll/PPoll on Hurd); the stdlib call path still
//     releases the P, so the Linux yield-asm fast path is unneeded.
//   - GetMTU uses SIOCGIFMTU via std Ioctl (spike U5 passed).
package rawfile

/*
#define _GNU_SOURCE 1
#include <poll.h>
#include <errno.h>
#include <stdlib.h>
#include <time.h>

// ppoll wrapper: stdlib syscall (Hurd) exports no Poll/PPoll.
static int rawfile_ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout, int *err_out) {
	int r = ppoll(fds, nfds, timeout, NULL);
	if (r < 0) *err_out = errno;
	return r;
}
*/
import "C"

import (
	"syscall"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// SizeofIovec is the size of a hostunix.Iovec in bytes.
const SizeofIovec = unsafe.Sizeof(hostunix.Iovec{})

// MaxIovs is UIO_MAXIOV, the maximum number of iovecs that may be passed to a
// host system call in a single array.
const MaxIovs = 1024

// IovecFromBytes returns a hostunix.Iovec representing bs.
//
// Preconditions: len(bs) > 0.
func IovecFromBytes(bs []byte) hostunix.Iovec {
	iov := hostunix.Iovec{
		Base: &bs[0],
	}
	iov.SetLen(len(bs))
	return iov
}

func bytesFromIovec(iov hostunix.Iovec) []byte {
	ptr := unsafe.Pointer(iov.Base)
	return unsafe.Slice((*byte)(ptr), int(iov.Len))
}

// AppendIovecFromBytes returns append(iovs, IovecFromBytes(bs)). If len(bs) ==
// 0, AppendIovecFromBytes returns iovs without modification. If len(iovs) >=
// max, AppendIovecFromBytes replaces the final iovec in iovs with one that
// also includes the contents of bs. Note that this implies that
// AppendIovecFromBytes is only usable when the returned iovec slice is used as
// the source of a write.
func AppendIovecFromBytes(iovs []hostunix.Iovec, bs []byte, max int) []hostunix.Iovec {
	if len(bs) == 0 {
		return iovs
	}
	if len(iovs) < max {
		return append(iovs, IovecFromBytes(bs))
	}
	iovs[len(iovs)-1] = IovecFromBytes(append(bytesFromIovec(iovs[len(iovs)-1]), bs...))
	return iovs
}

// MMsgHdr represents the mmsg_hdr structure. On Hurd it is only a
// message container: sendmmsg/recvmmsg do not exist, so operations
// loop over Msg with singular sendmsg/recvmsg.
type MMsgHdr struct {
	Msg hostunix.Msghdr
	Len uint32
	_   [4]byte
}

// SizeofMMsgHdr is the size of a MMsgHdr in bytes.
const SizeofMMsgHdr = unsafe.Sizeof(MMsgHdr{})

// GetMTU determines the MTU of a network interface device.
func GetMTU(name string) (uint32, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)

	var ifreq struct {
		name [16]byte
		mtu  int32
		_    [20]byte
	}
	copy(ifreq.name[:], name)
	if err := syscall.Ioctl(fd, syscall.SIOCGIFMTU, uintptr(unsafe.Pointer(&ifreq))); err != nil {
		return 0, err
	}
	return uint32(ifreq.mtu), nil
}

func errnoOf(err error) hostunix.Errno {
	if err == nil {
		return 0
	}
	if e, ok := err.(syscall.Errno); ok {
		return hostunix.Errno(e)
	}
	return hostunix.EIO
}

// NonBlockingWrite writes the given buffer to a file descriptor. It fails if
// partial data is written.
func NonBlockingWrite(fd int, buf []byte) hostunix.Errno {
	_, err := syscall.Write(fd, buf)
	if err != nil {
		return errnoOf(err)
	}
	return 0
}

// NonBlockingWriteIovec writes iovec to a file descriptor. It fails if
// partial data is written.
func NonBlockingWriteIovec(fd int, iovec []hostunix.Iovec) hostunix.Errno {
	for i := range iovec {
		b := bytesFromIovec(iovec[i])
		n, err := syscall.Write(fd, b)
		if err != nil {
			return errnoOf(err)
		}
		if n < len(b) {
			return hostunix.EIO
		}
	}
	return 0
}

// NonBlockingSendMMsg sends multiple messages on a socket, one
// sendmsg per message (no sendmmsg on Hurd). Each message's iovecs
// are gathered into a single datagram, matching sendmmsg semantics:
// a multi-iovec message must not be split into one datagram per
// iovec. Messages larger than the Hurd SEQPACKET send buffer are
// rejected by pflocal with EAGAIN rather than queued whole, so this
// intentionally reports the error after any prior messages instead
// of truncating the datagram.
func NonBlockingSendMMsg(fd int, msgHdrs []MMsgHdr) (int, hostunix.Errno) {
	sent := 0
	for i := range msgHdrs {
		h := &msgHdrs[i].Msg
		iovs := unsafe.Slice(h.Iov, int(h.Iovlen))
		ctrl := unsafe.Slice(h.Control, int(h.Controllen))
		var buf []byte
		for _, v := range iovs {
			buf = append(buf, bytesFromIovec(v)...)
		}
		if err := syscall.Sendmsg(fd, buf, ctrl, nil, syscall.MSG_DONTWAIT); err != nil {
			return sent, errnoOf(err)
		}
		sent++
	}
	return sent, 0
}

// PollEvent represents the pollfd structure passed to a poll() system call.
type PollEvent struct {
	FD      int32
	Events  int16
	Revents int16
}

// BlockingPoll polls fds until ready or timeout expires. timeout
// may be nil (block forever). The stdlib/cgo path releases the P.
func BlockingPoll(fds *PollEvent, nfds int, timeout *hostunix.Timespec) (int, hostunix.Errno) {
	if nfds == 0 {
		// poll() with no fds is a sleep; honour timeout via nanosleep.
		if timeout != nil {
			sleepTimespec(timeout)
		}
		return 0, 0
	}
	pfds := unsafe.Slice(fds, nfds)
	cfds := make([]C.struct_pollfd, nfds)
	for i, p := range pfds {
		cfds[i].fd = C.int(p.FD)
		cfds[i].events = C.short(p.Events)
	}
	var ts *C.struct_timespec
	if timeout != nil {
		ts = (*C.struct_timespec)(unsafe.Pointer(timeout))
	}
	var cerr C.int
	n := C.rawfile_ppoll(&cfds[0], C.nfds_t(nfds), ts, &cerr)
	for i := range pfds {
		pfds[i].Revents = int16(cfds[i].revents)
	}
	if n < 0 {
		return int(n), hostunix.Errno(syscall.Errno(int(cerr)))
	}
	return int(n), 0
}

// BlockingRead reads from a file descriptor that is set up as non-blocking.
func BlockingRead(fd int, b []byte) (int, hostunix.Errno) {
	for {
		n, err := syscall.Read(fd, b)
		if err == nil {
			return n, 0
		}
		e := errnoOf(err)
		if e != syscall.EAGAIN {
			return 0, e
		}
		event := PollEvent{FD: int32(fd), Events: 1}
		_, e = BlockingPoll(&event, 1, nil)
		if e != 0 && e != hostunix.EINTR {
			return 0, e
		}
	}
}

// BlockingReadvUntilStopped reads from a file descriptor that is set up as
// non-blocking and stores the data in a list of iovecs buffers.
func BlockingReadvUntilStopped(efd int, fd int, iovecs []hostunix.Iovec) (int, hostunix.Errno) {
	for {
		total := 0
		var lastErr error
		for i := range iovecs {
			b := bytesFromIovec(iovecs[i])
			n, err := syscall.Read(fd, b)
			// n is -1 on error; only positive progress counts.
			if n > 0 {
				total += n
			}
			lastErr = err
			if err != nil || n < len(b) {
				break
			}
		}
		if lastErr == nil {
			return total, 0
		}
		if total > 0 {
			// Bytes already consumed cannot be put back;
			// report the short read like Linux readv.
			return total, 0
		}
		e := errnoOf(lastErr)
		if e != hostunix.EWOULDBLOCK && e != hostunix.EAGAIN {
			return 0, e
		}
		stopped, e := BlockingPollUntilStopped(efd, fd, 1) // POLLIN
		if stopped {
			return -1, e
		}
		if e != 0 && e != hostunix.EINTR {
			return 0, e
		}
	}
}

// BlockingRecvMMsgUntilStopped reads from a file descriptor that is set up as
// non-blocking, one recvmsg per message (no recvmmsg on Hurd). Each
// datagram is received once into a scratch buffer sized to the
// message's total iovec capacity and fanned out across its iovecs:
// looping recvmsg per iovec would consume following datagrams as
// continuations, and receiving into the first iovec alone would
// truncate datagrams larger than it (Hurd keeps the remainder
// queued, unlike Linux recvmmsg truncation). Partial batches are
// returned as-is, matching recvmmsg, instead of discarding messages
// already consumed when a later recv hits EAGAIN.
func BlockingRecvMMsgUntilStopped(efd int, fd int, msgHdrs []MMsgHdr) (int, hostunix.Errno) {
	for {
		got := 0
		var lastErr error
		for i := range msgHdrs {
			h := &msgHdrs[i].Msg
			iovs := unsafe.Slice(h.Iov, int(h.Iovlen))
			total := 0
			for _, v := range iovs {
				total += int(v.Len)
			}
			scratch := make([]byte, total)
			ctrl := unsafe.Slice(h.Control, int(h.Controllen))
			n, _, _, _, err := syscall.Recvmsg(fd, scratch, ctrl, syscall.MSG_DONTWAIT)
			if err == nil {
				rest := scratch[:n]
				for _, v := range iovs {
					next := bytesFromIovec(v)
					copied := copy(next, rest)
					rest = rest[copied:]
					if len(rest) == 0 {
						break
					}
				}
			}
			msgHdrs[i].Len = uint32(n)
			lastErr = err
			if err != nil {
				break
			}
			got++
		}
		if lastErr == nil {
			return got, 0
		}
		if got > 0 {
			return got, 0
		}
		e := errnoOf(lastErr)
		if e != hostunix.EWOULDBLOCK && e != hostunix.EAGAIN {
			return 0, e
		}
		stopped, e := BlockingPollUntilStopped(efd, fd, 1)
		if stopped {
			return -1, e
		}
		if e != 0 && e != hostunix.EINTR {
			return 0, e
		}
	}
}

// BlockingPollUntilStopped polls for events on fd or until a stop is signalled
// on the event fd efd. Returns true if stopped, i.e., efd has event POLLIN.
func BlockingPollUntilStopped(efd int, fd int, events int16) (bool, hostunix.Errno) {
	pevents := [...]PollEvent{
		{FD: int32(efd), Events: 1}, // POLLIN
		{FD: int32(fd), Events: events},
	}
	_, errno := BlockingPoll(&pevents[0], len(pevents), nil)
	const pollin = 0x1
	const pollhup = 0x10
	const pollerr = 0x8
	stopped := pevents[0].Revents&pollin != 0
	if errno != 0 {
		return stopped, errno
	}
	if pevents[1].Revents&pollhup != 0 || pevents[1].Revents&pollerr != 0 {
		errno = hostunix.ECONNRESET
	}
	return stopped, errno
}

func sleepTimespec(ts *hostunix.Timespec) {
	d := time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
	if d > 0 {
		time.Sleep(d)
	}
}
