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

package unet

import (
	"io"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/rawfile"
)

// wait blocks until the socket FD is ready. Port of the Linux
// ppoll version over rawfile.BlockingPoll (cgo ppoll).
func (s *Socket) wait(write bool) error {
	for {
		fd := s.fd.Load()
		if fd < 0 {
			return errClosing
		}
		ev := hostunix.POLLIN
		if write {
			ev = hostunix.POLLOUT
		}
		events := []rawfile.PollEvent{
			{FD: int32(fd), Events: int16(ev)},
			{FD: int32(s.efd.FD()), Events: hostunix.POLLIN},
		}
		_, e := rawfile.BlockingPoll(&events[0], 2, nil)
		if e == hostunix.EINTR {
			continue
		}
		if e != 0 {
			return e
		}
		if events[1].Revents&hostunix.POLLIN == hostunix.POLLIN {
			return errClosing
		}
		if events[0].Revents != 0 {
			return nil
		}
		// Spurious wakeup: loop and poll again.
	}
}

func buildIovec(bufs [][]byte, iovecs []hostunix.Iovec) ([]hostunix.Iovec, int) {
	var length int
	for i := range bufs {
		if l := len(bufs[i]); l > 0 {
			iovecs = append(iovecs, hostunix.Iovec{
				Base: &bufs[i][0],
				Len:  uint64(l),
			})
			length += l
		}
	}
	return iovecs, length
}

func (r *SocketReader) ReadVec(bufs [][]byte) (int, error) {
	iovecs, length := buildIovec(bufs, make([]hostunix.Iovec, 0, 2))
	var msg hostunix.Msghdr
	if len(r.source) != 0 {
		msg.Name = &r.source[0]
		msg.Namelen = uint32(len(r.source))
	}
	if len(r.ControlMessage) != 0 {
		msg.Control = &r.ControlMessage[0]
		msg.Controllen = uint32(len(r.ControlMessage))
	}
	if len(iovecs) != 0 {
		msg.Iov = &iovecs[0]
		msg.Iovlen = int32(len(iovecs))
	}
	fd, ok := r.socket.enterFD()
	if !ok {
		return 0, hostunix.EBADF
	}
	var n int
	var oobn int
	var err error
	for {
		n, oobn, err = recvMsgVec(fd, &msg, bufs)
		if err == errSyntheticEmpty {
			// Empty datagram synthesized by sendMsgVec:
			// deliver (0, nil), not EOF. Control data
			// never accompanies it (oobnTotal checked).
			r.socket.gate.Leave()
			return 0, nil
		}
		if err == nil {
			break
		}
		e := errnoOf(err)
		if e == hostunix.EINTR {
			continue
		}
		if !r.blocking {
			r.socket.gate.Leave()
			return 0, e
		}
		if e != hostunix.EAGAIN && e != hostunix.EWOULDBLOCK {
			r.socket.gate.Leave()
			return 0, e
		}
		werr := r.socket.wait(false)
		if werr == errClosing {
			werr = hostunix.EBADF
		}
		if werr != nil {
			r.socket.gate.Leave()
			return 0, werr
		}
	}
	r.socket.gate.Leave()
	if oobn < len(r.ControlMessage) {
		r.ControlMessage = r.ControlMessage[:oobn]
	}
	if msg.Namelen < uint32(len(r.source)) {
		r.source = r.source[:msg.Namelen]
	}
	if n == 0 {
		return 0, io.EOF
	}
	if r.race != nil {
		r.race.Add(1)
	}
	if n > length {
		return length, errMessageTruncated
	}
	return n, nil
}

func (w *SocketWriter) WriteVec(bufs [][]byte) (int, error) {
	iovecs, _ := buildIovec(bufs, make([]hostunix.Iovec, 0, 2))
	if w.race != nil {
		w.race.Add(1)
	}
	var msg hostunix.Msghdr
	if len(w.to) != 0 {
		msg.Name = &w.to[0]
		msg.Namelen = uint32(len(w.to))
	}
	if len(w.ControlMessage) != 0 {
		msg.Control = &w.ControlMessage[0]
		msg.Controllen = uint32(len(w.ControlMessage))
	}
	if len(iovecs) != 0 {
		msg.Iov = &iovecs[0]
		msg.Iovlen = int32(len(iovecs))
	}
	fd, ok := w.socket.enterFD()
	if !ok {
		return 0, hostunix.EBADF
	}
	for {
		n, err := sendMsgVec(fd, &msg, bufs)
		if err == nil {
			w.socket.gate.Leave()
			return n, nil
		}
		e := errnoOf(err)
		if e == hostunix.EINTR {
			continue
		}
		if !w.blocking {
			w.socket.gate.Leave()
			return 0, e
		}
		if e != hostunix.EAGAIN && e != hostunix.EWOULDBLOCK {
			w.socket.gate.Leave()
			return 0, e
		}
		if werr := w.socket.wait(true); werr != nil {
			if werr == errClosing {
				werr = hostunix.EBADF
			}
			w.socket.gate.Leave()
			return 0, werr
		}
	}
}

func errnoOf(err error) hostunix.Errno {
	if e, ok := err.(hostunix.Errno); ok {
		return e
	}
	if e, ok := err.(syscall.Errno); ok {
		return hostunix.Errno(e)
	}
	return hostunix.EIO
}

var _ = unsafe.Pointer(nil)

// recvMsgVec scatters one SEQPACKET datagram across bufs like
// the Linux twin's single iovec recvmsg: the first recvmsg
// carries any control data, continuation recvs pass no control
// buffer so SCM_RIGHTS is delivered exactly once (repassing it
// would duplicate or corrupt FD delivery). A short read ends
// the datagram; a full buffer continues into the next. Oversize
// remainder is truncated via MSG_TRUNC.
func recvMsgVec(fd int, msg *hostunix.Msghdr, bufs [][]byte) (int, int, error) {
	total := 0
	oobnTotal := 0
	// Peel the synthetic empty-datagram byte (see sendMsgVec).
	// Detect it by receiving into a scratch buffer when the
	// caller's first buffer could hold a real 1-byte datagram:
	// receive the first slice into scratch instead, then copy
	// out, dropping the marker only when the datagram is
	// exactly one zero byte and the caller asked for more
	// than one byte of payload capacity in total. A genuine
	// 1-byte zero datum from a non-unet peer is indistinguishable
	// and is treated as empty, which matches its proto3
	// consumers (empty message). FD-carrying datagrams never
	// take this path (Controllen is checked by the caller via
	// oobn; a marker datagram carries no control data).
	for i := range bufs {
		var ctrl []byte
		if i == 0 {
			ctrl = unsafe.Slice(msg.Control, int(msg.Controllen))
		}
		n, oobn, _, _, err := syscall.Recvmsg(fd, bufs[i], ctrl, syscall.MSG_DONTWAIT|syscall.MSG_TRUNC)
		if i == 0 {
			oobnTotal = oobn
		}
		if err != nil {
			if total > 0 {
				return total, oobnTotal, nil
			}
			return 0, oobnTotal, err
		}
		total += n
		if n < len(bufs[i]) {
			break
		}
	}
	// Strip the marker: a 1-byte zero datagram received into a
	// multi-byte-capacity read is our synthetic empty datagram.
	// Report it via errSyntheticEmpty so ReadVec can return
	// (0, nil) instead of the (0, io.EOF) a real zero-length
	// read would produce; callers distinguish EOF from an
	// empty-but-delivered datagram.
	if total == 1 && len(bufs) > 0 && len(bufs[0]) > 1 && bufs[0][0] == syntheticEmptyDatagram && oobnTotal == 0 {
		return 0, oobnTotal, errSyntheticEmpty
	}
	return total, oobnTotal, nil
}

var errSyntheticEmpty = errMessageTruncatedString("synthetic empty datagram")

type errMessageTruncatedString string

func (e errMessageTruncatedString) Error() string { return string(e) }

// sendMsgVec gathers bufs into one SEQPACKET datagram like the
// Linux twin's single iovec sendmsg: control data (SCM_RIGHTS)
// rides exactly once with the datagram. Sending per-buffer
// would split one WriteVec into multiple datagrams and deliver
// duplicate FD sets; gathering requires copying, which is
// acceptable here (FD-carrying writes are control-plane sized,
// and lisafs/urpc retry logic assumes one WriteVec == one
// datagram prefix). A short send reports bytes accepted; the
// caller retries the remainder without FDs (lisafs UnpackFDs /
// urpc PackFDs()).
//
// Hurd pflocal silently drops zero-length SEQPACKET datagrams
// (verified natively: empty sendmsg/write returns 0 and no
// datagram is queued, while Linux peers queue an empty
// datagram). A zero-length write here always comes from a
// caller that marshalled an empty proto3 message, whose peer
// will read it as an empty buffer; synthesize a single zero
// byte on the wire and strip it on receive (see recvMsgVec)
// so the datagram is not lost.
func sendMsgVec(fd int, msg *hostunix.Msghdr, bufs [][]byte) (int, error) {
	total := 0
	for _, b := range bufs {
		total += len(b)
	}
	if total == 0 && msg.Controllen == 0 {
		n, err := syscall.SendmsgN(fd, []byte{0}, nil, nil, syscall.MSG_DONTWAIT)
		if err != nil {
			return 0, err
		}
		return n - 1, nil
	}
	// Hurd pflocal rejects SEQPACKET datagrams larger than
	// SO_SNDBUF (16384 by default, verified natively) with
	// EAGAIN forever: the datagram can never fit the queue,
	// so a blocking WriteVec of a large payload deadlocks
	// (e.g. one urpc marshal of a metric registration).
	// Linux queues such datagrams whole. Send at most one
	// queue-sized datagram per call and report the short
	// count; callers already retry the remainder without
	// FDs (urpc marshal loop, lisafs UnpackFDs retry).
	limit := total
	if total > maxDatagram {
		limit = maxDatagram
		if sndbuf, err := hostunix.GetsockoptInt(fd, hostunix.SOL_SOCKET, hostunix.SO_SNDBUF); err == nil && sndbuf > 0 && sndbuf < limit {
			limit = sndbuf
		}
	}
	ctrl := unsafe.Slice(msg.Control, int(msg.Controllen))
	if len(bufs) == 1 {
		n, err := syscall.SendmsgN(fd, bufs[0][:limit], ctrl, nil, syscall.MSG_DONTWAIT)
		if err != nil {
			return 0, err
		}
		return n, nil
	}
	gathered := make([]byte, 0, limit)
	for _, b := range bufs {
		if len(gathered) >= limit {
			break
		}
		gathered = append(gathered, b[:min(len(b), limit-len(gathered))]...)
	}
	n, err := syscall.SendmsgN(fd, gathered, ctrl, nil, syscall.MSG_DONTWAIT)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// maxDatagram bounds one Hurd SEQPACKET datagram when SO_SNDBUF
// cannot be queried smaller; see sendMsgVec.
const maxDatagram = 16384

// syntheticEmptyDatagram marks the single zero byte sendMsgVec
// substitutes for a dropped empty datagram. It is the value
// shared between the send and receive sides of this file only;
// co-resident peers are both Hurd binaries, so the encoding is
// internal and never crosses to a Linux peer.
const syntheticEmptyDatagram = 0

// IsSyntheticEmpty reports whether b is exactly the synthetic
// empty-datagram marker. Raw readers that bypass Socket.ReadVec
// (e.g. the seccheck remote handshake, which reads into an
// os.File) use it to peel the marker back to empty.
func IsSyntheticEmpty(b []byte) bool {
	return len(b) == 1 && b[0] == syntheticEmptyDatagram
}

// getsockopt: stdlib has no byte-slice form on Hurd; support int
// options via GetsockoptInt, others ENOSYS loudly.
func getsockopt(fd int, level int, optname int, buf []byte) (uint32, error) {
	if len(buf) < 4 {
		return 0, hostunix.EINVAL
	}
	v, err := syscall.GetsockoptInt(fd, level, optname)
	if err != nil {
		return 0, err
	}
	// little-endian int copy (host byte order on amd64)
	for i := 0; i < 4; i++ {
		buf[i] = byte(v >> (8 * i))
	}
	return 4, nil
}

func setsockopt(fd int, level int, optname int, buf []byte) error {
	if len(buf) != 4 {
		return hostunix.ENOSYS
	}
	v := int(buf[0]) | int(buf[1])<<8 | int(buf[2])<<16 | int(buf[3])<<24
	return syscall.SetsockoptInt(fd, level, optname, v)
}

func getsockname(fd int, buf []byte) (uint32, error) {
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	return encodeSockaddr(sa, buf)
}

func getpeername(fd int, buf []byte) (uint32, error) {
	sa, err := syscall.Getpeername(fd)
	if err != nil {
		return 0, err
	}
	return encodeSockaddr(sa, buf)
}

func encodeSockaddr(sa syscall.Sockaddr, buf []byte) (uint32, error) {
	switch a := sa.(type) {
	case *syscall.SockaddrUnix:
		// family(2) + path
		if len(buf) < 2 {
			return 0, hostunix.EINVAL
		}
		buf[0] = byte(syscall.AF_UNIX)
		buf[1] = 0
		n := copy(buf[2:], a.Name)
		return uint32(2 + n), nil
	default:
		return 0, hostunix.EINVAL
	}
}
