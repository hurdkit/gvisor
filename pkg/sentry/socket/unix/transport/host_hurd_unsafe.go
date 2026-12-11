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

package transport

import (
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/log"
)

var usingRootCredsLogger = log.BasicRateLimitedLogger(time.Minute)

// maxHostDatagram bounds one Hurd SEQPACKET datagram when
// SO_SNDBUF cannot be queried smaller; see fdWriteVec.
const maxHostDatagram = 16384

// fdReadVec receives from fd to bufs (Hurd twin).
//
// The Linux twin is a single iovec recvmsg; Hurd stdlib is
// single-buffer, so this loops per buffer. Verified natively
// (guest SEQPACKET socketpair probes): Hurd/pflocal streams
// datagram payload across recvs with no MSG_TRUNC discard
// semantics (the remainder stays queued and the MSG_TRUNC /
// MSG_CTRUNC recvflags are never set), delivers control data
// only on the first recv of a datagram, drops rights silently
// with oobn=0 when the control buffer is too small, and a
// peek recvmsg installs and consumes FDs like a real recv
// (unlike Linux, which duplicates them). Consequences baked
// in below:
//
//   - Control rides only the first recv (nil afterwards), and
//     the real oobn is reported so the caller can trim/parse.
//     Re-passing the buffer would be harmless on current
//     pflocal (oobn=0 on continuations) but is one pflocal
//     change away from the duplicate-delivery class fixed
//     in unet; control-once matches the unet twin.
//   - Peek passes no control buffer: rights are returned
//     empty (the caller then reports none) rather than
//     stealing and consuming them. Data still peeks.
//   - A short or zero-length datapath read ends the call:
//     for datagram sockets the remainder stays queued on
//     Hurd (Linux would discard it), so MsgLen equals
//     RecvLen and guest MSG_TRUNC never fires; the next
//     recv returns the rest, closer to stream semantics.
//     No FIONREAD substrate exists on SEQPACKET sockets to
//     learn the true datagram length.
//   - Zero-length bufs (the Truncate() path) still perform
//     exactly one recvmsg into a dummy byte so control data
//     and queue advancement match; stdlib already substitutes
//     a dummy byte for empty p when oob is present and
//     returns n=1, which is clamped to 0 below.
//   - maxlen truncates what is read (buildIovec semantics):
//     reading stops at maxlen and err is the buildIovec
//     truncation error, as on Linux. The intermediate buffer
//     (iovecs > MaxSendRecvMsgIov) is honored by reading into
//     it and copying out, instead of reading bufs directly.
func fdReadVec(fd int, bufs [][]byte, control []byte, peek bool, maxlen int64) (readLen int64, msgLen int64, controlLen uint64, controlTrunc bool, err error) {
	length, _, intermediate, berr := buildIovec(bufs, maxlen, true)
	if berr != nil && len(bufs) == 0 {
		return 0, 0, 0, false, berr
	}
	flags := syscall.MSG_DONTWAIT | syscall.MSG_TRUNC
	if peek {
		flags |= syscall.MSG_PEEK
	}
	recvBufs := bufs
	if intermediate != nil {
		recvBufs = [][]byte{intermediate}
	}
	var total int
	var controlN int
	var lastErr error
	for i, b := range recvBufs {
		// Empty buffers contribute no iovec on Linux; on Hurd
		// skip them except for the zero-buffer Truncate path,
		// which the len(bufs)==0 guard above leaves with no
		// bufs to iterate (handled after the loop).
		if len(b) == 0 && len(recvBufs) > 0 {
			continue
		}
		var ctrl []byte
		if i == 0 && !peek {
			ctrl = control
		}
		n, oobn, rf, _, rerr := syscall.Recvmsg(fd, b, ctrl, flags)
		if i == 0 {
			controlN = oobn
		}
		if rf&syscall.MSG_CTRUNC != 0 {
			controlTrunc = true
		}
		if rerr != nil {
			lastErr = rerr
			break
		}
		total += n
		if n < len(b) {
			break
		}
	}
	if len(recvBufs) == 0 {
		// Zero-buffer recv (Truncate): one dummy-byte recv so
		// control is delivered and the queue advances.
		var ctrl []byte
		if !peek {
			ctrl = control
		}
		_, oobn, rf, _, rerr := syscall.Recvmsg(fd, []byte{}, ctrl, flags)
		controlN = oobn
		if rf&syscall.MSG_CTRUNC != 0 {
			controlTrunc = true
		}
		if rerr != nil {
			return 0, 0, 0, false, errnoOf(rerr)
		}
		total = 0
	}
	if lastErr != nil && total == 0 {
		return 0, 0, 0, false, errnoOf(lastErr)
	}
	if intermediate != nil {
		copyToMulti(bufs, intermediate[:total])
	}
	if peek {
		// Rights were deliberately not requested (see above);
		// report no control so the caller returns none.
		controlN = 0
	}
	cl := uint64(controlN)
	if cl > uint64(len(control)) {
		cl = uint64(len(control))
	}
	// Hurd never reports data truncation (see above), so
	// MsgLen == RecvLen capped at the maxlen-truncated length.
	read := int64(total)
	if read > length {
		read = length
	}
	return read, read, cl, controlTrunc, berr
}

// fdWriteVec sends from bufs to fd (Hurd twin).
//
// Buffers are gathered into a single datagram like the Linux
// twin's single iovec sendmsg: per-buffer sends would split
// one guest sendmsg into multiple SEQPACKET datagrams
// (verified natively). Gathering copies; callers are
// control-plane sized. A short send reports bytes accepted;
// the maxlen/truncate buildIovec error is preserved. Creds
// fail loudly with EINVAL: Hurd has no SCM_CREDENTIALS
// substrate, and callers only request creds when Passcred()
// reported true, which is never the case on Hurd
// (SO_PASSCRED unsupported); HostSender also rejects Rights
// outright, so no FD control ever rides this path today.
func fdWriteVec(fd int, bufs [][]byte, maxlen int64, truncate bool, creds bool) (int64, int64, error) {
	length, _, intermediate, berr := buildIovec(bufs, maxlen, truncate)
	if berr != nil && len(bufs) == 0 {
		return 0, length, berr
	}
	if creds {
		return 0, length, hostunix.EINVAL
	}
	sendBufs := bufs
	if intermediate != nil {
		copyFromMulti(intermediate, bufs)
		sendBufs = [][]byte{intermediate}
	}
	// Cap the gathered view at length so a truncated iovec
	// sends only the prefix, as on Linux.
	total := 0
	for _, b := range sendBufs {
		total += len(b)
	}
	if int64(total) > length {
		total = int(length)
	}
	var gathered []byte
	if len(sendBufs) == 1 {
		gathered = sendBufs[0]
	} else {
		gathered = make([]byte, 0, total)
		for _, b := range sendBufs {
			gathered = append(gathered, b...)
		}
	}
	if int64(len(gathered)) > length {
		gathered = gathered[:length]
	}
	// Hurd pflocal rejects SEQPACKET datagrams larger than
	// SO_SNDBUF with EAGAIN forever (verified natively);
	// Linux queues them whole. Cap this send at the queue
	// size and return the short count; the guest-visible
	// writer retries the remainder.
	if len(gathered) > maxHostDatagram {
		limit := maxHostDatagram
		if sndbuf, err := hostunix.GetsockoptInt(fd, hostunix.SOL_SOCKET, hostunix.SO_SNDBUF); err == nil && sndbuf > 0 && sndbuf < limit {
			limit = sndbuf
		}
		gathered = gathered[:limit]
	}
	if len(gathered) == 0 {
		// Zero-length send still needs a sendmsg so the peer
		// observes the (empty) datagram, matching Linux.
		if err := syscall.Sendmsg(fd, gathered, nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL); err != nil {
			return 0, length, errnoOf(err)
		}
		return 0, length, berr
	}
	n, err := syscall.SendmsgN(fd, gathered, nil, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL)
	if err != nil {
		return 0, length, errnoOf(err)
	}
	if int64(n) > length {
		n = int(length)
	}
	return int64(n), length, berr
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
