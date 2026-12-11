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
	return total, oobnTotal, nil
}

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
func sendMsgVec(fd int, msg *hostunix.Msghdr, bufs [][]byte) (int, error) {
	total := 0
	for _, b := range bufs {
		total += len(b)
	}
	if len(bufs) == 1 {
		ctrl := unsafe.Slice(msg.Control, int(msg.Controllen))
		if err := syscall.Sendmsg(fd, bufs[0], ctrl, nil, syscall.MSG_DONTWAIT); err != nil {
			return 0, err
		}
		return total, nil
	}
	gathered := make([]byte, 0, total)
	for _, b := range bufs {
		gathered = append(gathered, b...)
	}
	ctrl := unsafe.Slice(msg.Control, int(msg.Controllen))
	n, err := syscall.SendmsgN(fd, gathered, ctrl, nil, syscall.MSG_DONTWAIT)
	if err != nil {
		return 0, err
	}
	return n, nil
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
