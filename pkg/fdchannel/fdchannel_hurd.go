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

package fdchannel

import (
	"fmt"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// NewConnectedSockets returns a pair of connected SEQPACKET sockets.
func NewConnectedSockets() ([2]int, error) {
	a, b, err := hostunix.Socketpair(hostunix.AF_UNIX, hostunix.SOCK_SEQPACKET|hostunix.SOCK_CLOEXEC, 0)
	if err != nil {
		return [2]int{-1, -1}, err
	}
	return [2]int{a, b}, nil
}

// Endpoint sends/receives fds over a connected SEQPACKET socket.
// Hurd twin of fdchannel_unsafe.go: same zero-length-datagram
// trick, via stdlib Sendmsg/Recvmsg (spike U2 passed in-guest).
type Endpoint struct {
	sockfd int32
}

func (ep *Endpoint) Init(sockfd int) { ep.sockfd = int32(sockfd) }

func NewEndpoint(sockfd int) *Endpoint {
	ep := &Endpoint{}
	ep.Init(sockfd)
	return ep
}

func (ep *Endpoint) Destroy() {
	hostunix.Close(int(ep.sockfd))
	ep.sockfd = -1
}

func (ep *Endpoint) Shutdown() {
	hostunix.Shutdown(int(ep.sockfd), syscall.SHUT_RDWR)
}

func (ep *Endpoint) SendFD(fd int) error {
	oob := syscall.UnixRights(fd)
	return syscall.Sendmsg(int(ep.sockfd), []byte{}, oob, nil, 0)
}

func (ep *Endpoint) RecvFD() (int, error) { return ep.recvFD(false) }

func (ep *Endpoint) RecvFDNonblock() (int, error) { return ep.recvFD(true) }

// recvPollTimeout bounds each blocking RecvFD poll round.
// Hurd pflocal does not wake a recvmsg blocked on a socket
// whose own endpoint was shut down (verified in-guest:
// self-shutdown leaves the reader blocked, only close wakes
// it; Linux wakes on shutdown), so Shutdown() cannot interrupt
// a blocked RecvFD directly. Polling with a short timeout and
// probing for EOF makes shutdown visible within one round,
// mirroring the stateipc watchdog pattern.
const recvPollTimeout = 10 // milliseconds

func (ep *Endpoint) recvFD(nonblock bool) (int, error) {
	fd := int(ep.sockfd)
	for {
		oob := make([]byte, syscall.CmsgSpace(4))
		_, oobn, _, _, err := syscall.Recvmsg(fd, []byte{}, oob, syscall.MSG_TRUNC|syscall.MSG_DONTWAIT)
		if err != nil {
			e := errnoOf(err)
			if e != syscall.EAGAIN && e != syscall.EWOULDBLOCK {
				return -1, hostunix.Errno(e)
			}
			if nonblock {
				return -1, hostunix.Errno(e)
			}
			// No datagram pending: wait briefly, then probe
			// for shutdown/close (FIONREAD proves live data
			// without disturbing a pending SCM_RIGHTS
			// datagram; an empty zero-length peek reports
			// EOF only when both directions are closed).
			events := []hostunix.PollFd{{Fd: int32(fd), Events: hostunix.POLLIN}}
			if _, perr := hostunix.Poll(events, recvPollTimeout); perr != nil {
				return -1, perr
			}
			if ep.socketClosed(fd) {
				return -1, fmt.Errorf("received no control message")
			}
			continue
		}
		if oobn == 0 {
			return -1, fmt.Errorf("received no control message")
		}
		// Route through hostunix: Hurd recvmsg reports the full
		// untruncated cmsg length, and stdlib parsing rejects a
		// cmsg_len larger than the buffer; the hostunix clamp
		// recovers the FDs that fit (see ParseSocketControlMessage).
		cmsgs, err := hostunix.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return -1, err
		}
		for i := range cmsgs {
			fds, err := hostunix.ParseUnixRights(&cmsgs[i])
			if err != nil || len(fds) == 0 {
				continue
			}
			return fds[0], nil
		}
		return -1, fmt.Errorf("received control message without rights")
	}
}

// socketClosed reports whether fd is shut down or closed by
// the peer. A zero-length MSG_PEEK returns EOF (n==0, no error)
// only when the peer is gone; live idle sockets fail EAGAIN
// and live data peeks without consuming. Unlike raw peek on
// lisafs streams, this is safe here: fdchannel datagrams are
// zero-length and the only reader is this RecvFD loop, so no
// SCM_RIGHTS payload can be destroyed by peeking (peek races
// are excluded because recvmsg above already returned EAGAIN,
// i.e. no datagram is pending at probe time in this goroutine;
// a concurrent sender datagram arriving between probe and
// next recvmsg is simply received next round). FIONREAD
// short-circuits the common live-data case.
func (ep *Endpoint) socketClosed(fd int) bool {
	if avail, err := hostunix.IoctlFionread(fd); err == nil && avail > 0 {
		return false
	}
	var buf [1]byte
	n, _, err := hostunix.Recvfrom(fd, buf[:0], hostunix.MSG_PEEK|hostunix.MSG_DONTWAIT)
	return err == nil && n == 0
}

func errnoOf(err error) syscall.Errno {
	if e, ok := err.(syscall.Errno); ok {
		return e
	}
	return syscall.EIO
}

var _ = unsafe.Pointer(nil)
