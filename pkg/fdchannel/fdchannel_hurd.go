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

func (ep *Endpoint) recvFD(nonblock bool) (int, error) {
	flags := syscall.MSG_TRUNC
	if nonblock {
		flags |= syscall.MSG_DONTWAIT
	}
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := syscall.Recvmsg(int(ep.sockfd), []byte{}, oob, flags)
	if err != nil {
		return -1, hostunix.Errno(errnoOf(err))
	}
	if oobn == 0 {
		return -1, fmt.Errorf("received no control message")
	}
	cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, err
	}
	for i := range cmsgs {
		fds, err := syscall.ParseUnixRights(&cmsgs[i])
		if err != nil || len(fds) == 0 {
			continue
		}
		return fds[0], nil
	}
	return -1, fmt.Errorf("received control message without rights")
}

func errnoOf(err error) syscall.Errno {
	if e, ok := err.(syscall.Errno); ok {
		return e
	}
	return syscall.EIO
}

var _ = unsafe.Pointer(nil)
