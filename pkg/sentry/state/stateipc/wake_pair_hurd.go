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

package stateipc

import (
	"gvisor.dev/gvisor/pkg/fdchannel"
	"gvisor.dev/gvisor/pkg/flipcall"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// wakePairFDCount is the number of extra FDs in an Open response
// on Hurd: the client end of the flipcall wake socketpair. The
// packet-window FD is Files[0]; the wake FD, when present, is
// Files[1]. See flipcall futex_hurd.go for why the pair exists:
// without it, cross-process waits on a single-CPU Hurd guest spin
// and starve the peer process.
const wakePairFDCount = 1

// newWakePair creates the Hurd flipcall wake socketpair for a new
// Open. It returns the server end (kept by the server Endpoint)
// and the client end (sent to the client Endpoint). The socket is
// duplex, so each end serves as both wakeR and wakeW for its
// Endpoint.
func newWakePair() (serverFD int, clientFD int, err error) {
	pair, err := fdchannel.NewConnectedSockets()
	if err != nil {
		return -1, -1, err
	}
	return pair[0], pair[1], nil
}

// installWakePair validates fd and installs it on ep as both
// wakeR and wakeW. Validation requires an AF_UNIX seqpacket
// socket (the type newWakePair creates; SO_DOMAIN is ENOSYS on
// Hurd, so connectedness cannot be checked directly) distinct by
// number from otherFDs. A compromised or buggy peer must not be
// able to substitute an arbitrary FD that flipcall would then
// poll, drain, write into, and close. Residual exposure: a seqpacket
// dup of another socket under a new number still passes; every
// wake operation is a nonblocking poll/read/write of at most one
// byte on a socket the peer controls anyway. On failure ep is
// unchanged and the caller still owns fd.
func installWakePair(ep *flipcall.Endpoint, fd int, otherFDs ...int) bool {
	if fd < 0 {
		return false
	}
	for _, o := range otherFDs {
		if fd == o {
			return false
		}
	}
	typ, err := hostunix.GetsockoptInt(fd, hostunix.SOL_SOCKET, hostunix.SO_TYPE)
	if err != nil {
		return false
	}
	if typ != hostunix.SOCK_SEQPACKET {
		return false
	}
	ep.SetWakePair(fd, fd)
	return true
}
