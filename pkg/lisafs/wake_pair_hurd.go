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

package lisafs

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/fdchannel"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// wakePairFDCount is the number of extra FDs in a Channel response
// on Hurd: the client end of the flipcall wake socketpair.
const wakePairFDCount = 1

// newWakePair creates the Hurd flipcall wake socketpair for a new
// server channel. It returns the server end (kept by the server
// Endpoint) and the client end (donated to the client Endpoint).
// The socket is duplex, so each end serves as both wakeR and
// wakeW for its Endpoint: a byte written to one end is read from
// the other, waking the peer's poll. A local shutdown write goes
// to the peer end (waking or harmlessly queuing for the peer),
// while the local waiter notices shutdown via its flag re-check
// in short poll slices (see flipcall futex_hurd.go).
func newWakePair() (serverFD int, clientFD int, err error) {
	pair, err := fdchannel.NewConnectedSockets()
	if err != nil {
		return -1, -1, err
	}
	return pair[0], pair[1], nil
}

// installServerWakePair installs the server-owned wake end on ch.
func installServerWakePair(ch *channel, fd int) {
	ch.data.SetWakePair(fd, fd)
}

// installClientWakePair validates and installs the donated wake
// end on ch. The gofer is trusted to donate FDs over the lisafs
// socket, but a compromised or buggy gofer must not be able to
// substitute an arbitrary FD (a regular file, a pipe, or a dup of
// the data/FD-channel sockets) that flipcall would then poll,
// drain, write into, and close. Validation is by type: the FD
// must be a stream/seqpacket socket distinct (by number) from
// the other two channel FDs. Identity across processes cannot be
// compared directly, so a dup of the FD-channel socket under a
// new number still passes the type check; the residual exposure
// is bounded because every wake operation is a nonblocking
// poll/read/write of at most one byte on a socket the peer
// controls anyway. Returns false (without installing) when
// validation fails; the caller must close the FD and abort
// channel creation.
func installClientWakePair(ch *channel, fd int, otherFDs ...int) bool {
	if fd < 0 {
		return false
	}
	for _, o := range otherFDs {
		if fd == o {
			return false
		}
	}
	if err := validateWakeFD(fd); err != nil {
		return false
	}
	ch.data.SetWakePair(fd, fd)
	return true
}

// validateWakeFD checks that fd is a stream or seqpacket socket.
func validateWakeFD(fd int) error {
	typ, err := hostunix.GetsockoptInt(fd, hostunix.SOL_SOCKET, hostunix.SO_TYPE)
	if err != nil {
		return fmt.Errorf("wake FD %d is not a socket: %w", fd, err)
	}
	if typ != hostunix.SOCK_STREAM && typ != hostunix.SOCK_SEQPACKET {
		return fmt.Errorf("wake FD %d has socket type %d, want stream or seqpacket", fd, typ)
	}
	return nil
}

// wakeFDMissing reports whether the Hurd wake FD slot is missing.
func wakeFDMissing(fds []int) bool { return fds[2] < 0 }

// wakeFDOf returns the Hurd wake FD slot.
func wakeFDOf(fds []int) int { return fds[2] }
