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

// Package console for Hurd. Hurd has no /dev/ptmx multiplexer and
// no TIOCGPTN ioctl, so pty pairs come from the legacy BSD device
// name space: masters /dev/ptypX and slaves /dev/ttypX share the
// suffix X (verified in-guest: forkpty and manual pair opens both
// transfer data bidirectionally; openpty() itself fails). The
// suffix scan below opens each candidate master O_RDWR|O_NONBLOCK
// until one succeeds (busy units fail), then unlockpt/grantpt
// before opening the matching slave.
package console

/*
#define _GNU_SOURCE 1
#include <stdlib.h>
#include <errno.h>

static int hu_grantpt(int fd) {
	if (grantpt(fd) != 0) return errno;
	return 0;
}
static int hu_unlockpt(int fd) {
	if (unlockpt(fd) != 0) return errno;
	return 0;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"os"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// ptySuffixes are the BSD legacy unit suffixes present on Hurd:
// digits then lowercase letters (32 units observed in-guest).
var ptySuffixes = func() []string {
	var out []string
	for _, c := range "0123456789abcdefghijklmnopqrstuvwxyz" {
		out = append(out, string(c))
	}
	return out
}()

// NewWithSocket creates a pty pair, sends the master FD over the
// given socket, and returns the replica (slave). Mirrors the Linux
// twin in console.go; see the package comment for Hurd naming.
func NewWithSocket(socketPath string) (*os.File, error) {
	master, replica, err := openPTY()
	if err != nil {
		return nil, fmt.Errorf("opening pty: %w", err)
	}
	defer master.Close()

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		replica.Close()
		return nil, fmt.Errorf("dialing socket %q: %w", socketPath, err)
	}
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		replica.Close()
		return nil, fmt.Errorf("connection is not a UnixConn: %T", conn)
	}
	socket, err := uc.File()
	if err != nil {
		replica.Close()
		return nil, fmt.Errorf("getting file for unix socket %v: %w", uc, err)
	}
	defer socket.Close()

	if err := hostunix.Sendmsg(int(socket.Fd()), []byte("pty-master"), hostunix.UnixRights(int(master.Fd())), nil, 0); err != nil {
		replica.Close()
		return nil, fmt.Errorf("sending console over unix socket %q: %w", socketPath, err)
	}
	return replica, nil
}

// openPTY finds a free legacy pty pair by trying each BSD unit
// suffix directly. A busy unit refuses the open, so the first
// success owns the suffix. Scanning /dev instead is not viable:
// getdents over the full Hurd /dev stalls on translator-backed
// entries (verified in-guest). The slave is opened after unlockpt
// so the translator accepts the session.
func openPTY() (*os.File, *os.File, error) {
	for _, suf := range ptySuffixes {
		master, err := hostunix.Open("/dev/ptyp"+suf, hostunix.O_RDWR|hostunix.O_NONBLOCK|hostunix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		if e := C.hu_unlockpt(C.int(master)); e != 0 {
			hostunix.Close(master)
			continue
		}
		// grantpt adjusts slave permissions; best-effort (the
		// owner already has access via the default mode).
		_ = C.hu_grantpt(C.int(master))
		slavePath := "/dev/ttyp" + suf
		slave, err := hostunix.Open(slavePath, hostunix.O_RDWR|hostunix.O_CLOEXEC, 0)
		if err != nil {
			hostunix.Close(master)
			continue
		}
		// Pairs are blocking by default; O_NONBLOCK on the master
		// was only to avoid waiting for a slave-side open.
		if err := hostunix.SetNonblock(master, false); err != nil {
			hostunix.Close(master)
			hostunix.Close(slave)
			continue
		}
		return os.NewFile(uintptr(master), "/dev/ptyp"+suf), os.NewFile(uintptr(slave), slavePath), nil
	}
	return nil, nil, errors.New("no free pty pair found under /dev/ptyp*")
}

// StdioIsPty returns true if all stdio FDs are ptys.
func StdioIsPty() bool {
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if _, err := hostunix.IoctlGetTermios(int(f.Fd()), hostunix.TCGETS); err != nil {
			return false
		}
	}
	return true
}
