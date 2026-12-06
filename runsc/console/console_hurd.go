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

// Package console for Hurd: NewWithSocket is stubbed. Hurd has
// /dev/ptyp* legacy masters but openpty() blocks in-guest
// (spike-tested 2026-12-06: hangs, likely awaiting the pty
// translator), and creack/pty needs SYS_IOCTL traps that do not
// exist. Interactive consoles are Phase-2 work; StdioIsPty
// below still works via TCGETS-equivalent ioctl.
package console

import (
	"errors"
	"os"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// NewWithSocket creates a pty pair and sends the master over the
// socket. Unsupported on Hurd in Phase 1.
func NewWithSocket(socketPath string) (*os.File, error) {
	return nil, errors.New("console pty not supported on Hurd (Phase 1)")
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
