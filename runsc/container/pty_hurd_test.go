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

package container

import (
	"errors"
	"os"
)

// openPTY mirrors creack/pty.Open. The upstream module does not
// build on Hurd (it needs syscall.Syscall/SYS_IOCTL, absent from
// the Hurd stdlib), and Hurd has no /dev/ptmx substrate to open
// in-process anyway, so console tests that allocate a host PTY
// fail here with a clear error instead of a build failure. Tests
// that only receive a PTY donated by the sandbox do not use it.
func openPTY() (master, replica *os.File, err error) {
	return nil, nil, errors.New("pty.Open: not supported on Hurd")
}
