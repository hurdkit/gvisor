// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hurd

package runsccmd

import (
	"os/exec"

	"golang.org/x/sys/unix"
)

// Hurd has no PR_SET_PDEATHSIG substrate. The intent is
// recorded by a sentinel SysProcAttr (the toolchain type
// has no Pdeathsig field); LogMonitor then starts every
// such command on a locked thread whose waitid watchdog
// (pdeathsig.go, via the x/sys Hurd Waitid) provides the
// parent-death semantics in userspace: the locked thread
// cannot exit before the child, so the child is never
// orphaned without the shim noticing.
func setPdeathsig(cmd *exec.Cmd, sig unix.Signal) {
	if sig == 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	}
	// Park the signal in Ctty (unused by the shim's spawn
	// paths on Hurd, which never set a controlling tty).
	cmd.SysProcAttr.Ctty = int(sig)
}

// hasPdeathsig reports whether setPdeathsig recorded intent.
func hasPdeathsig(cmd *exec.Cmd) bool {
	return cmd.SysProcAttr != nil && cmd.SysProcAttr.Ctty != 0
}
