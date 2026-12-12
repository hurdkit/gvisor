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

//go:build linux

package runsccmd

import (
	"os/exec"

	"golang.org/x/sys/unix"
)

// setPdeathsig records the parent-death signal on cmd. Linux
// delivers it from the kernel when the forking thread exits;
// LogMonitor additionally runs such commands on a locked
// thread (see pdeathsig.go).
func setPdeathsig(cmd *exec.Cmd, sig unix.Signal) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &unix.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = sig
}

// hasPdeathsig reports whether cmd carries a parent-death
// signal and must start on a locked thread.
func hasPdeathsig(cmd *exec.Cmd) bool {
	return cmd.SysProcAttr != nil && cmd.SysProcAttr.Pdeathsig != 0
}
