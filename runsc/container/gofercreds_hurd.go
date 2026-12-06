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
	"os/exec"
	"syscall"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// Hurd: no cgroups/userns/pdeathsig in SysProcAttr. Credential
// exists in stdlib SysProcAttr and is honoured.

func setCmdGoferCgroupFD(cmd *exec.Cmd, fd int) {}

func setCmdGoferPdeathsig(cmd *exec.Cmd, sig hostunix.Signal) {}

func setCmdGoferUserCreds(cmd *exec.Cmd, uid, gid uint32) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid}
}

func setCmdGoferSetgroups(cmd *exec.Cmd, allow bool) {}

func cmdHasGIDMappings(cmd *exec.Cmd) bool { return false }
