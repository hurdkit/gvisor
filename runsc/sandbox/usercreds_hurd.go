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

package sandbox

import (
	"os/exec"

	"gvisor.dev/gvisor/pkg/hostunix"
	"syscall"
)

// Hurd: no user namespaces / ambient caps. Credential via
// SysProcAttr.Credential exists in stdlib but sandbox user-mapping
// flow is unreachable (stub platform fails first); keep helpers
// as minimal Credential setters where the field exists.

func setCmdUserCreds(cmd *exec.Cmd, uid, gid uint32) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid}
}

func setCmdIDMappings(cmd *exec.Cmd, uid, gid, hostUID, hostGID int, ambient []uintptr) {
	// No-op: no user namespaces on Hurd.
}

func setCmdAmbientCaps(cmd *exec.Cmd, caps []uintptr) {
	// No-op: no ambient capabilities on Hurd.
}

// setCmdIDMappingsToggleSetgroups disables setgroups-on-mapping (Linux).
func setCmdIDMappingsToggleSetgroups(cmd *exec.Cmd) {
	// No-op on Hurd (no PDEATHSIG).
}

// setCmdPdeathsig sets child-death signal (Linux PR_SET_PDEATHSIG).
func setCmdPdeathsig(cmd *exec.Cmd, sig hostunix.Signal) {
	// No-op on Hurd.
}

// setSysProcAttrCgroupFD is a no-op on Hurd (no cgroups).
func setSysProcAttrCgroupFD(attr *syscall.SysProcAttr, fd int) {}
