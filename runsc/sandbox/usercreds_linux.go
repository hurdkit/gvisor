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

//go:build linux

package sandbox

import (
	"os/exec"

	"gvisor.dev/gvisor/pkg/hostunix"
	"syscall"
)

// setCmdUserCreds sets Credential (Linux SysProcAttr).
func setCmdUserCreds(cmd *exec.Cmd, uid, gid uint32) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid}
}

// setCmdIDMappings sets uid/gid mappings + ambient caps (Linux).
func setCmdIDMappings(cmd *exec.Cmd, uid, gid, hostUID, hostGID int, ambient []uintptr) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: uid, HostID: hostUID, Size: 1}}
	cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: gid, HostID: hostGID, Size: 1}}
	cmd.SysProcAttr.GidMappingsEnableSetgroups = false
	if len(ambient) > 0 {
		cmd.SysProcAttr.AmbientCaps = append(cmd.SysProcAttr.AmbientCaps, ambient...)
	}
}

// setCmdAmbientCaps appends ambient capability numbers (Linux).
func setCmdAmbientCaps(cmd *exec.Cmd, caps []uintptr) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.AmbientCaps = caps
}

// setCmdIDMappingsToggleSetgroups disables setgroups-on-mapping (Linux).
func setCmdIDMappingsToggleSetgroups(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.GidMappingsEnableSetgroups = false
}

// setCmdPdeathsig sets child-death signal (Linux PR_SET_PDEATHSIG).
func setCmdPdeathsig(cmd *exec.Cmd, sig hostunix.Signal) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.Signal(sig)
}

// setSysProcAttrCgroupFD wires clone-into-cgroup (Linux).
func setSysProcAttrCgroupFD(attr *syscall.SysProcAttr, fd int) {
	attr.UseCgroupFD = true
	attr.CgroupFD = fd
}
