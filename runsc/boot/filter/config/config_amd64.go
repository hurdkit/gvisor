// Copyright 2019 The gVisor Authors.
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

//go:build amd64
// +build amd64

package config

import (
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

func init() {
	allowedSyscalls.Set(hostunix.SYS_CLONE, seccomp.PerArg{
		// parent_tidptr and child_tidptr are always 0 because neither
		// CLONE_PARENT_SETTID nor CLONE_CHILD_SETTID are used.
		seccomp.EqualTo(
			hostunix.CLONE_VM |
				hostunix.CLONE_FS |
				hostunix.CLONE_FILES |
				hostunix.CLONE_SETTLS |
				hostunix.CLONE_SIGHAND |
				hostunix.CLONE_SYSVSEM |
				hostunix.CLONE_THREAD),
		seccomp.AnyValue{}, // newsp
		seccomp.EqualTo(0), // parent_tidptr
		seccomp.EqualTo(0), // child_tidptr
		seccomp.AnyValue{}, // tls
	})
}

func archFstatAtSysNo() uintptr {
	return hostunix.SYS_NEWFSTATAT
}

func archSpecificHotSyscalls() []uintptr {
	return []uintptr{
		hostunix.SYS_NANOSLEEP,  // Used a bunch
		hostunix.SYS_SENDMMSG,   // Used by network workloads
		hostunix.SYS_FSTAT,      // Used for file I/O
		hostunix.SYS_PPOLL,      // Used in general for I/O
		hostunix.SYS_EPOLL_WAIT, // Same
	}
}
