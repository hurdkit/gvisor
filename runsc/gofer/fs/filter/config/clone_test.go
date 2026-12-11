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

// Instrumented builds deliberately permit unrestricted clone calls.
//go:build !race && !msan && !asan

package config

import (
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

func TestCgoThreadClone(t *testing.T) {
	// musl pthread_create supplies TID and TLS pointers in both supported ABIs.
	const pthreadFlags = hostunix.CLONE_VM | hostunix.CLONE_FS | hostunix.CLONE_FILES |
		hostunix.CLONE_SIGHAND | hostunix.CLONE_THREAD | hostunix.CLONE_SYSVSEM |
		hostunix.CLONE_SETTLS | hostunix.CLONE_PARENT_SETTID |
		hostunix.CLONE_CHILD_CLEARTID | hostunix.CLONE_DETACHED
	goFlags := uint64(hostunix.CLONE_VM | hostunix.CLONE_FS | hostunix.CLONE_FILES |
		hostunix.CLONE_SIGHAND | hostunix.CLONE_THREAD | hostunix.CLONE_SYSVSEM)
	if seccomp.LINUX_AUDIT_ARCH == linux.AUDIT_ARCH_X86_64 {
		goFlags |= hostunix.CLONE_SETTLS
	}
	for _, cgo := range []bool{false, true} {
		compiled := compileFilter(t, Options{CgoEnabled: cgo})
		for _, tc := range []struct {
			name    string
			args    [6]uint64
			allowed bool
		}{
			{"Go thread", [6]uint64{goFlags, 0x1000}, true},
			{"pthread", [6]uint64{pthreadFlags, 0x1000, 0x2000, 0x3000, 0x4000}, cgo},
			{"process", [6]uint64{pthreadFlags &^ hostunix.CLONE_THREAD, 0x1000, 0x2000, 0x3000, 0x4000}, false},
			{"namespace", [6]uint64{pthreadFlags | hostunix.CLONE_NEWUSER, 0x1000, 0x2000, 0x3000, 0x4000}, false},
			{"exit signal", [6]uint64{pthreadFlags | uint64(hostunix.SIGCHLD), 0x1000, 0x2000, 0x3000, 0x4000}, false},
		} {
			if allowed := filterAllows(t, compiled, hostunix.SYS_CLONE, tc.args); allowed != tc.allowed {
				t.Errorf("cgo=%t %s: allowed=%t, want %t", cgo, tc.name, allowed, tc.allowed)
			}
		}
	}
}
