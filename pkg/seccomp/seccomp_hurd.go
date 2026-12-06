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

package seccomp

import (
	"errors"
	"unsafe"

	"gvisor.dev/gvisor/pkg/bpf"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// SECURITY: Hurd has no seccomp/BPF filter substrate (Mach has no
// syscall-filter hook). Installation fails loudly so callers do
// not silently run unfiltered. Any future opt-out (e.g. a
// --hurd-insecure-no-seccomp flag) must be default-off, clearly
// named, and log at warning level with the SECURITY: prefix per
// AGENTS.md. See stuff/runsc_plan.md §4.2 (pkg/seccomp).

var errSeccompUnsupported = errors.New("seccomp: not supported on Hurd (no filter substrate)")

// SetFilter installs the given BPF program. Always fails on Hurd.
func SetFilter(instrs []bpf.Instruction) error {
	return errSeccompUnsupported
}

// SetFilterInChild is the after-fork variant. Always fails on Hurd.
func SetFilterInChild(instrs []bpf.Instruction) hostunix.Errno {
	return hostunix.ENOSYS
}

func seccomp(op, flags uint32, ptr unsafe.Pointer) (uintptr, hostunix.Errno) {
	return 0, hostunix.ENOSYS
}
