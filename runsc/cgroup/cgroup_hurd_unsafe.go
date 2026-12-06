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

package cgroup

import (
	"sync"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// cannotCloneIntoCgroupReason on Hurd: clone3 does not exist.
var cannotCloneIntoCgroupReason = sync.OnceValue(func() string {
	return "clone3 not supported on Hurd"
})

func bpf(cmd int, attr unsafe.Pointer, size uintptr) (int, error) {
	return -1, hostunix.ENOSYS
}

func bpfProgLoad(insns []insn) (int, error) { return -1, hostunix.ENOSYS }

func bpfProgAttach(target, prog, replace int) error { return hostunix.ENOSYS }

func bpfProgID(prog int) (uint32, error) { return 0, hostunix.ENOSYS }

func bpfProgGetFDByID(id uint32) (int, error) { return -1, hostunix.ENOSYS }
