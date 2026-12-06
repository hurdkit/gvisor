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

package hostsyscall

import (
	"gvisor.dev/gvisor/pkg/hostunix"
)

// RawSyscall6: Hurd has no trap interface and no nosplit asm stub
// is provided. Only KVM and sigframe call this on Linux; both are
// excluded on Hurd (see stuff/runsc_plan.md §4.1). Fail loudly.
func RawSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, hostunix.Errno) {
	return 0, hostunix.ENOSYS
}

// RawSyscall is the 3-arg form; see RawSyscall6.
func RawSyscall(trap, a1, a2, a3 uintptr) (uintptr, hostunix.Errno) {
	return 0, hostunix.ENOSYS
}

// RawSyscallErrno6 is like RawSyscall6, returning only errno.
func RawSyscallErrno6(trap, a1, a2, a3, a4, a5, a6 uintptr) hostunix.Errno {
	return hostunix.ENOSYS
}

// RawSyscallErrno is like RawSyscall, returning only errno.
func RawSyscallErrno(trap, a1, a2, a3 uintptr) hostunix.Errno {
	return hostunix.ENOSYS
}
