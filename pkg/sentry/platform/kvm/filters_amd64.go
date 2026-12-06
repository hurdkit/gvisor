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

package kvm

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// archSyscallFilters returns arch-specific syscalls made exclusively by the
// KVM platform.
func (k *KVM) archSyscallFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_ARCH_PRCTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.EqualTo(linux.ARCH_GET_FS),
			},
			seccomp.PerArg{
				seccomp.EqualTo(linux.ARCH_GET_GS),
			},
		},
		hostunix.SYS_IOCTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(KVM_INTERRUPT),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(KVM_NMI),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(KVM_GET_REGS),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(KVM_GET_VCPU_EVENTS),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(KVM_SET_VCPU_EVENTS),
			},
		},
	})
}

// hottestSyscalls returns the list of hot syscalls for the KVM platform.
func hottestSyscalls() []uintptr {
	return []uintptr{
		hostunix.SYS_FUTEX,
		hostunix.SYS_IOCTL,
		hostunix.SYS_RT_SIGRETURN,
	}
}
