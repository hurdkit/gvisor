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

package systrap

import (
	"os"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/seccomp/precompiledseccomp"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// sysmsgThreadPriorityVarName is the seccomp filter variable name used to
// encode the sysmsg thread priority.
const sysmsgThreadPriorityVarName = "systrap_sysmsg_thread_priority"

// selfPIDVarName is the seccomp filter variable name used to encode the
// current process ID, which is only known at runtime.
const selfPIDVarName = "systrap_self_pid"

// systrapSeccomp implements platform.SeccompInfo.
type systrapSeccomp struct{}

// Variables implements `platform.SeccompInfo.Variables`.
func (systrapSeccomp) Variables() precompiledseccomp.Values {
	initSysmsgThreadPriority()
	vars := precompiledseccomp.Values{}
	vars.SetUint64(sysmsgThreadPriorityVarName, uint64(sysmsgThreadPriority))
	vars.SetUint64(selfPIDVarName, uint64(os.Getpid()))
	return vars
}

// ConfigKey implements `platform.SeccompInfo.ConfigKey`.
func (systrapSeccomp) ConfigKey() string {
	return "systrap"
}

// SyscallFilters implements `platform.SeccompInfo.SyscallFilters`.
func (systrapSeccomp) SyscallFilters(vars precompiledseccomp.Values) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_PTRACE: seccomp.Or{
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_ATTACH),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_CONT),
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_GETEVENTMSG),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_GETREGSET),
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.NT_PRSTATUS),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_GETSIGINFO),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_SETOPTIONS),
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
				seccomp.EqualTo(hostunix.PTRACE_O_TRACESYSGOOD | hostunix.PTRACE_O_TRACEEXIT | hostunix.PTRACE_O_EXITKILL | hostunix.PTRACE_O_TRACEFORK),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_SETREGSET),
				seccomp.AnyValue{},
				seccomp.EqualTo(linux.NT_PRSTATUS),
			},
			seccomp.PerArg{
				seccomp.EqualTo(linux.PTRACE_SETSIGMASK),
				seccomp.AnyValue{},
				seccomp.EqualTo(8),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_SYSEMU),
				seccomp.AnyValue{},
				seccomp.EqualTo(0),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.PTRACE_DETACH),
			},
		},
		hostunix.SYS_TGKILL: seccomp.MatchAll{},
		hostunix.SYS_RT_TGSIGQUEUEINFO: seccomp.PerArg{
			seccomp.EqualTo(vars.GetUint64(selfPIDVarName)),
			seccomp.AnyValue{}, // tid
			seccomp.EqualTo(hostunix.SIGKILL),
		},
		hostunix.SYS_WAIT4: seccomp.MatchAll{},
		hostunix.SYS_IOCTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(linux.SECCOMP_IOCTL_NOTIF_RECV),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(linux.SECCOMP_IOCTL_NOTIF_SEND),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(linux.SECCOMP_IOCTL_NOTIF_SET_FLAGS),
				seccomp.EqualTo(linux.SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP),
			},
		},
		hostunix.SYS_WAITID: seccomp.PerArg{
			seccomp.EqualTo(hostunix.P_PID),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.WEXITED | hostunix.WNOHANG | hostunix.WNOWAIT),
		},
		hostunix.SYS_SETPRIORITY: seccomp.PerArg{
			seccomp.EqualTo(hostunix.PRIO_PROCESS),
			seccomp.AnyValue{},
			seccomp.EqualTo(vars.GetUint64(sysmsgThreadPriorityVarName)),
		},
	}).Merge(archSyscallFilters())
}

// HottestSyscalls implements `platform.SeccompInfo.HottestSyscalls`.
func (systrapSeccomp) HottestSyscalls() []uintptr {
	return hottestSyscalls()
}

// SeccompInfo returns seccomp filter info for the systrap platform.
func (p *Systrap) SeccompInfo() platform.SeccompInfo {
	return systrapSeccomp{}
}

// PrecompiledSeccompInfo implements
// platform.Constructor.PrecompiledSeccompInfo.
func (*constructor) PrecompiledSeccompInfo() []platform.SeccompInfo {
	return []platform.SeccompInfo{(*Systrap)(nil).SeccompInfo()}
}
