// Copyright 2023 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package config

import (
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

func cgoFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		// musl pthread_create uses legacy clone with TID pointers, unlike the
		// Go runtime's clone call. Keep this exact thread-only flag set in
		// the cgo policy; it cannot create a process or a new namespace.
		// https://git.musl-libc.org/cgit/musl/tree/src/thread/pthread_create.c?id=9fa28ece7#n243
		hostunix.SYS_CLONE: seccomp.PerArg{
			seccomp.EqualTo(hostunix.CLONE_VM | hostunix.CLONE_FS | hostunix.CLONE_FILES |
				hostunix.CLONE_SIGHAND | hostunix.CLONE_THREAD | hostunix.CLONE_SYSVSEM |
				hostunix.CLONE_SETTLS | hostunix.CLONE_PARENT_SETTID |
				hostunix.CLONE_CHILD_CLEARTID | hostunix.CLONE_DETACHED),
			seccomp.AnyValue{}, // stack
			seccomp.AnyValue{}, // parent_tid
			seccomp.AnyValue{}, // child_tid (amd64), tls (arm64)
			seccomp.AnyValue{}, // tls (amd64), child_tid (arm64)
		},
		hostunix.SYS_MMAP: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(hostunix.PROT_NONE),
				seccomp.EqualTo(
					hostunix.MAP_PRIVATE |
						hostunix.MAP_ANONYMOUS |
						hostunix.MAP_NORESERVE),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.AnyValue{},
				seccomp.EqualTo(
					hostunix.MAP_PRIVATE |
						hostunix.MAP_ANONYMOUS |
						hostunix.MAP_STACK),
			},
		},
		// The following three syscalls are needed for now since
		// clone3() will be invoked by _cgo_sys_thread_start if cgo is
		// imported during compiling the binary.
		// However, clone3() is a wide API which should not be opened; but
		// since the secomp filter we use now does not have a way to return
		// a custom error code (e.g. ENOSYS), currently we have to open up
		// these three syscalls.
		// TODO(eperot): remove this syscall seccomp rule
		hostunix.SYS_SET_ROBUST_LIST: seccomp.MatchAll{},
		// TODO(eperot): remove this syscall seccomp rule
		hostunix.SYS_CLONE3: seccomp.MatchAll{},
		// TODO(eperot): remove this syscall seccomp rule
		hostunix.SYS_RSEQ: seccomp.MatchAll{},
	})
}
