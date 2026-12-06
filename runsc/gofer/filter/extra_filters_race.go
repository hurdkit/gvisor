// Copyright 2018 The gVisor Authors.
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

//go:build race
// +build race

package filter

import (
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// InstrumentationFilters returns additional filters for syscalls used by TSAN.
func InstrumentationFilters() seccomp.SyscallRules {
	log.Warningf("*** SECCOMP WARNING: TSAN is enabled: syscall filters less restrictive!")
	return archInstrumentationFilters(seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_BRK:               seccomp.MatchAll{},
		hostunix.SYS_CLOCK_NANOSLEEP:   seccomp.MatchAll{},
		hostunix.SYS_CLONE:             seccomp.MatchAll{},
		hostunix.SYS_CLONE3:            seccomp.MatchAll{},
		hostunix.SYS_FUTEX:             seccomp.MatchAll{},
		hostunix.SYS_MADVISE:           seccomp.MatchAll{},
		hostunix.SYS_MMAP:              seccomp.MatchAll{},
		hostunix.SYS_MUNLOCK:           seccomp.MatchAll{},
		hostunix.SYS_NANOSLEEP:         seccomp.MatchAll{},
		hostunix.SYS_OPENAT:            seccomp.MatchAll{},
		hostunix.SYS_RSEQ:              seccomp.MatchAll{},
		hostunix.SYS_SET_ROBUST_LIST:   seccomp.MatchAll{},
		hostunix.SYS_SCHED_GETAFFINITY: seccomp.MatchAll{},
	}))
}
