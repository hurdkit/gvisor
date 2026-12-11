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

// Test binary used to test that seccomp filters are properly constructed and
// indeed kill the process on violation.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

func main() {
	dieFlag := flag.Bool("die", false, "trips over the filter if true")
	flag.Parse()

	syscalls := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_ACCEPT:          seccomp.MatchAll{},
		hostunix.SYS_BIND:            seccomp.MatchAll{},
		hostunix.SYS_BRK:             seccomp.MatchAll{},
		hostunix.SYS_CLOCK_GETTIME:   seccomp.MatchAll{},
		hostunix.SYS_CLONE:           seccomp.MatchAll{},
		hostunix.SYS_CLOSE:           seccomp.MatchAll{},
		hostunix.SYS_DUP:             seccomp.MatchAll{},
		hostunix.SYS_DUP3:            seccomp.MatchAll{},
		hostunix.SYS_EPOLL_CREATE1:   seccomp.MatchAll{},
		hostunix.SYS_EPOLL_CTL:       seccomp.MatchAll{},
		hostunix.SYS_EPOLL_PWAIT:     seccomp.MatchAll{},
		hostunix.SYS_EXIT:            seccomp.MatchAll{},
		hostunix.SYS_EXIT_GROUP:      seccomp.MatchAll{},
		hostunix.SYS_FALLOCATE:       seccomp.MatchAll{},
		hostunix.SYS_FCHMOD:          seccomp.MatchAll{},
		hostunix.SYS_FCNTL:           seccomp.MatchAll{},
		hostunix.SYS_FSTAT:           seccomp.MatchAll{},
		hostunix.SYS_FSYNC:           seccomp.MatchAll{},
		hostunix.SYS_FTRUNCATE:       seccomp.MatchAll{},
		hostunix.SYS_FUTEX:           seccomp.MatchAll{},
		hostunix.SYS_GETDENTS64:      seccomp.MatchAll{},
		hostunix.SYS_GETPEERNAME:     seccomp.MatchAll{},
		hostunix.SYS_GETPID:          seccomp.MatchAll{},
		hostunix.SYS_GETSOCKNAME:     seccomp.MatchAll{},
		hostunix.SYS_GETSOCKOPT:      seccomp.MatchAll{},
		hostunix.SYS_GETTID:          seccomp.MatchAll{},
		hostunix.SYS_GETTIMEOFDAY:    seccomp.MatchAll{},
		hostunix.SYS_LISTEN:          seccomp.MatchAll{},
		hostunix.SYS_LSEEK:           seccomp.MatchAll{},
		hostunix.SYS_MADVISE:         seccomp.MatchAll{},
		hostunix.SYS_MINCORE:         seccomp.MatchAll{},
		hostunix.SYS_MMAP:            seccomp.MatchAll{},
		hostunix.SYS_MPROTECT:        seccomp.MatchAll{},
		hostunix.SYS_MUNLOCK:         seccomp.MatchAll{},
		hostunix.SYS_MUNMAP:          seccomp.MatchAll{},
		hostunix.SYS_NANOSLEEP:       seccomp.MatchAll{},
		hostunix.SYS_OPENAT:          seccomp.MatchAll{},
		hostunix.SYS_PPOLL:           seccomp.MatchAll{},
		hostunix.SYS_PRCTL:           seccomp.MatchAll{},
		hostunix.SYS_PREAD64:         seccomp.MatchAll{},
		hostunix.SYS_PSELECT6:        seccomp.MatchAll{},
		hostunix.SYS_PWRITE64:        seccomp.MatchAll{},
		hostunix.SYS_READ:            seccomp.MatchAll{},
		hostunix.SYS_READLINKAT:      seccomp.MatchAll{},
		hostunix.SYS_READV:           seccomp.MatchAll{},
		hostunix.SYS_RECVMSG:         seccomp.MatchAll{},
		hostunix.SYS_RENAMEAT2:       seccomp.MatchAll{},
		hostunix.SYS_RESTART_SYSCALL: seccomp.MatchAll{},
		hostunix.SYS_RT_SIGACTION:    seccomp.MatchAll{},
		hostunix.SYS_RT_SIGPROCMASK:  seccomp.MatchAll{},
		hostunix.SYS_RT_SIGRETURN:    seccomp.MatchAll{},
		hostunix.SYS_SCHED_YIELD:     seccomp.MatchAll{},
		hostunix.SYS_SENDMSG:         seccomp.MatchAll{},
		hostunix.SYS_SETITIMER:       seccomp.MatchAll{},
		hostunix.SYS_SET_ROBUST_LIST: seccomp.MatchAll{},
		hostunix.SYS_SETSOCKOPT:      seccomp.MatchAll{},
		hostunix.SYS_SHUTDOWN:        seccomp.MatchAll{},
		hostunix.SYS_SIGALTSTACK:     seccomp.MatchAll{},
		hostunix.SYS_SOCKET:          seccomp.MatchAll{},
		hostunix.SYS_SYNC_FILE_RANGE: seccomp.MatchAll{},
		hostunix.SYS_TGKILL:          seccomp.MatchAll{},
		hostunix.SYS_UTIMENSAT:       seccomp.MatchAll{},
		hostunix.SYS_WRITE:           seccomp.MatchAll{},
		hostunix.SYS_WRITEV:          seccomp.MatchAll{},
	})

	arch_syscalls(syscalls)
	// We choose a syscall that is unlikely to be called by Go runtime,
	// even with race or other instrumentation enabled.
	syscall := uintptr(hostunix.SYS_UMASK)

	die := *dieFlag
	if !die {
		syscalls.Set(syscall, seccomp.PerArg{
			seccomp.EqualTo(0),
		})
	}

	program := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{
				Rules:  syscalls,
				Action: seccomp.Allow,
			},
		},
	}

	// The Go runtime periodically recomputes GOMAXPROCS using
	// sched_getaffinity, which the filter does not allow. Setting GOMAXPROCS
	// explicitly disables automatic updates and waits for any in-progress
	// one.
	runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))

	if err := program.Install(nil /* timer */); err != nil {
		fmt.Printf("Failed to install seccomp: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Filters installed\n")

	hostunix.RawSyscall(syscall, 0, 0, 0)
	fmt.Printf("Syscall was allowed!!!\n")
}
