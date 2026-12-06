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

package config

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

// allowedSyscalls is the set of syscalls that the filter allows in all modes.
// A syscall that only one mode needs belongs in the filters of that mode.
var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
	hostunix.SYS_CLOSE:         seccomp.MatchAll{},
	hostunix.SYS_EPOLL_CREATE1: seccomp.MatchAll{},
	hostunix.SYS_EPOLL_CTL:     seccomp.MatchAll{},
	hostunix.SYS_EPOLL_PWAIT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	hostunix.SYS_EVENTFD2: seccomp.PerArg{
		seccomp.EqualTo(0),
	},
	hostunix.SYS_EXIT:       seccomp.MatchAll{},
	hostunix.SYS_EXIT_GROUP: seccomp.MatchAll{},
	hostunix.SYS_FCNTL: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.F_GETFL),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.F_SETFL),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.F_GETFD),
		},
	},
	hostunix.SYS_FUTEX: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAIT | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
	},
	// getcpu is used by some versions of the Go runtime and by the hostcpu
	// package on arm64.
	hostunix.SYS_GETCPU: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	},
	hostunix.SYS_GETPID:       seccomp.MatchAll{},
	hostunix.SYS_GETRANDOM:    seccomp.MatchAll{},
	hostunix.SYS_GETTID:       seccomp.MatchAll{},
	hostunix.SYS_GETTIMEOFDAY: seccomp.MatchAll{},
	hostunix.SYS_MADVISE:      seccomp.MatchAll{},
	hostunix.SYS_MMAP: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_PRIVATE | hostunix.MAP_ANONYMOUS),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_PRIVATE | hostunix.MAP_ANONYMOUS | hostunix.MAP_FIXED),
		},
		seccomp.PerArg{ // Used by vdso getrandom().
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.PROT_WRITE | hostunix.PROT_READ),
			seccomp.EqualTo(linux.MAP_DROPPABLE | hostunix.MAP_ANONYMOUS),
		},
	},
	hostunix.SYS_MPROTECT:  seccomp.MatchAll{},
	hostunix.SYS_MUNMAP:    seccomp.MatchAll{},
	hostunix.SYS_NANOSLEEP: seccomp.MatchAll{},
	hostunix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(hostunix.PR_SET_VMA),
		seccomp.EqualTo(hostunix.PR_SET_VMA_ANON_NAME),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	// Used by Go's automatic GOMAXPROCS updater to read cgroup CPU limits.
	hostunix.SYS_PREAD64:         seccomp.MatchAll{},
	hostunix.SYS_READ:            seccomp.MatchAll{},
	hostunix.SYS_RESTART_SYSCALL: seccomp.MatchAll{},
	// May be used by the runtime during panic().
	hostunix.SYS_RT_SIGACTION:   seccomp.MatchAll{},
	hostunix.SYS_RT_SIGPROCMASK: seccomp.MatchAll{},
	hostunix.SYS_RT_SIGRETURN:   seccomp.MatchAll{},
	// Used by Go's automatic GOMAXPROCS updater.
	hostunix.SYS_SCHED_GETAFFINITY: seccomp.PerArg{
		seccomp.EqualTo(0),
	},
	hostunix.SYS_SCHED_YIELD: seccomp.MatchAll{},
	hostunix.SYS_SIGALTSTACK: seccomp.MatchAll{},
	hostunix.SYS_WRITE:       seccomp.MatchAll{},
})

// proxyModeFilters returns the syscalls that the filter allows only in proxy
// mode: the syscalls that open and use host sockets, and the syscalls that
// the fdbased endpoint uses for I/O on the sandbox socket.
func proxyModeFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		// connect does not constrain the destination address since it is dynamic. Address filtering is handled in Go.
		hostunix.SYS_CONNECT:     seccomp.MatchAll{},
		hostunix.SYS_GETPEERNAME: seccomp.MatchAll{},
		hostunix.SYS_GETSOCKNAME: seccomp.MatchAll{},
		hostunix.SYS_GETSOCKOPT: seccomp.PerArg{
			seccomp.AnyValue{}, // fd
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_ERROR),
		},
		hostunix.SYS_PPOLL: seccomp.MatchAll{},
		hostunix.SYS_READV: seccomp.MatchAll{},
		hostunix.SYS_RECVMMSG: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MSG_DONTWAIT),
		},
		hostunix.SYS_SENDMMSG: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MSG_DONTWAIT),
		},
		hostunix.SYS_SETSOCKOPT: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.SOL_SOCKET),
				seccomp.EqualTo(hostunix.SO_BROADCAST),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.SOL_SOCKET),
				seccomp.EqualTo(hostunix.SO_KEEPALIVE),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.IPPROTO_IPV6),
				seccomp.EqualTo(hostunix.IPV6_V6ONLY),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
				seccomp.EqualTo(hostunix.TCP_KEEPINTVL),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
				seccomp.EqualTo(hostunix.TCP_KEEPIDLE),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
				seccomp.EqualTo(hostunix.TCP_KEEPCNT),
			},
			seccomp.PerArg{
				seccomp.AnyValue{}, // fd
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
				seccomp.EqualTo(hostunix.TCP_NODELAY),
			},
		},
		hostunix.SYS_SHUTDOWN: seccomp.MatchAll{},
		hostunix.SYS_SOCKET: seccomp.Or{
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET),
				seccomp.EqualTo(hostunix.SOCK_STREAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET),
				seccomp.EqualTo(hostunix.SOCK_STREAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET),
				seccomp.EqualTo(hostunix.SOCK_DGRAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET),
				seccomp.EqualTo(hostunix.SOCK_DGRAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(hostunix.IPPROTO_UDP),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET6),
				seccomp.EqualTo(hostunix.SOCK_STREAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET6),
				seccomp.EqualTo(hostunix.SOCK_STREAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(hostunix.IPPROTO_TCP),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET6),
				seccomp.EqualTo(hostunix.SOCK_DGRAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.EqualTo(hostunix.AF_INET6),
				seccomp.EqualTo(hostunix.SOCK_DGRAM | hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
				seccomp.EqualTo(hostunix.IPPROTO_UDP),
			},
		},
		hostunix.SYS_WRITEV: seccomp.MatchAll{},
	})
}
