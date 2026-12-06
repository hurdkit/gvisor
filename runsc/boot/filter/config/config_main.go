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

package config

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/seccomp/precompiledseccomp"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

// allowedSyscalls is the set of syscalls executed by the Sentry to the host OS.
var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
	hostunix.SYS_CLOSE:         seccomp.MatchAll{},
	hostunix.SYS_DUP:           seccomp.MatchAll{},
	hostunix.SYS_DUP3: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.O_CLOEXEC),
	},
	hostunix.SYS_EPOLL_CREATE1: seccomp.MatchAll{},
	hostunix.SYS_EPOLL_CTL:     seccomp.MatchAll{},
	hostunix.SYS_EPOLL_PWAIT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	// eventfd2(2) must create an empty counter, with one of these flag values:
	// 0 or EFD_NONBLOCK from gVisor code, or EFD_CLOEXEC|EFD_NONBLOCK from the
	// Go runtime network poller.
	hostunix.SYS_EVENTFD2: seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(0), /* initval */
			seccomp.EqualTo(0), /* flags */
		},
		seccomp.PerArg{
			seccomp.EqualTo(0),                     /* initval */
			seccomp.EqualTo(hostunix.EFD_NONBLOCK), /* flags */
		},
		seccomp.PerArg{
			seccomp.EqualTo(0), /* initval */
			seccomp.EqualTo(hostunix.EFD_CLOEXEC | hostunix.EFD_NONBLOCK), /* flags */
		},
	},
	hostunix.SYS_EXIT:       seccomp.MatchAll{},
	hostunix.SYS_EXIT_GROUP: seccomp.MatchAll{},
	hostunix.SYS_FALLOCATE: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{}, /* fd */
			seccomp.EqualTo(0), /* mode */
		},
		seccomp.PerArg{
			seccomp.AnyValue{}, /* fd */
			seccomp.EqualTo(hostunix.FALLOC_FL_PUNCH_HOLE | hostunix.FALLOC_FL_KEEP_SIZE), /* mode */
		},
	},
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
	hostunix.SYS_FSTAT: seccomp.MatchAll{},
	hostunix.SYS_FSTATFS: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
	},
	hostunix.SYS_FSYNC:     seccomp.MatchAll{},
	hostunix.SYS_FDATASYNC: seccomp.MatchAll{},
	hostunix.SYS_FTRUNCATE: seccomp.MatchAll{},
	hostunix.SYS_FUTEX: seccomp.PerArg{
		seccomp.AnyValue{},
		// Allow any combination of FUTEX_{WAIT,WAKE,PRIVATE_FLAG}, but no other.
		// Non-private variants are included for flipcall support. They are
		// otherwise unnecessary, as the sentry will use only private futexes
		// internally.
		seccomp.BitsAllowlist(
			linux.FUTEX_WAIT | linux.FUTEX_WAKE | linux.FUTEX_PRIVATE_FLAG,
		),
	},
	// getcpu is used by some versions of the Go runtime and by the hostcpu
	// package on arm64.
	hostunix.SYS_GETCPU: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
		seccomp.EqualTo(0),
	},
	hostunix.SYS_GETPID:    seccomp.MatchAll{},
	hostunix.SYS_GETRANDOM: seccomp.MatchAll{},
	hostunix.SYS_GETSOCKOPT: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_DOMAIN),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_TYPE),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_ERROR),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_SNDBUF),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_PASSCRED),
		},
	},
	hostunix.SYS_GETTID:       seccomp.MatchAll{},
	hostunix.SYS_GETTIMEOFDAY: seccomp.MatchAll{},
	hostunix.SYS_IOCTL: seccomp.Or{
		// These commands are needed for host FD.
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.FIONREAD),
			seccomp.AnyValue{}, /* int* */
		},
		// These commands are needed for terminal support, but we only allow
		// setting/getting termios and winsize.
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCGETS),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETS),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSF),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSW),
			seccomp.AnyValue{}, /* termios struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCGETS2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETS2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSF2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TCSETSW2),
			seccomp.AnyValue{}, /* termios2 struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TIOCSWINSZ),
			seccomp.AnyValue{}, /* winsize struct */
		},
		seccomp.PerArg{
			seccomp.NonNegativeFD{}, /* fd */
			seccomp.EqualTo(linux.TIOCGWINSZ),
			seccomp.AnyValue{}, /* winsize struct */
		},
	},
	hostunix.SYS_IO_SETUP:     seccomp.MatchAll{},
	hostunix.SYS_IO_DESTROY:   seccomp.MatchAll{},
	hostunix.SYS_IO_GETEVENTS: seccomp.MatchAll{},
	hostunix.SYS_IO_SUBMIT:    seccomp.MatchAll{},
	hostunix.SYS_LSEEK:        seccomp.MatchAll{},
	hostunix.SYS_MADVISE:      seccomp.MatchAll{},
	hostunix.SYS_MEMBARRIER: seccomp.PerArg{
		seccomp.EqualTo(linux.MEMBARRIER_CMD_GLOBAL),
		seccomp.EqualTo(0),
	},
	hostunix.SYS_MEMFD_CREATE: seccomp.PerArg{
		seccomp.AnyValue{}, /* name */
		seccomp.EqualTo(0), /* flags */
	},
	hostunix.SYS_MINCORE: seccomp.MatchAll{},
	hostunix.SYS_MLOCK:   seccomp.MatchAll{},
	hostunix.SYS_MMAP: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_SHARED),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_SHARED | hostunix.MAP_FIXED),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_PRIVATE),
		},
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
			seccomp.EqualTo(hostunix.MAP_PRIVATE | hostunix.MAP_ANONYMOUS | hostunix.MAP_STACK),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MAP_PRIVATE | hostunix.MAP_ANONYMOUS | hostunix.MAP_NORESERVE),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.PROT_WRITE | hostunix.PROT_READ),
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
	hostunix.SYS_MUNLOCK:   seccomp.MatchAll{},
	hostunix.SYS_MUNMAP:    seccomp.MatchAll{},
	hostunix.SYS_NANOSLEEP: seccomp.MatchAll{},
	hostunix.SYS_PPOLL:     seccomp.MatchAll{},
	hostunix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(hostunix.PR_SET_VMA),
		seccomp.EqualTo(hostunix.PR_SET_VMA_ANON_NAME),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	hostunix.SYS_PREAD64:  seccomp.MatchAll{},
	hostunix.SYS_PREADV2:  seccomp.MatchAll{},
	hostunix.SYS_PWRITE64: seccomp.MatchAll{},
	hostunix.SYS_PWRITEV2: seccomp.MatchAll{},
	hostunix.SYS_READ:     seccomp.MatchAll{},
	hostunix.SYS_READV:    seccomp.MatchAll{}, // Used by TAP/TUN fdbased links.
	hostunix.SYS_RECVMSG: seccomp.Or{
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MSG_DONTWAIT | hostunix.MSG_TRUNC),
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MSG_DONTWAIT | hostunix.MSG_TRUNC | hostunix.MSG_PEEK),
		},
	},
	hostunix.SYS_RECVMMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(fdbased.MaxMsgsPerRecv),
		seccomp.EqualTo(hostunix.MSG_DONTWAIT),
		seccomp.EqualTo(0),
	},
	hostunix.SYS_SENDMMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.MSG_DONTWAIT),
	},
	hostunix.SYS_RESTART_SYSCALL: seccomp.MatchAll{},
	hostunix.SYS_RT_SIGACTION:    seccomp.MatchAll{},
	hostunix.SYS_RT_SIGPROCMASK:  seccomp.MatchAll{},
	hostunix.SYS_RT_SIGRETURN:    seccomp.MatchAll{},
	hostunix.SYS_SCHED_YIELD:     seccomp.MatchAll{},
	hostunix.SYS_SENDMSG: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.MSG_DONTWAIT | hostunix.MSG_NOSIGNAL),
	},
	hostunix.SYS_SHUTDOWN: seccomp.Or{
		// Used by fs/host to shutdown host sockets.
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(hostunix.SHUT_RD)},
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(hostunix.SHUT_WR)},
		// Used by unet to shutdown connections.
		seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(hostunix.SHUT_RDWR)},
	},
	hostunix.SYS_SIGALTSTACK: seccomp.MatchAll{},
	hostunix.SYS_STATX: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.MaskedEqual(hostunix.AT_EMPTY_PATH, hostunix.AT_EMPTY_PATH),
	},
	hostunix.SYS_TEE: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(1),                          /* len */
		seccomp.EqualTo(hostunix.SPLICE_F_NONBLOCK), /* flags */
	},
	hostunix.SYS_UTIMENSAT: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(0), /* null pathname */
		seccomp.AnyValue{},
		seccomp.EqualTo(0), /* flags */
	},
	hostunix.SYS_WRITE: seccomp.MatchAll{},
	// For rawfile.NonBlockingWriteIovec.
	hostunix.SYS_WRITEV: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.GreaterThan(0),
	},
})

func controlServerFilters(fd uint32) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_ACCEPT4: seccomp.PerArg{
			seccomp.EqualTo(fd),
		},
		hostunix.SYS_LISTEN: seccomp.PerArg{
			seccomp.EqualTo(fd),
			seccomp.EqualTo(16 /* unet.backlog */),
		},
		hostunix.SYS_GETSOCKOPT: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOL_SOCKET),
			seccomp.EqualTo(hostunix.SO_PEERCRED),
		},
	})
}

// selfPIDFilters contains syscall filters that depend on the process's PID.
func selfPIDFilters(pid uint64) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_TGKILL: seccomp.PerArg{
			seccomp.EqualTo(pid),
		},
	})
}

// cpuProfilerFilters contains the timer syscalls that the Go runtime makes
// while it collects a CPU profile.
func cpuProfilerFilters() seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_SETITIMER: seccomp.MatchAll{},
		hostunix.SYS_TIMER_CREATE: seccomp.PerArg{
			seccomp.EqualTo(hostunix.CLOCK_THREAD_CPUTIME_ID), /* which */
			seccomp.AnyValue{}, /* sevp */
			seccomp.AnyValue{}, /* timerid */
		},
		hostunix.SYS_TIMER_DELETE: seccomp.MatchAll{},
		hostunix.SYS_TIMER_SETTIME: seccomp.PerArg{
			seccomp.AnyValue{}, /* timerid */
			seccomp.EqualTo(0), /* flags */
			seccomp.AnyValue{}, /* new_value */
			seccomp.EqualTo(0), /* old_value */
		},
	})
}

// hostFilesystemFilters returns the syscalls that directfs needs for the given
// access to the host filesystem.
func hostFilesystemFilters(access HostFSAccess, vars precompiledseccomp.Values) seccomp.SyscallRules {
	// procSelfFD is the directory FD through which directfs reopens host FDs
	// by following their magic links (see gofer.SetProcSelfFD).
	procSelfFD := vars[procSelfFDVarName]
	// Below HostFSReadWrite, openat(2) on a directory FD can only look up a
	// file that exists.
	openChildFlags := seccomp.MaskedEqual(
		hostunix.O_ACCMODE|hostunix.O_CREAT|hostunix.O_TRUNC|(hostunix.O_TMPFILE&^hostunix.O_DIRECTORY)|hostunix.O_NOFOLLOW,
		hostunix.O_RDONLY|hostunix.O_NOFOLLOW,
	)
	if access >= HostFSReadWrite {
		openChildFlags = seccomp.MaskedEqual(hostunix.O_NOFOLLOW, hostunix.O_NOFOLLOW)
	}
	// Directfs allows FD-based filesystem syscalls. We deny these syscalls with
	// negative FD values (like AT_FDCWD or invalid FD numbers). We try to be as
	// restrictive as possible because any restriction here improves security. We
	// don't know what set of arguments will trigger a future vulnerability.
	rules := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_GETDENTS64: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_OPENAT: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				openChildFlags,
				seccomp.AnyValue{},
			},
			// Magic links must be followed to reopen host FDs; nothing is
			// created through them. The access mode is not restricted: the
			// Sentry reopens a file for writing before it checks that the
			// mount is writable, and it can write to a special file on a
			// read-only mount.
			seccomp.PerArg{
				seccomp.EqualTo(procSelfFD),
				seccomp.AnyValue{},
				seccomp.MaskedEqual(hostunix.O_CREAT|(hostunix.O_TMPFILE&^hostunix.O_DIRECTORY), 0),
				seccomp.AnyValue{},
			},
		},
		hostunix.SYS_READLINKAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_STATX: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.AT_SYMLINK_NOFOLLOW | hostunix.AT_NO_AUTOMOUNT),
		},
		archFstatAtSysNo(): seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_FGETXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_FLISTXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_FREMOVEXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_FSETXATTR: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	})
	if access < HostFSReadWriteExistingFiles {
		return rules
	}
	rules.Merge(seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_FCHOWNAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.AT_EMPTY_PATH | hostunix.AT_SYMLINK_NOFOLLOW),
		},
		hostunix.SYS_FCHMOD: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_FCHMODAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	}))
	if access < HostFSReadWrite {
		return rules
	}
	return rules.Merge(seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		// Directfs gives a path to utimensat(2) only for a symlink.
		hostunix.SYS_UTIMENSAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_UNLINKAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_LINKAT: seccomp.PerArg{
			seccomp.EqualTo(procSelfFD),
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.AT_SYMLINK_FOLLOW),
		},
		hostunix.SYS_MKDIRAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		// Allow creating only regular files and (0, 0) character device
		// whiteouts.
		hostunix.SYS_MKNODAT: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(hostunix.S_IFMT, hostunix.S_IFREG),
				seccomp.EqualTo(0),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.AnyValue{},
				seccomp.MaskedEqual(hostunix.S_IFMT, hostunix.S_IFCHR),
				seccomp.EqualTo(0),
			},
		},
		hostunix.SYS_SYMLINKAT: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
		},
		hostunix.SYS_RENAMEAT2: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
	}))
}
