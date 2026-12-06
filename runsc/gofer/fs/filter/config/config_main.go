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
)

// allowedSyscalls is the set of syscalls executed by the gofer.
var allowedSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_CLOCK_GETTIME: seccomp.MatchAll{},
	hostunix.SYS_CLOSE:         seccomp.MatchAll{},
	hostunix.SYS_DUP:           seccomp.MatchAll{},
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
		// Used by flipcall.PacketWindowAllocator.Init().
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.F_ADD_SEALS),
		},
	},
	hostunix.SYS_STATX: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.MaskedEqual(hostunix.AT_EMPTY_PATH, hostunix.AT_EMPTY_PATH),
	},
	hostunix.SYS_FSYNC: seccomp.MatchAll{},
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
		// Non-private futex used for flipcall.
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAIT),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
		},
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(linux.FUTEX_WAKE),
			seccomp.AnyValue{},
			seccomp.AnyValue{},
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
	hostunix.SYS_LGETXATTR:    seccomp.MatchAll{},
	hostunix.SYS_LLISTXATTR:   seccomp.MatchAll{},
	hostunix.SYS_LREMOVEXATTR: seccomp.MatchAll{},
	hostunix.SYS_LSETXATTR:    seccomp.MatchAll{},
	hostunix.SYS_LSEEK:        seccomp.MatchAll{},
	hostunix.SYS_MADVISE:      seccomp.MatchAll{},
	hostunix.SYS_MEMFD_CREATE: seccomp.MatchAll{}, // Used by flipcall.PacketWindowAllocator.Init().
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
	hostunix.SYS_OPENAT:    seccomp.MatchAll{},
	hostunix.SYS_PPOLL:     seccomp.MatchAll{},
	hostunix.SYS_PRCTL: seccomp.PerArg{
		seccomp.EqualTo(hostunix.PR_SET_VMA),
		seccomp.EqualTo(hostunix.PR_SET_VMA_ANON_NAME),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
	},
	hostunix.SYS_PREAD64:  seccomp.MatchAll{},
	hostunix.SYS_PWRITE64: seccomp.MatchAll{},
	hostunix.SYS_READ:     seccomp.MatchAll{},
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
	hostunix.SYS_SENDMSG: seccomp.Or{
		// Used by fdchannel.Endpoint.SendFD().
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
		// Used by unet.SocketWriter.WriteVec().
		seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.MSG_DONTWAIT | hostunix.MSG_NOSIGNAL),
		},
	},
	hostunix.SYS_SHUTDOWN: seccomp.PerArg{
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.SHUT_RDWR),
	},
	hostunix.SYS_SIGALTSTACK: seccomp.MatchAll{},
	// Used by fdchannel.NewConnectedSockets().
	hostunix.SYS_SOCKETPAIR: seccomp.PerArg{
		seccomp.EqualTo(hostunix.AF_UNIX),
		seccomp.EqualTo(hostunix.SOCK_SEQPACKET | hostunix.SOCK_CLOEXEC),
		seccomp.EqualTo(0),
	},
	hostunix.SYS_WRITE: seccomp.MatchAll{},
})

var udsCommonSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_SOCKET: seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_UNIX),
			seccomp.EqualTo(hostunix.SOCK_STREAM),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_UNIX),
			seccomp.EqualTo(hostunix.SOCK_DGRAM),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_UNIX),
			seccomp.EqualTo(hostunix.SOCK_SEQPACKET),
			seccomp.EqualTo(0),
		},
	},
})

var udsOpenSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_CONNECT:   seccomp.MatchAll{},
	hostunix.SYS_SETREUID:  seccomp.MatchAll{},
	hostunix.SYS_SETREGID:  seccomp.MatchAll{},
	hostunix.SYS_SETGROUPS: seccomp.MatchAll{},
})

var udsCreateSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_ACCEPT4: seccomp.MatchAll{},
	hostunix.SYS_BIND:    seccomp.MatchAll{},
	// The gofer sets the mode and the owner of a socket that it binds, and
	// removes the socket if a later step fails.
	hostunix.SYS_FCHMOD: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
	},
	hostunix.SYS_FCHOWNAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.AT_EMPTY_PATH | hostunix.AT_SYMLINK_NOFOLLOW),
	},
	hostunix.SYS_LISTEN: seccomp.MatchAll{},
	hostunix.SYS_UNLINKAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
})

// hostFSReadSyscalls are the syscalls with which the gofer reads directories,
// symlinks and the metadata of host files, and sets the size of a file.
var hostFSReadSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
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
	hostunix.SYS_FSTATFS: seccomp.MatchAll{},
	// Used by flipcall.PacketWindowAllocator.Allocate() for the channels of
	// a lisafs connection, and to change the size of a host file.
	hostunix.SYS_FTRUNCATE:  seccomp.MatchAll{},
	hostunix.SYS_GETDENTS64: seccomp.MatchAll{},
	hostunix.SYS_READLINKAT: seccomp.MatchAll{},
})

// hostFSReadWriteExistingFilesSyscalls are the syscalls with which the gofer
// changes the metadata of host files and allocates space for them.
func hostFSReadWriteExistingFilesSyscalls(procSelfFD uint32) seccomp.SyscallRules {
	return seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_FALLOCATE: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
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
		hostunix.SYS_FCHOWNAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.AT_EMPTY_PATH | hostunix.AT_SYMLINK_NOFOLLOW),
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
		hostunix.SYS_UTIMENSAT: seccomp.PerArg{
			seccomp.NonNegativeFD{},
			seccomp.EqualTo(0),
			seccomp.AnyValue{},
			seccomp.EqualTo(0),
		},
	})
}

var atFDCWD = hostunix.AT_FDCWD

// hostFSReadWriteSyscalls are the syscalls with which the gofer makes
// directories, symlinks, hard links and whiteouts, and renames and removes
// host files. The gofer makes them only for a writable connection whose root
// is a directory or a symlink.
var hostFSReadWriteSyscalls = seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
	hostunix.SYS_LINKAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.EqualTo(0),
	},
	hostunix.SYS_MKDIRAT: seccomp.MatchAll{},
	// Allow creating only regular files and (0, 0) character device whiteouts.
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
	// The gofer opens the parent directory of a symlink or of the target of
	// a hard link.
	hostunix.SYS_OPENAT2: seccomp.PerArg{
		seccomp.EqualTo(uintptr(atFDCWD)),
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.SizeofOpenHow),
	},
	hostunix.SYS_RENAMEAT2: seccomp.MatchAll{},
	hostunix.SYS_SYMLINKAT: seccomp.MatchAll{},
	hostunix.SYS_UNLINKAT:  seccomp.MatchAll{},
	hostunix.SYS_UTIMENSAT: seccomp.PerArg{
		seccomp.NonNegativeFD{},
		seccomp.AnyValue{},
		seccomp.AnyValue{},
		seccomp.EqualTo(hostunix.AT_SYMLINK_NOFOLLOW),
	},
})
