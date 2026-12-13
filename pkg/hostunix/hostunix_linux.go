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

//go:build !hurd

package hostunix

import (
	"golang.org/x/sys/unix"
	"syscall"
	"unsafe"
)

// ErrNotSupported mirrors the Hurd shim's ENOSYS alias. On Linux,
// unsupported operations are those the shim itself stubs; host code
// checks ErrNotSupported only on Hurd paths. Keep the value equal
// to ENOSYS on both OSes for uniform handling.
var ErrNotSupported = unix.ENOSYS

// Type aliases keep host code identical across OSes. Only the
// subset used by ported host packages is aliased here; extend as
// Phase 1 migrates each package from x/sys/unix to hostunix.

type Errno = unix.Errno

type Signal = unix.Signal

type WaitStatus = unix.WaitStatus

type Iovec = unix.Iovec

type Msghdr = unix.Msghdr

type Cmsghdr = unix.Cmsghdr

type Stat_t = unix.Stat_t

type Statfs_t = unix.Statfs_t

type Timespec = unix.Timespec

type Timeval = unix.Timeval

type Winsize = unix.Winsize

type Termios = unix.Termios

type PollFd = unix.PollFd

type Sockaddr = unix.Sockaddr

type SockaddrUnix = unix.SockaddrUnix

type SockaddrInet4 = unix.SockaddrInet4

type SockaddrInet6 = unix.SockaddrInet6

type SockaddrLinklayer = unix.SockaddrLinklayer

type Utsname = unix.Utsname

type Flock_t = unix.Flock_t

type Rusage = unix.Rusage

type EpollEvent = unix.EpollEvent

type SocketControlMessage = unix.SocketControlMessage

type CapUserHeader = unix.CapUserHeader

type CapUserData = unix.CapUserData

type PerfEventAttr = unix.PerfEventAttr

type IoContext struct{ _ [0]byte } // x/sys/unix AIOContext shape differs; hurd stub is empty

type OpenHow = unix.OpenHow

// ProcAttr is not part of x/sys/unix; Hurd shim aliases stdlib.
// On Linux there is no equivalent used by ported packages yet.

// Errno constants.

const (
	EPERM           = unix.EPERM
	ENOENT          = unix.ENOENT
	ESRCH           = unix.ESRCH
	EINTR           = unix.EINTR
	EIO             = unix.EIO
	ENXIO           = unix.ENXIO
	E2BIG           = unix.E2BIG
	ENOEXEC         = unix.ENOEXEC
	EBADF           = unix.EBADF
	ECHILD          = unix.ECHILD
	EAGAIN          = unix.EAGAIN
	ENOMEM          = unix.ENOMEM
	EACCES          = unix.EACCES
	EFAULT          = unix.EFAULT
	EBUSY           = unix.EBUSY
	EEXIST          = unix.EEXIST
	ENOTBLK         = unix.ENOTBLK
	ENOLINK         = unix.ENOLINK
	EXDEV           = unix.EXDEV
	ENODEV          = unix.ENODEV
	ENOTDIR         = unix.ENOTDIR
	EISDIR          = unix.EISDIR
	EINVAL          = unix.EINVAL
	ENFILE          = unix.ENFILE
	EMFILE          = unix.EMFILE
	ENOTTY          = unix.ENOTTY
	ETXTBSY         = unix.ETXTBSY
	EFBIG           = unix.EFBIG
	ENOSPC          = unix.ENOSPC
	ESPIPE          = unix.ESPIPE
	EROFS           = unix.EROFS
	EMLINK          = unix.EMLINK
	EPIPE           = unix.EPIPE
	EDOM            = unix.EDOM
	ERANGE          = unix.ERANGE
	ENAMETOOLONG    = unix.ENAMETOOLONG
	ENOLCK          = unix.ENOLCK
	ENOSYS          = unix.ENOSYS
	ENOTEMPTY       = unix.ENOTEMPTY
	ELOOP           = unix.ELOOP
	ENOMSG          = unix.ENOMSG
	EIDRM           = unix.EIDRM
	ENOSTR          = unix.ENOSTR
	ENODATA         = unix.ENODATA
	ETIME           = unix.ETIME
	ENOSR           = unix.ENOSR
	EREMOTE         = unix.EREMOTE
	EREMOTEIO       = unix.EREMOTEIO
	EPROTO          = unix.EPROTO
	EMULTIHOP       = unix.EMULTIHOP
	EBADMSG         = unix.EBADMSG
	EOVERFLOW       = unix.EOVERFLOW
	EILSEQ          = unix.EILSEQ
	EUSERS          = unix.EUSERS
	ENOTSOCK        = unix.ENOTSOCK
	EDESTADDRREQ    = unix.EDESTADDRREQ
	EMSGSIZE        = unix.EMSGSIZE
	EPROTOTYPE      = unix.EPROTOTYPE
	ENOPROTOOPT     = unix.ENOPROTOOPT
	EPROTONOSUPPORT = unix.EPROTONOSUPPORT
	ESOCKTNOSUPPORT = unix.ESOCKTNOSUPPORT
	EOPNOTSUPP      = unix.EOPNOTSUPP
	EPFNOSUPPORT    = unix.EPFNOSUPPORT
	EAFNOSUPPORT    = unix.EAFNOSUPPORT
	EADDRINUSE      = unix.EADDRINUSE
	EADDRNOTAVAIL   = unix.EADDRNOTAVAIL
	ENETDOWN        = unix.ENETDOWN
	ENETUNREACH     = unix.ENETUNREACH
	ENETRESET       = unix.ENETRESET
	ECONNABORTED    = unix.ECONNABORTED
	ECONNRESET      = unix.ECONNRESET
	ENOBUFS         = unix.ENOBUFS
	EISCONN         = unix.EISCONN
	ENOTCONN        = unix.ENOTCONN
	ESHUTDOWN       = unix.ESHUTDOWN
	ETOOMANYREFS    = unix.ETOOMANYREFS
	ETIMEDOUT       = unix.ETIMEDOUT
	ECONNREFUSED    = unix.ECONNREFUSED
	EHOSTDOWN       = unix.EHOSTDOWN
	EHOSTUNREACH    = unix.EHOSTUNREACH
	EALREADY        = unix.EALREADY
	EINPROGRESS     = unix.EINPROGRESS
	ESTALE          = unix.ESTALE
	EDQUOT          = unix.EDQUOT
	ECANCELED       = unix.ECANCELED
	EOWNERDEAD      = unix.EOWNERDEAD
	ENOTRECOVERABLE = unix.ENOTRECOVERABLE
	EWOULDBLOCK     = unix.EWOULDBLOCK
	EDEADLOCK       = unix.EDEADLOCK
)

// Open flags.

const (
	O_RDONLY       = unix.O_RDONLY
	O_WRONLY       = unix.O_WRONLY
	O_RDWR         = unix.O_RDWR
	O_ACCMODE      = unix.O_ACCMODE
	O_APPEND       = unix.O_APPEND
	O_CREATE       = O_CREAT
	O_CREAT        = unix.O_CREAT
	O_EXCL         = unix.O_EXCL
	O_SYNC         = unix.O_SYNC
	O_TRUNC        = unix.O_TRUNC
	O_NONBLOCK     = unix.O_NONBLOCK
	O_CLOEXEC      = unix.O_CLOEXEC
	O_NOFOLLOW     = unix.O_NOFOLLOW
	O_DIRECTORY    = unix.O_DIRECTORY
	O_NOFOLLOW_ANY = O_NOFOLLOW
	O_PATH         = unix.O_PATH
	O_TMPFILE      = unix.O_TMPFILE
	O_NOCTTY       = unix.O_NOCTTY
	O_LARGEFILE    = unix.O_LARGEFILE
)

// File mode.

const (
	S_IFMT   = unix.S_IFMT
	S_IFSOCK = unix.S_IFSOCK
	S_IFLNK  = unix.S_IFLNK
	S_IFREG  = unix.S_IFREG
	S_IFBLK  = unix.S_IFBLK
	S_IFDIR  = unix.S_IFDIR
	S_IFCHR  = unix.S_IFCHR
	S_IFIFO  = unix.S_IFIFO
	S_ISUID  = unix.S_ISUID
	S_ISGID  = unix.S_ISGID
	S_ISVTX  = unix.S_ISVTX
	S_IRWXU  = unix.S_IRWXU
	S_IRUSR  = unix.S_IRUSR
	S_IWUSR  = unix.S_IWUSR
	S_IXUSR  = unix.S_IXUSR
	S_IRWXG  = unix.S_IRWXG
	S_IRGRP  = unix.S_IRGRP
	S_IWGRP  = unix.S_IWGRP
	S_IXGRP  = unix.S_IXGRP
	S_IRWXO  = unix.S_IRWXO
	S_IROTH  = unix.S_IROTH
	S_IWOTH  = unix.S_IWOTH
	S_IXOTH  = unix.S_IXOTH
)

// mmap.

const (
	PROT_NONE        = unix.PROT_NONE
	PROT_READ        = unix.PROT_READ
	PROT_WRITE       = unix.PROT_WRITE
	PROT_EXEC        = unix.PROT_EXEC
	PROT_GROWSDOWN   = unix.PROT_GROWSDOWN
	PROT_GROWSUP     = unix.PROT_GROWSUP
	MAP_SHARED       = unix.MAP_SHARED
	MAP_PRIVATE      = unix.MAP_PRIVATE
	MAP_FIXED        = unix.MAP_FIXED
	MAP_ANONYMOUS    = unix.MAP_ANONYMOUS
	MAP_32BIT        = unix.MAP_32BIT
	MAP_POPULATE     = unix.MAP_POPULATE
	MAP_STACK        = unix.MAP_STACK
	MAP_LOCKED       = unix.MAP_LOCKED
	MAP_NORESERVE    = unix.MAP_NORESERVE
	MAP_GROWSDOWN    = unix.MAP_GROWSDOWN
	MAP_DENYWRITE    = unix.MAP_DENYWRITE
	MAP_EXECUTABLE   = unix.MAP_EXECUTABLE
	MS_ASYNC         = unix.MS_ASYNC
	MS_SYNC          = unix.MS_SYNC
	MS_INVALIDATE    = unix.MS_INVALIDATE
	MADV_NORMAL      = unix.MADV_NORMAL
	MADV_RANDOM      = unix.MADV_RANDOM
	MADV_SEQUENTIAL  = unix.MADV_SEQUENTIAL
	MADV_WILLNEED    = unix.MADV_WILLNEED
	MADV_DONTNEED    = unix.MADV_DONTNEED
	MADV_FREE        = unix.MADV_FREE
	MADV_REMOVE      = unix.MADV_REMOVE
	MADV_DONTFORK    = unix.MADV_DONTFORK
	MADV_DOFORK      = unix.MADV_DOFORK
	MADV_MERGEABLE   = unix.MADV_MERGEABLE
	MADV_UNMERGEABLE = unix.MADV_UNMERGEABLE
)

// Sockets.

const (
	AF_UNSPEC        = unix.AF_UNSPEC
	AF_UNIX          = unix.AF_UNIX
	AF_INET          = unix.AF_INET
	AF_INET6         = unix.AF_INET6
	AF_NETLINK       = unix.AF_NETLINK
	AF_PACKET        = unix.AF_PACKET
	SOCK_STREAM      = unix.SOCK_STREAM
	SOCK_DGRAM       = unix.SOCK_DGRAM
	SOCK_SEQPACKET   = unix.SOCK_SEQPACKET
	SOCK_RAW         = unix.SOCK_RAW
	SOCK_NONBLOCK    = unix.SOCK_NONBLOCK
	SOCK_CLOEXEC     = unix.SOCK_CLOEXEC
	SOL_SOCKET       = unix.SOL_SOCKET
	SO_REUSEADDR     = unix.SO_REUSEADDR
	SO_BROADCAST     = unix.SO_BROADCAST
	SO_SNDBUF        = unix.SO_SNDBUF
	SO_RCVBUF        = unix.SO_RCVBUF
	SO_SNDTIMEO      = unix.SO_SNDTIMEO
	SO_RCVTIMEO      = unix.SO_RCVTIMEO
	SO_ERROR         = unix.SO_ERROR
	SO_TYPE          = unix.SO_TYPE
	SO_PEERCRED      = unix.SO_PEERCRED
	MSG_OOB          = unix.MSG_OOB
	MSG_PEEK         = unix.MSG_PEEK
	MSG_DONTWAIT     = unix.MSG_DONTWAIT
	MSG_WAITALL      = unix.MSG_WAITALL
	MSG_CMSG_CLOEXEC = unix.MSG_CMSG_CLOEXEC
	MSG_NOSIGNAL     = unix.MSG_NOSIGNAL
	SCM_RIGHTS       = unix.SCM_RIGHTS
	SHUT_RD          = unix.SHUT_RD
	SHUT_WR          = unix.SHUT_WR
	SHUT_RDWR        = unix.SHUT_RDWR
	SCM_CREDENTIALS  = unix.SCM_CREDENTIALS
)

// Signals.

const (
	SIGHUP    = unix.SIGHUP
	SIGINT    = unix.SIGINT
	SIGQUIT   = unix.SIGQUIT
	SIGILL    = unix.SIGILL
	SIGTRAP   = unix.SIGTRAP
	SIGABRT   = unix.SIGABRT
	SIGBUS    = unix.SIGBUS
	SIGFPE    = unix.SIGFPE
	SIGKILL   = unix.SIGKILL
	SIGUSR1   = unix.SIGUSR1
	SIGSEGV   = unix.SIGSEGV
	SIGUSR2   = unix.SIGUSR2
	SIGPIPE   = unix.SIGPIPE
	SIGALRM   = unix.SIGALRM
	SIGTERM   = unix.SIGTERM
	SIGCHLD   = unix.SIGCHLD
	SIGCONT   = unix.SIGCONT
	SIGSTOP   = unix.SIGSTOP
	SIGTSTP   = unix.SIGTSTP
	SIGTTIN   = unix.SIGTTIN
	SIGTTOU   = unix.SIGTTOU
	SIGURG    = unix.SIGURG
	SIGXCPU   = unix.SIGXCPU
	SIGXFSZ   = unix.SIGXFSZ
	SIGVTALRM = unix.SIGVTALRM
	SIGPROF   = unix.SIGPROF
	SIGWINCH  = unix.SIGWINCH
	SIGIO     = unix.SIGIO
	SIGSYS    = unix.SIGSYS
	SIGRTMIN  = Signal(34)
	SIGRTMAX  = Signal(64)
)

// Poll / at / misc.

const (
	POLLIN              = unix.POLLIN
	POLLPRI             = unix.POLLPRI
	POLLOUT             = unix.POLLOUT
	POLLERR             = unix.POLLERR
	POLLHUP             = unix.POLLHUP
	POLLNVAL            = unix.POLLNVAL
	POLLRDNORM          = 0x40
	POLLRDBAND          = 0x80
	POLLWRNORM          = 0x100
	POLLWRBAND          = 0x200
	AT_FDCWD            = unix.AT_FDCWD
	AT_SYMLINK_NOFOLLOW = unix.AT_SYMLINK_NOFOLLOW
	AT_SYMLINK_FOLLOW   = unix.AT_SYMLINK_FOLLOW
	AT_REMOVEDIR        = unix.AT_REMOVEDIR
	AT_EACCESS          = unix.AT_EACCESS
	AT_EMPTY_PATH       = unix.AT_EMPTY_PATH
	F_GETFD             = unix.F_GETFD
	F_SETFD             = unix.F_SETFD
	F_GETFL             = unix.F_GETFL
	F_SETFL             = unix.F_SETFL
	F_DUPFD             = unix.F_DUPFD
	F_DUPFD_CLOEXEC     = unix.F_DUPFD_CLOEXEC
	FD_CLOEXEC          = unix.FD_CLOEXEC
	WALL                = unix.WALL
	WUNTRACED           = unix.WUNTRACED
	WCONTINUED          = unix.WCONTINUED
	WNOHANG             = unix.WNOHANG
	AI_PASSIVE          = 0x1
	AI_CANONNAME        = 0x2
	AI_NUMERICHOST      = 0x4
	AI_ADDRCONFIG       = 0x20
	NI_MAXHOST          = 1025
	NI_MAXSERV          = 32
	RUSAGE_SELF         = unix.RUSAGE_SELF
	RUSAGE_CHILDREN     = unix.RUSAGE_CHILDREN
	RLIMIT_CPU          = unix.RLIMIT_CPU
	RLIMIT_FSIZE        = unix.RLIMIT_FSIZE
	RLIMIT_DATA         = unix.RLIMIT_DATA
	RLIMIT_STACK        = unix.RLIMIT_STACK
	RLIMIT_CORE         = unix.RLIMIT_CORE
	RLIMIT_NOFILE       = unix.RLIMIT_NOFILE
	RLIMIT_AS           = unix.RLIMIT_AS
	RLIMIT_NPROC        = unix.RLIMIT_NPROC
	HOST_NAME_MAX       = 64
	PATH_MAX            = 4096
	UIO_MAXIOV          = 1024
	NAME_MAX            = unix.NAME_MAX
	ICANON              = unix.ICANON
	ECHO                = unix.ECHO
	ECHOE               = unix.ECHOE
	TCGETS              = unix.TCGETS
	TCSETS              = unix.TCSETS
	TIOCGWINSZ          = unix.TIOCGWINSZ
	SIOCGIFMTU          = unix.SIOCGIFMTU
	SEEK_SET            = unix.SEEK_SET
	SEEK_CUR            = unix.SEEK_CUR
	SEEK_END            = unix.SEEK_END
	SEEK_DATA           = unix.SEEK_DATA
	SEEK_HOLE           = unix.SEEK_HOLE
)

// Syscall numbers (Linux values; Hurd shim defines -1 stubs).

const (
	SYS_MMAP              = unix.SYS_MMAP
	SYS_MUNMAP            = unix.SYS_MUNMAP
	SYS_READ              = unix.SYS_READ
	SYS_WRITE             = unix.SYS_WRITE
	SYS_IOCTL             = unix.SYS_IOCTL
	SYS_FUTEX             = unix.SYS_FUTEX
	SYS_EVENTFD           = unix.SYS_EVENTFD
	SYS_EVENTFD2          = unix.SYS_EVENTFD2
	SYS_MEMFD_CREATE      = unix.SYS_MEMFD_CREATE
	SYS_PPOLL             = unix.SYS_PPOLL
	SYS_EPOLL_PWAIT       = unix.SYS_EPOLL_PWAIT
	SYS_EPOLL_CREATE      = unix.SYS_EPOLL_CREATE
	SYS_EPOLL_CREATE1     = unix.SYS_EPOLL_CREATE1
	SYS_EPOLL_CTL         = unix.SYS_EPOLL_CTL
	SYS_EPOLL_WAIT        = unix.SYS_EPOLL_WAIT
	SYS_MPROTECT          = unix.SYS_MPROTECT
	SYS_MREMAP            = unix.SYS_MREMAP
	SYS_MADVISE           = unix.SYS_MADVISE
	SYS_MSYNC             = unix.SYS_MSYNC
	SYS_MINCORE           = unix.SYS_MINCORE
	SYS_MLOCK             = unix.SYS_MLOCK
	SYS_MUNLOCK           = unix.SYS_MUNLOCK
	SYS_MLOCKALL          = unix.SYS_MLOCKALL
	SYS_MUNLOCKALL        = unix.SYS_MUNLOCKALL
	SYS_PREAD             = 17 // Linux amd64 number (x/sys omits)
	SYS_PREADV            = unix.SYS_PREADV
	SYS_PWRITE            = 18 // Linux amd64 number (x/sys omits)
	SYS_PWRITEV           = unix.SYS_PWRITEV
	SYS_READV             = unix.SYS_READV
	SYS_WRITEV            = unix.SYS_WRITEV
	SYS_SENDMSG           = unix.SYS_SENDMSG
	SYS_RECVMSG           = unix.SYS_RECVMSG
	SYS_SENDMMSG          = unix.SYS_SENDMMSG
	SYS_RECVMMSG          = unix.SYS_RECVMMSG
	SYS_SENDTO            = unix.SYS_SENDTO
	SYS_RECVFROM          = unix.SYS_RECVFROM
	SYS_FCNTL             = unix.SYS_FCNTL
	SYS_OPENAT            = unix.SYS_OPENAT
	SYS_OPENAT2           = unix.SYS_OPENAT2
	SYS_NEWFSTATAT        = unix.SYS_NEWFSTATAT
	SYS_FSTAT             = unix.SYS_FSTAT
	SYS_STAT              = unix.SYS_STAT
	SYS_LSTAT             = unix.SYS_LSTAT
	SYS_GETPID            = unix.SYS_GETPID
	SYS_GETTID            = unix.SYS_GETTID
	SYS_GETUID            = unix.SYS_GETUID
	SYS_GETEUID           = unix.SYS_GETEUID
	SYS_GETGID            = unix.SYS_GETGID
	SYS_GETEGID           = unix.SYS_GETEGID
	SYS_GETPPID           = unix.SYS_GETPPID
	SYS_SETSOCKOPT        = unix.SYS_SETSOCKOPT
	SYS_GETSOCKOPT        = unix.SYS_GETSOCKOPT
	SYS_SOCKET            = unix.SYS_SOCKET
	SYS_SOCKETPAIR        = unix.SYS_SOCKETPAIR
	SYS_BIND              = unix.SYS_BIND
	SYS_LISTEN            = unix.SYS_LISTEN
	SYS_ACCEPT            = unix.SYS_ACCEPT
	SYS_ACCEPT4           = unix.SYS_ACCEPT4
	SYS_CONNECT           = unix.SYS_CONNECT
	SYS_SHUTDOWN          = unix.SYS_SHUTDOWN
	SYS_GETSOCKNAME       = unix.SYS_GETSOCKNAME
	SYS_GETPEERNAME       = unix.SYS_GETPEERNAME
	SYS_CLOSE             = unix.SYS_CLOSE
	SYS_DUP               = unix.SYS_DUP
	SYS_DUP2              = unix.SYS_DUP2
	SYS_DUP3              = unix.SYS_DUP3
	SYS_PIPE              = unix.SYS_PIPE
	SYS_PIPE2             = unix.SYS_PIPE2
	SYS_KILL              = unix.SYS_KILL
	SYS_TGKILL            = unix.SYS_TGKILL
	SYS_RT_SIGACTION      = unix.SYS_RT_SIGACTION
	SYS_RT_SIGPROCMASK    = unix.SYS_RT_SIGPROCMASK
	SYS_RT_SIGRETURN      = unix.SYS_RT_SIGRETURN
	SYS_RT_SIGSUSPEND     = unix.SYS_RT_SIGSUSPEND
	SYS_RT_SIGTIMEDWAIT   = unix.SYS_RT_SIGTIMEDWAIT
	SYS_RT_SIGQUEUEINFO   = unix.SYS_RT_SIGQUEUEINFO
	SYS_RT_TGSIGQUEUEINFO = unix.SYS_RT_TGSIGQUEUEINFO
	SYS_SET_ROBUST_LIST   = unix.SYS_SET_ROBUST_LIST
	SYS_GET_ROBUST_LIST   = unix.SYS_GET_ROBUST_LIST
	SYS_SCHED_YIELD       = unix.SYS_SCHED_YIELD
	SYS_WAIT4             = unix.SYS_WAIT4
	SYS_WAITID            = unix.SYS_WAITID
	SYS_EXECVE            = unix.SYS_EXECVE
	SYS_EXECVEAT          = unix.SYS_EXECVEAT
	SYS_FORK              = unix.SYS_FORK
	SYS_VFORK             = unix.SYS_VFORK
	SYS_CLONE             = unix.SYS_CLONE
	SYS_CLONE3            = unix.SYS_CLONE3
	SYS_PTRACE            = unix.SYS_PTRACE
	SYS_SECCOMP           = unix.SYS_SECCOMP
	SYS_PRCTL             = unix.SYS_PRCTL
	SYS_CAPSET            = unix.SYS_CAPSET
	SYS_GETCWD            = unix.SYS_GETCWD
	SYS_CHDIR             = unix.SYS_CHDIR
	SYS_FCHDIR            = unix.SYS_FCHDIR
	SYS_CHROOT            = unix.SYS_CHROOT
	SYS_RENAME            = unix.SYS_RENAME
	SYS_RENAMEAT          = unix.SYS_RENAMEAT
	SYS_RENAMEAT2         = unix.SYS_RENAMEAT2
	SYS_LINK              = unix.SYS_LINK
	SYS_LINKAT            = unix.SYS_LINKAT
	SYS_UNLINK            = unix.SYS_UNLINK
	SYS_UNLINKAT          = unix.SYS_UNLINKAT
	SYS_SYMLINK           = unix.SYS_SYMLINK
	SYS_SYMLINKAT         = unix.SYS_SYMLINKAT
	SYS_READLINK          = unix.SYS_READLINK
	SYS_READLINKAT        = unix.SYS_READLINKAT
	SYS_MKDIR             = unix.SYS_MKDIR
	SYS_MKDIRAT           = unix.SYS_MKDIRAT
	SYS_RMDIR             = unix.SYS_RMDIR
	SYS_MKNOD             = unix.SYS_MKNOD
	SYS_MKNODAT           = unix.SYS_MKNODAT
	SYS_MKFIFO            = 266 // Linux amd64 number (x/sys omits)
	SYS_MKFIFOAT          = 267 // Linux amd64 number (x/sys omits)
	SYS_CHMOD             = unix.SYS_CHMOD
	SYS_FCHMOD            = unix.SYS_FCHMOD
	SYS_CHMODAT           = 268 // Linux amd64 number (x/sys omits)
	SYS_CHOWN             = unix.SYS_CHOWN
	SYS_FCHOWN            = unix.SYS_FCHOWN
	SYS_LCHOWN            = unix.SYS_LCHOWN
	SYS_FCHOWNAT          = unix.SYS_FCHOWNAT
	SYS_UTIME             = unix.SYS_UTIME
	SYS_UTIMES            = unix.SYS_UTIMES
	SYS_FUTIMESAT         = unix.SYS_FUTIMESAT
	SYS_UTIMENSAT         = unix.SYS_UTIMENSAT
	SYS_TRUNCATE          = unix.SYS_TRUNCATE
	SYS_FTRUNCATE         = unix.SYS_FTRUNCATE
	SYS_LSEEK             = unix.SYS_LSEEK
	SYS_SYNC              = unix.SYS_SYNC
	SYS_FSYNC             = unix.SYS_FSYNC
	SYS_FDATASYNC         = unix.SYS_FDATASYNC
	SYS_READAHEAD         = unix.SYS_READAHEAD
	SYS_FADVISE64         = unix.SYS_FADVISE64
	SYS_IO_SETUP          = unix.SYS_IO_SETUP
	SYS_IO_DESTROY        = unix.SYS_IO_DESTROY
	SYS_IO_SUBMIT         = unix.SYS_IO_SUBMIT
	SYS_IO_GETEVENTS      = unix.SYS_IO_GETEVENTS
	SYS_IO_CANCEL         = unix.SYS_IO_CANCEL
	SYS_TIMERFD_CREATE    = unix.SYS_TIMERFD_CREATE
	SYS_TIMERFD_SETTIME   = unix.SYS_TIMERFD_SETTIME
	SYS_TIMERFD_GETTIME   = unix.SYS_TIMERFD_GETTIME
	SYS_SIGNALFD          = unix.SYS_SIGNALFD
	SYS_SIGNALFD4         = unix.SYS_SIGNALFD4
	SYS_SPLICE            = unix.SYS_SPLICE
	SYS_TEE               = unix.SYS_TEE
	SYS_VMSPLICE          = unix.SYS_VMSPLICE
	SYS_SENDFILE          = unix.SYS_SENDFILE
	SYS_PERF_EVENT_OPEN   = unix.SYS_PERF_EVENT_OPEN
	SYS_MEMBARRIER        = unix.SYS_MEMBARRIER
	SYS_CLOSE_RANGE       = unix.SYS_CLOSE_RANGE
	SYS_OPEN_TREE         = unix.SYS_OPEN_TREE
	SYS_MOVE_MOUNT        = unix.SYS_MOVE_MOUNT
	SYS_FSOPEN            = unix.SYS_FSOPEN
	SYS_FSMOUNT           = unix.SYS_FSMOUNT
	SYS_MOUNT             = unix.SYS_MOUNT
	SYS_UMOUNT2           = unix.SYS_UMOUNT2
	SYS_PIVOT_ROOT        = unix.SYS_PIVOT_ROOT
	SYS_SETNS             = unix.SYS_SETNS
	SYS_UNSHARE           = unix.SYS_UNSHARE
	SYS_BPF               = unix.SYS_BPF
	SYS_IO_URING_SETUP    = unix.SYS_IO_URING_SETUP
	SYS_IO_URING_ENTER    = unix.SYS_IO_URING_ENTER
	SYS_IO_URING_REGISTER = unix.SYS_IO_URING_REGISTER
	SYS_PIDFD_OPEN        = unix.SYS_PIDFD_OPEN
	SYS_PIDFD_SEND_SIGNAL = unix.SYS_PIDFD_SEND_SIGNAL
	SYS_ARCH_PRCTL        = unix.SYS_ARCH_PRCTL
	SYS_SET_TID_ADDRESS   = unix.SYS_SET_TID_ADDRESS
	SYS_GETDENTS64        = unix.SYS_GETDENTS64
	SYS_GETDENTS          = unix.SYS_GETDENTS
	SYS_UNAME             = unix.SYS_UNAME
	SYS_SYSINFO           = unix.SYS_SYSINFO
	SYS_TIMES             = unix.SYS_TIMES
	SYS_GETTIMEOFDAY      = unix.SYS_GETTIMEOFDAY
	SYS_CLOCK_GETTIME     = unix.SYS_CLOCK_GETTIME
	SYS_CLOCK_GETRES      = unix.SYS_CLOCK_GETRES
	SYS_NANOSLEEP         = unix.SYS_NANOSLEEP
	SYS_GETRUSAGE         = unix.SYS_GETRUSAGE
	SYS_SCHED_GETAFFINITY = unix.SYS_SCHED_GETAFFINITY
	SYS_SCHED_SETAFFINITY = unix.SYS_SCHED_SETAFFINITY
	SYS_GETCPU            = unix.SYS_GETCPU
)

const (
	RESOLVE_NO_XDEV       = unix.RESOLVE_NO_XDEV
	RESOLVE_NO_MAGICLINKS = unix.RESOLVE_NO_MAGICLINKS
	RESOLVE_NO_SYMLINKS   = unix.RESOLVE_NO_SYMLINKS
	RESOLVE_BENEATH       = unix.RESOLVE_BENEATH
	RESOLVE_IN_ROOT       = unix.RESOLVE_IN_ROOT
)

// --- Functions (thin wrappers so call sites use hostunix.*) ---

func Syscall(trap uintptr, a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	return unix.Syscall(trap, a1, a2, a3)
}

func Syscall6(trap uintptr, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	return unix.Syscall6(trap, a1, a2, a3, a4, a5, a6)
}

func RawSyscall(trap uintptr, a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	return unix.RawSyscall(trap, a1, a2, a3)
}

func RawSyscall6(trap uintptr, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	return unix.RawSyscall6(trap, a1, a2, a3, a4, a5, a6)
}

func Close(fd int) error { return unix.Close(fd) }

func Read(fd int, p []byte) (int, error) { return unix.Read(fd, p) }

func Write(fd int, p []byte) (int, error) { return unix.Write(fd, p) }

func Pread(fd int, p []byte, off int64) (int, error) { return unix.Pread(fd, p, off) }

func Pwrite(fd int, p []byte, off int64) (int, error) { return unix.Pwrite(fd, p, off) }

func Readv(fd int, iovs []Iovec) (int, error) {
	bufs := make([][]byte, len(iovs))
	for i := range iovs {
		bufs[i] = unsafe.Slice(iovs[i].Base, iovs[i].Len)
	}
	return unix.Readv(fd, bufs)
}

func Writev(fd int, iovs []Iovec) (int, error) {
	bufs := make([][]byte, len(iovs))
	for i := range iovs {
		bufs[i] = unsafe.Slice(iovs[i].Base, iovs[i].Len)
	}
	return unix.Writev(fd, bufs)
}

func Seek(fd int, offset int64, whence int) (int64, error) { return unix.Seek(fd, offset, whence) }

func Dup(oldfd int) (int, error) { return unix.Dup(oldfd) }

func Dup2(oldfd, newfd int) error { return unix.Dup2(oldfd, newfd) }

func Dup3(oldfd, newfd int, flags int) error { return unix.Dup3(oldfd, newfd, flags) }

func Fcntl(fd int, cmd int, arg int) (int, error) {
	r1, _, e := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), uintptr(cmd), uintptr(arg))
	if e != 0 {
		return int(r1), e
	}
	return int(r1), nil
}

func FcntlFlock(fd int, cmd int, flock *Flock_t) error {
	return unix.FcntlFlock(uintptr(fd), cmd, flock)
}

func Mmap(b []byte, fd int, prot int, flags int) ([]byte, error) {
	return unix.Mmap(fd, 0, len(b), prot, flags)
}

func MmapN(fd int, offset int64, length int, prot int, flags int) ([]byte, error) {
	return unix.Mmap(fd, offset, length, prot, flags)
}

func Munmap(b []byte) error { return unix.Munmap(b) }

func Mprotect(b []byte, prot int) error { return unix.Mprotect(b, prot) }

func Open(path string, mode int, perm uint32) (int, error) { return unix.Open(path, mode, perm) }

func Openat(dirfd int, path string, mode int, perm uint32) (int, error) {
	return unix.Openat(dirfd, path, mode, perm)
}

func Socket(domain int, typ int, proto int) (int, error) { return unix.Socket(domain, typ, proto) }

func Socketpair(domain int, typ int, proto int) (int, int, error) {
	fds, err := unix.Socketpair(domain, typ, proto)
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func Bind(fd int, sockaddr Sockaddr) error { return unix.Bind(fd, sockaddr) }

func Listen(fd int, backlog int) error { return unix.Listen(fd, backlog) }

func Accept(fd int, sockaddr Sockaddr) (int, error) {
	nfd, _, err := unix.Accept(fd)
	return nfd, err
}

func Connect(fd int, sockaddr Sockaddr) error { return unix.Connect(fd, sockaddr) }

func Setsockopt(fd int, level int, optname int, optval []byte) error {
	// x/sys/unix exports no byte-slice form; use raw syscall.
	_, _, e := unix.Syscall6(unix.SYS_SETSOCKOPT, uintptr(fd), uintptr(level), uintptr(optname), uintptr(unsafe.Pointer(&optval[0])), uintptr(len(optval)), 0)
	if e != 0 {
		return e
	}
	return nil
}

func Getsockopt(fd int, level int, optname int) ([]byte, error) {
	buf := make([]byte, 4096)
	n := uintptr(len(buf))
	_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), uintptr(optname), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	if e != 0 {
		return nil, e
	}
	return buf[:n], nil
}

func SetsockoptInt(fd int, level int, optname int, value int) error {
	return unix.SetsockoptInt(fd, level, optname, value)
}

// IfAddr mirrors the Hurd twin in hostunix_hurd_cgo.go
// (getifaddrs enumeration). Unused on Linux, where hostinet
// enumerates via netlink; present so shared callers compile.
type IfAddr struct {
	Name    string
	Flags   uint32
	Addr    []byte
	Netmask []byte
}

// InterfaceGateway mirrors the Hurd twin in
// hostunix_hurd_cgo.go. Unused on Linux.
type InterfaceGateway struct {
	Name string
	Addr []byte
}

// GetGateways is unused on Linux (netlink enumeration).
func GetGateways() ([]InterfaceGateway, error) { return nil, ENOSYS }

// InterfaceInfo mirrors the Hurd twin in
// hostunix_hurd_cgo.go. Unused on Linux.
type InterfaceInfo struct {
	MTU    uint32
	HWAddr []byte
}

// GetInterfaceInfo is unused on Linux (netlink enumeration).
func GetInterfaceInfo(name string) (InterfaceInfo, error) {
	return InterfaceInfo{}, ENOSYS
}

// Getifaddrs is unused on Linux (netlink enumeration); see IfAddr.
func Getifaddrs() ([]IfAddr, error) { return nil, ENOSYS }

// IfNameIndex is unused on Linux (netlink enumeration); see IfAddr.
func IfNameIndex() (map[int32]string, map[string]int32, error) {
	return nil, nil, ENOSYS
}

func GetsockoptInt(fd int, level int, optname int) (int, error) {
	return unix.GetsockoptInt(fd, level, optname)
}

// Setreuid switches real/effective user IDs via raw trap. The
// Hurd twin lives in hostunix_hurd_cgo.go via libc; gofer
// credential handling uses these named wrappers instead of
// raw traps so both platforms share one call site.
func Setreuid(ruid int, euid int) error {
	_, _, e := unix.Syscall(unix.SYS_SETREUID, uintptr(ruid), uintptr(euid), 0)
	if e != 0 {
		return e
	}
	return nil
}

// Setregid switches real/effective group IDs via raw trap.
func Setregid(rgid int, egid int) error {
	_, _, e := unix.Syscall(unix.SYS_SETREGID, uintptr(rgid), uintptr(egid), 0)
	if e != 0 {
		return e
	}
	return nil
}

func Getpeername(fd int) (Sockaddr, error) { return unix.Getpeername(fd) }

func Getsockname(fd int) (Sockaddr, error) { return unix.Getsockname(fd) }

func Sendmsg(fd int, p, oob []byte, to Sockaddr, flags int) error {
	return unix.Sendmsg(fd, p, oob, to, flags)
}

func Recvmsg(fd int, p, oob []byte, flags int) (int, int, int, Sockaddr, error) {
	return unix.Recvmsg(fd, p, oob, flags)
}

func Sendto(fd int, p []byte, flags int, sockaddr Sockaddr) (int, error) {
	if err := unix.Sendto(fd, p, flags, sockaddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func Recvfrom(fd int, p []byte, flags int) (int, Sockaddr, error) {
	return unix.Recvfrom(fd, p, flags)
}

func Shutdown(fd int, how int) error { return unix.Shutdown(fd, how) }

func Getpid() int { return unix.Getpid() }

func Getuid() int { return unix.Getuid() }

func Geteuid() int { return unix.Geteuid() }

func Getgid() int { return unix.Getgid() }

func Getegid() int { return unix.Getegid() }

func Getppid() int { return unix.Getppid() }

func Gettid() int { return unix.Gettid() }

// Pause suspends the calling process until a signal arrives.
func Pause() error { return unix.Pause() }

func Kill(pid int, sig Signal) error { return unix.Kill(pid, sig) }

func Wait4(pid int, wstatus *WaitStatus, options int, rusage *Rusage) (int, error) {
	return unix.Wait4(pid, wstatus, options, rusage)
}

func Getrusage(who int, rusage *Rusage) error { return unix.Getrusage(who, rusage) }

func Fstat(fd int, stat *Stat_t) error { return unix.Fstat(fd, stat) }

func Stat(path string, stat *Stat_t) error { return unix.Stat(path, stat) }

func Lstat(path string, stat *Stat_t) error { return unix.Lstat(path, stat) }

func Fstatat(dirfd int, path string, stat *Stat_t, flags int) error {
	return unix.Fstatat(dirfd, path, stat, flags)
}

func Statfs(path string, statfs *Statfs_t) error { return unix.Statfs(path, statfs) }

func Fstatfs(fd int, statfs *Statfs_t) error { return unix.Fstatfs(fd, statfs) }

func Chdir(path string) error { return unix.Chdir(path) }

func Fchdir(fd int) error { return unix.Fchdir(fd) }

func Mkdir(path string, perm uint32) error { return unix.Mkdir(path, perm) }

func Rename(oldpath string, newpath string) error { return unix.Rename(oldpath, newpath) }

func Rmdir(path string) error { return unix.Rmdir(path) }

func Unlink(path string) error { return unix.Unlink(path) }

func Symlink(oldname string, newname string) error { return unix.Symlink(oldname, newname) }

func Link(oldname string, newname string) error { return unix.Link(oldname, newname) }

func Readlink(path string) (string, error) {
	buf := make([]byte, 4096)
	n, err := unix.Readlink(path, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func Chmod(path string, mode uint32) error { return unix.Chmod(path, mode) }

func Fchmod(fd int, mode uint32) error { return unix.Fchmod(fd, mode) }

func Chown(path string, uid int, gid int) error { return unix.Chown(path, uid, gid) }

func Fchown(fd int, uid int, gid int) error { return unix.Fchown(fd, uid, gid) }

func Lchown(path string, uid int, gid int) error { return unix.Lchown(path, uid, gid) }

func Truncate(path string, length int64) error { return unix.Truncate(path, length) }

func Ftruncate(fd int, length int64) error { return unix.Ftruncate(fd, length) }

func Sync() error { unix.Sync(); return nil }

func Fsync(fd int) error { return unix.Fsync(fd) }

func Fdatasync(fd int) error { return unix.Fdatasync(fd) }

func Pipe(fds []int) error { return unix.Pipe(fds) }

func Pipe2(fds []int, flags int) error { return unix.Pipe2(fds, flags) }

func Killpg(pgid int, sig Signal) error { return unix.Kill(-pgid, sig) }

func Uname(uname *Utsname) error { return unix.Uname(uname) }

func Getcwd(buf []byte) (int, error) { return unix.Getcwd(buf) }

func Getdents(fd int, buf []byte) (int, error) { return unix.Getdents(fd, buf) }

func Ioctl(fd int, req uint, arg uintptr) error {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), arg)
	if e != 0 {
		return e
	}
	return nil
}

func IoctlGetInt(fd int, req uint) (int, error) { return unix.IoctlGetInt(fd, req) }

func IoctGetTermios(fd int, req uint) (*Termios, error) { return unix.IoctlGetTermios(fd, req) }

func IoctlGetWinsize(fd int) (*Winsize, error) { return unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ) }

func IoctlSetWinsize(fd int, ws *Winsize) error { return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, ws) }

func ParseSocketControlMessage(b []byte) ([]SocketControlMessage, error) {
	return unix.ParseSocketControlMessage(b)
}

func UnixRights(fds ...int) []byte { return unix.UnixRights(fds...) }

func ParseUnixRights(cmsg *SocketControlMessage) ([]int, error) {
	return unix.ParseUnixRights(cmsg)
}

func CmsgSpace(length int) int { return unix.CmsgSpace(length) }

func CmsgLen(length int) int { return unix.CmsgLen(length) }

func Sendfile(outFd int, inFd int, offset *int64, count int) (int, error) {
	return unix.Sendfile(outFd, inFd, offset, count)
}

func Splice(dstFd int, srcFd int, srcOff *int64, dstOff *int64, length int, flags int) (int, error) {
	n, err := unix.Splice(srcFd, srcOff, dstFd, dstOff, length, flags)
	return int(n), err
}

func Tee(fd1 int, fd2 int, n int, flags int) (int, error) {
	v, err := unix.Tee(fd1, fd2, n, flags)
	return int(v), err
}

func Eventfd(initval uint, flags int) (int, error) { return unix.Eventfd(initval, flags) }

func EpollCreate(size int) (int, error) { return unix.EpollCreate(size) }

func EpollCreate1(flags int) (int, error) { return unix.EpollCreate1(flags) }

func EpollCtl(epfd int, op int, fd int, e *EpollEvent) error { return unix.EpollCtl(epfd, op, fd, e) }

func EpollWait(fd int, events []EpollEvent, timeout int) (int, error) {
	return unix.EpollWait(fd, events, timeout)
}

func EpollPwait(fd int, events []EpollEvent, timeout int, sigmask []byte) (int, error) {
	return unix.EpollWait(fd, events, timeout)
}

func Signalfd(sigmask []byte, flags int) (int, error) {
	var ss unix.Sigset_t
	bits := (*[16]uint64)(unsafe.Pointer(&ss))
	for i, b := range sigmask {
		if i >= 128 {
			break
		}
		bits[i/64] |= uint64(b) << uint(8*(i%64))
	}
	return unix.Signalfd(-1, &ss, flags)
}

func TimerfdCreate(clockid int, flags int) (int, error) { return unix.TimerfdCreate(clockid, flags) }

func MemfdCreate(name string, flags int) (int, error) { return unix.MemfdCreate(name, flags) }

func Mknod(path string, mode uint32, dev uint64) error { return unix.Mknod(path, mode, int(dev)) }

func Mkfifo(path string, perm uint32) error { return unix.Mkfifo(path, perm) }

func Utimes(path string, atime int64, mtime int64) error {
	return unix.Utimes(path, []Timeval{{Sec: atime}, {Sec: mtime}})
}

func UtimesNano(path string, times []Timespec) error { return unix.UtimesNano(path, times) }

func Futimens(fd int, times []Timespec) error {
	// x/sys has Futimensat on Linux; use utimensat via syscall.
	_, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&times[0])), 0, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func Gettimeofday(tv *Timeval) error { return unix.Gettimeofday(tv) }

func Settimeofday(tv *Timeval) error { return unix.Settimeofday(tv) }

func Nanosleep(ns *Timespec, rem *Timespec) error { return unix.Nanosleep(ns, rem) }

func Getrandom(buf []byte, flags int) (int, error) { return unix.Getrandom(buf, flags) }

func ClockGettime(clk int, ts *Timespec) error { return unix.ClockGettime(int32(clk), ts) }

func ClockGetres(clk int, ts *Timespec) error { return unix.ClockGetres(int32(clk), ts) }

func SchedYield() error {
	_, _, e := unix.Syscall(unix.SYS_SCHED_YIELD, 0, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func Getcpu(cpu *uint, node *uint, cache *uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_GETCPU, uintptr(unsafe.Pointer(cpu)), uintptr(unsafe.Pointer(node)), uintptr(unsafe.Pointer(cache)), 0, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func Mount(source string, target string, filesystem string, flags uintptr, data string) error {
	return unix.Mount(source, target, filesystem, flags, data)
}

func Unmount(target string, flags int) error { return unix.Unmount(target, flags) }

func PivotRoot(newRoot string, putOld string) error { return unix.PivotRoot(newRoot, putOld) }

func Unshare(flags int) error { return unix.Unshare(flags) }

func Setns(fd int, nstype int) error { return unix.Setns(fd, nstype) }

func Clone(flags uintptr, stack uintptr, parent_tid *int, tls *byte, child_tid *int) (uintptr, uintptr, Errno) {
	// x/sys/unix has no Clone wrapper; trap directly.
	var ptid, ctid uintptr
	if parent_tid != nil {
		ptid = uintptr(unsafe.Pointer(parent_tid))
	}
	if child_tid != nil {
		ctid = uintptr(unsafe.Pointer(child_tid))
	}
	r1, _, e := unix.RawSyscall6(unix.SYS_CLONE, flags, stack, ptid, uintptr(unsafe.Pointer(tls)), ctid, 0)
	return r1, 0, e
}

func Execve(argv0 string, argv []string, envv []string) error {
	return unix.Exec(argv0, argv, envv)
}

func Ptrace(req int, pid int, addr uintptr, data uintptr) (uintptr, Errno) {
	r1, _, e := unix.Syscall6(unix.SYS_PTRACE, uintptr(req), uintptr(pid), addr, data, 0, 0)
	return r1, e
}

func Prctl(option int, arg2 uintptr, arg3 uintptr, arg4 uintptr, arg5 uintptr) error {
	return unix.Prctl(option, arg2, arg3, arg4, arg5)
}

func Capset(header *CapUserHeader, data *CapUserData) error {
	return unix.Capset(header, data)
}

func Seccomp(filter uintptr) error {
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, 0, 0, filter)
	if e != 0 {
		return e
	}
	return nil
}

func PerfEventOpen(attr *PerfEventAttr, pid int, cpu int, groupFd int, flags int) (int, error) {
	return unix.PerfEventOpen(attr, pid, cpu, groupFd, flags)
}

func Membarrier(cmd int, flags int) (int, error) {
	r1, _, e := unix.Syscall(unix.SYS_MEMBARRIER, uintptr(cmd), uintptr(flags), 0)
	return int(r1), e
}

func IOSetup(nrEvents int, ctx **IoContext) error {
	// Linux AIO via raw trap; Hurd shim returns ENOSYS.
	var c uint64
	_, _, e := unix.Syscall(unix.SYS_IO_SETUP, uintptr(nrEvents), uintptr(unsafe.Pointer(&c)), 0)
	if e != 0 {
		return e
	}
	*ctx = (*IoContext)(unsafe.Pointer(new(uint64)))
	return nil
}

func LandlockCreateRuleset(flags int) (int, error) {
	r1, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, uintptr(flags), 0)
	return int(r1), e
}

func Openat2(dirfd int, path string, how *OpenHow) (int, error) {
	return unix.Openat2(dirfd, path, how)
}

// keep unsafe referenced for Hurd-file symmetry (unused on Linux here)
var _ = unsafe.Pointer(nil)

func Getpagesize() int { return unix.Getpagesize() }

func SetNonblock(fd int, nonblocking bool) error { return unix.SetNonblock(fd, nonblocking) }

// SizeofSockaddrAny mirrors x/sys/unix SizeofSockaddrAny for unet buffers.
const SizeofSockaddrAny = 110

func FcntlInt(fd uintptr, cmd int, arg int) (int, error) { return unix.FcntlInt(fd, cmd, arg) }

func Madvise(b []byte, advice int) error { return unix.Madvise(b, advice) }

func Mlock(b []byte) error { return unix.Mlock(b) }

func Munlock(b []byte) error { return unix.Munlock(b) }

func Fallocate(fd int, mode uint32, off int64, len int64) error {
	return unix.Fallocate(fd, mode, off, len)
}

const (
	FALLOC_FL_KEEP_SIZE      = unix.FALLOC_FL_KEEP_SIZE
	FALLOC_FL_PUNCH_HOLE     = unix.FALLOC_FL_PUNCH_HOLE
	FALLOC_FL_NO_HIDE_STALE  = unix.FALLOC_FL_NO_HIDE_STALE
	FALLOC_FL_COLLAPSE_RANGE = unix.FALLOC_FL_COLLAPSE_RANGE
	FALLOC_FL_ZERO_RANGE     = unix.FALLOC_FL_ZERO_RANGE
	FALLOC_FL_INSERT_RANGE   = unix.FALLOC_FL_INSERT_RANGE
	FALLOC_FL_UNSHARE_RANGE  = unix.FALLOC_FL_UNSHARE_RANGE
	MADV_POPULATE_READ       = unix.MADV_POPULATE_READ
	MADV_POPULATE_WRITE      = unix.MADV_POPULATE_WRITE
	MADV_HUGEPAGE            = unix.MADV_HUGEPAGE
	MADV_NOHUGEPAGE          = unix.MADV_NOHUGEPAGE
)

const (
	SO_DOMAIN           = unix.SO_DOMAIN
	SO_PASSCRED         = unix.SO_PASSCRED
	MSG_TRUNC           = unix.MSG_TRUNC
	POLLRDHUP           = unix.POLLRDHUP
	STATX_MODE          = unix.STATX_MODE
	STATX_NLINK         = unix.STATX_NLINK
	STATX_UID           = unix.STATX_UID
	STATX_GID           = unix.STATX_GID
	STATX_CTIME         = unix.STATX_CTIME
	STATX_INO           = unix.STATX_INO
	STATX_SIZE          = unix.STATX_SIZE
	STATX_BLOCKS        = unix.STATX_BLOCKS
	STATX_ATIME         = unix.STATX_ATIME
	STATX_MTIME         = unix.STATX_MTIME
	DT_UNKNOWN          = unix.DT_UNKNOWN
	DT_FIFO             = unix.DT_FIFO
	DT_CHR              = unix.DT_CHR
	DT_DIR              = unix.DT_DIR
	DT_BLK              = unix.DT_BLK
	DT_REG              = unix.DT_REG
	DT_LNK              = unix.DT_LNK
	DT_SOCK             = unix.DT_SOCK
	MAP_FIXED_NOREPLACE = unix.MAP_FIXED_NOREPLACE
)

func Ppoll(fds []PollFd, timeout *Timespec, sigmask []Signal) (int, error) {
	var ss *unix.Sigset_t
	if len(sigmask) > 0 {
		v := unix.Sigset_t{}
		bits := (*[16]uint64)(unsafe.Pointer(&v))
		for _, s := range sigmask {
			bits[(uint(s)-1)/64] |= 1 << ((uint(s) - 1) % 64)
		}
		ss = &v
	}
	return unix.Ppoll(fds, timeout, ss)
}

const (
	BPF_LDX                     = unix.BPF_LDX
	BPF_MEM                     = unix.BPF_MEM
	BPF_W                       = unix.BPF_W
	BPF_X                       = unix.BPF_X
	BPF_ALU                     = unix.BPF_ALU
	BPF_JMP                     = unix.BPF_JMP
	BPF_EXIT                    = unix.BPF_EXIT
	BPF_MOV                     = unix.BPF_MOV
	BPF_AND                     = unix.BPF_AND
	BPF_RSH                     = unix.BPF_RSH
	BPF_K                       = unix.BPF_K
	BPF_JNE                     = unix.BPF_JNE
	BPF_PROG_TYPE_CGROUP_DEVICE = unix.BPF_PROG_TYPE_CGROUP_DEVICE
	BPF_DEVCG_ACC_READ          = unix.BPF_DEVCG_ACC_READ
	BPF_DEVCG_ACC_WRITE         = unix.BPF_DEVCG_ACC_WRITE
	BPF_DEVCG_ACC_MKNOD         = unix.BPF_DEVCG_ACC_MKNOD
	BPF_DEVCG_DEV_CHAR          = unix.BPF_DEVCG_DEV_CHAR
	BPF_DEVCG_DEV_BLOCK         = unix.BPF_DEVCG_DEV_BLOCK
	CGROUP2_SUPER_MAGIC         = unix.CGROUP2_SUPER_MAGIC
	LOCK_SH                     = unix.LOCK_SH
	LOCK_EX                     = unix.LOCK_EX
	LOCK_NB                     = unix.LOCK_NB
	LOCK_UN                     = unix.LOCK_UN
)

func Flock(fd int, how int) error { return unix.Flock(fd, how) }

func Fgetxattr(fd int, attr string, data []byte) (int, error) { return unix.Fgetxattr(fd, attr, data) }

func Fsetxattr(fd int, attr string, data []byte, flags int) error {
	return unix.Fsetxattr(fd, attr, data, flags)
}

const (
	PR_SCHED_CORE                     = unix.PR_SCHED_CORE
	PR_SCHED_CORE_CREATE              = unix.PR_SCHED_CORE_CREATE
	PR_SCHED_CORE_SCOPE_THREAD        = unix.PR_SCHED_CORE_SCOPE_THREAD
	PR_SCHED_CORE_SCOPE_PROCESS_GROUP = unix.PR_SCHED_CORE_SCOPE_PROCESS_GROUP
	PR_SET_NO_NEW_PRIVS               = unix.PR_SET_NO_NEW_PRIVS
)

func SendmsgBuffers(fd int, bufs [][]byte, oob []byte, to Sockaddr, flags int) (int, error) {
	return unix.SendmsgBuffers(fd, bufs, oob, to, flags)
}

// SysProcAttr mirrors syscall.SysProcAttr (exec.Cmd field type).
type SysProcAttr = syscall.SysProcAttr

func Readlinkat(dirfd int, path string, buf []byte) (int, error) {
	return unix.Readlinkat(dirfd, path, buf)
}

// StatDev returns the device id for same-file comparison.
func StatDev(st *Stat_t) uint64 { return st.Dev }

func AllThreadsSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	r1, r2, e := syscall.AllThreadsSyscall6(trap, a1, a2, a3, a4, a5, a6)
	return r1, r2, Errno(e)
}

// StatfsFlags returns mount flags (Linux statfs).
func StatfsFlags(st *Statfs_t) uint64 { return uint64(st.Flags) }

func Getrlimit(resource int, rlim *Rlimit) error { return unix.Getrlimit(resource, rlim) }

func Setrlimit(resource int, rlim *Rlimit) error { return unix.Setrlimit(resource, rlim) }

func Waitid(idtype int, id int, infop *Siginfo, options int, rusage *Rusage) error {
	return unix.Waitid(idtype, id, infop, options, rusage)
}

type Rlimit = unix.Rlimit
type Siginfo = unix.Siginfo

const UTIME_OMIT = unix.UTIME_OMIT

func Fchmodat(dirfd int, path string, mode uint32, flags int) error {
	return unix.Fchmodat(dirfd, path, mode, flags)
}

func Mkdirat(dirfd int, path string, perm uint32) error { return unix.Mkdirat(dirfd, path, perm) }

func Mknodat(dirfd int, path string, mode uint32, dev uint64) error {
	return unix.Mknodat(dirfd, path, mode, int(dev))
}

func Lgetxattr(path string, attr string, data []byte) (int, error) {
	return unix.Lgetxattr(path, attr, data)
}

func Lsetxattr(path string, attr string, data []byte, flags int) error {
	return unix.Lsetxattr(path, attr, data, flags)
}

func Lremovexattr(path string, attr string) error { return unix.Lremovexattr(path, attr) }

func Fremovexattr(fd int, attr string) error { return unix.Fremovexattr(fd, attr) }

func Symlinkat(target string, newdirfd int, linkpath string) error {
	return unix.Symlinkat(target, newdirfd, linkpath)
}

func Setgroups(gids []int) error { return unix.Setgroups(gids) }

func Llistxattr(path string, list []byte) (int, error) { return unix.Llistxattr(path, list) }

func Flistxattr(fd int, list []byte) (int, error) { return unix.Flistxattr(fd, list) }

func Accept4(fd int, flags int) (int, Sockaddr, error) { return unix.Accept4(fd, flags) }

func Fchownat(dirfd int, path string, uid int, gid int, flags int) error {
	return unix.Fchownat(dirfd, path, uid, gid, flags)
}

type Statx_t = unix.Statx_t

type StatxTimestamp = unix.StatxTimestamp

func Statx(dirfd int, path string, flags int, mask int, statx *Statx_t) error {
	return unix.Statx(dirfd, path, flags, int(mask), statx)
}

const (
	STATX_BASIC_STATS = unix.STATX_BASIC_STATS
	STATX_BTIME       = unix.STATX_BTIME
)

// Linux-valued constants mirrored for filter/mount code.
const (
	AF_XDP                   = 0x2c
	CAP_CHOWN                = 0x0
	CAP_DAC_OVERRIDE         = 0x1
	CAP_DAC_READ_SEARCH      = 0x2
	CAP_FOWNER               = 0x3
	CAP_FSETID               = 0x4
	CAP_SETGID               = 0x6
	CAP_SETPCAP              = 0x8
	CAP_SETUID               = 0x7
	CAP_SYS_ADMIN            = 0x15
	CAP_SYS_CHROOT           = 0x12
	CLOCK_THREAD_CPUTIME_ID  = 0x3
	CLONE_CHILD_CLEARTID     = 0x200000
	CLONE_DETACHED           = 0x400000
	CLONE_FILES              = 0x400
	CLONE_FS                 = 0x200
	CLONE_NEWCGROUP          = 0x2000000
	CLONE_NEWIPC             = 0x8000000
	CLONE_NEWNET             = 0x40000000
	CLONE_NEWNS              = 0x20000
	CLONE_NEWPID             = 0x20000000
	CLONE_NEWUSER            = 0x10000000
	CLONE_NEWUTS             = 0x4000000
	CLONE_PARENT_SETTID      = 0x100000
	CLONE_SETTLS             = 0x80000
	CLONE_SIGHAND            = 0x800
	CLONE_SYSVSEM            = 0x40000
	CLONE_THREAD             = 0x10000
	CLONE_VM                 = 0x100
	EFD_CLOEXEC              = 0x80000
	EFD_NONBLOCK             = 0x800
	FUSE_SUPER_MAGIC         = 0x65735546
	F_ADD_SEALS              = 0x409
	F_OK                     = 0x0
	W_OK                     = 0x2
	F_SEAL_GROW              = 0x4
	F_SEAL_SEAL              = 0x1
	F_SEAL_SHRINK            = 0x2
	F_SEAL_WRITE             = 0x8
	IFNAMSIZ                 = 0x10
	IPPROTO_ICMP             = 0x1
	IPPROTO_IPV6             = 0x29
	IPPROTO_TCP              = 0x6
	IPPROTO_UDP              = 0x11
	IPV6_V6ONLY              = 0x1a
	MFD_ALLOW_SEALING        = 0x2
	MFD_CLOEXEC              = 0x1
	MNT_DETACH               = 0x2
	MOUNT_ATTR_IDMAP         = 0x100000
	MOUNT_ATTR_NOATIME       = 0x10
	MOUNT_ATTR_NODEV         = 0x4
	MOUNT_ATTR_NODIRATIME    = 0x80
	MOUNT_ATTR_NOEXEC        = 0x8
	MOUNT_ATTR_NOSUID        = 0x2
	MOUNT_ATTR_RDONLY        = 0x1
	MOUNT_ATTR_RELATIME      = 0x0
	MOUNT_ATTR_STRICTATIME   = 0x20
	MOUNT_ATTR__ATIME        = 0x70
	MSG_CTRUNC               = 0x8
	MS_BIND                  = 0x1000
	MS_DIRSYNC               = 0x80
	MS_I_VERSION             = 0x800000
	MS_MANDLOCK              = 0x40
	MS_NOATIME               = 0x400
	MS_NODEV                 = 0x4
	MS_NODIRATIME            = 0x800
	MS_NOEXEC                = 0x8
	MS_NOSUID                = 0x2
	MS_POSIXACL              = 0x10000
	MS_PRIVATE               = 0x40000
	MS_RDONLY                = 0x1
	MS_REC                   = 0x4000
	MS_RELATIME              = 0x200000
	MS_REMOUNT               = 0x20
	MS_SHARED                = 0x100000
	MS_SILENT                = 0x8000
	MS_SLAVE                 = 0x80000
	MS_STRICTATIME           = 0x1000000
	MS_SYNCHRONOUS           = 0x10
	MS_UNBINDABLE            = 0x20000
	NETLINK_RDMA             = 0x14
	NETLINK_ROUTE            = 0x0
	NFS_SUPER_MAGIC          = 0x6969
	NLM_F_ACK                = 0x4
	NLM_F_DUMP               = 0x300
	NSFS_MAGIC               = 0x6e736673
	NS_GET_NSTYPE            = 0xb703
	OVERLAYFS_SUPER_MAGIC    = 0x794c7630
	PACKET_VNET_HDR          = 0xf
	PROC_SUPER_MAGIC         = 0x9fa0
	PR_CAPBSET_DROP          = 0x18
	PR_CAP_AMBIENT           = 0x2f
	PR_CAP_AMBIENT_CLEAR_ALL = 0x4
	PR_CAP_AMBIENT_RAISE     = 0x2
	PR_SET_PDEATHSIG         = 0x1
	PR_SET_VMA               = 0x53564d41
	PR_SET_VMA_ANON_NAME     = 0x0
	P_PID                    = 0x1
	RENAME_NOREPLACE         = 0x1
	RLIMIT_MEMLOCK           = 0x8
	RLIM_INFINITY            = 0xffffffffffffffff
	SIOCETHTOOL              = 0x8946
	SIOCGIFCONF              = 0x8912
	SIOCGIFFLAGS             = 0x8913
	SIOCGIFDSTADDR           = 0x8917
	SIOCGIFHWADDR            = 0x8927
	SIOCGIFINDEX             = 0x8933
	SIOCGIFMETRIC            = 0x891d
	SIOCGIFNAME              = 0x8910
	SIOCGIFNETMASK           = 0x891b
	SIOCGIFTXQLEN            = 0x8942
	SOL_IP                   = 0x0
	SOL_PACKET               = 0x107
	SO_KEEPALIVE             = 0x9
	SO_RCVBUFFORCE           = 0x21
	SO_SNDBUFFORCE           = 0x20
	SPLICE_F_NONBLOCK        = 0x2
	SYS_BRK                  = 12
	SYS_CLOCK_NANOSLEEP      = 230
	SYS_EXIT                 = 60
	SYS_EXIT_GROUP           = 231
	SYS_FALLOCATE            = 285
	SYS_FCHMODAT             = 268
	SYS_FCHMODAT2            = unix.SYS_FCHMODAT2
	SYS_FLOCK                = unix.SYS_FLOCK
	SYS_FSTATAT              = unix.SYS_NEWFSTATAT
	SYS_PSELECT6             = unix.SYS_PSELECT6
	SYS_SYNC_FILE_RANGE      = unix.SYS_SYNC_FILE_RANGE
	SYS_UMASK                = unix.SYS_UMASK
	SYS_FGETXATTR            = 193
	SYS_FLISTXATTR           = 196
	SYS_FREMOVEXATTR         = 199
	SYS_FSETXATTR            = 190
	SYS_FSTATFS              = 138
	SYS_GETRANDOM            = 318
	SYS_LGETXATTR            = 192
	SYS_LLISTXATTR           = 195
	SYS_LREMOVEXATTR         = 198
	SYS_LSETXATTR            = 189
	SYS_OPEN                 = 2
	SYS_PREAD64              = 17
	SYS_PREADV2              = 327
	SYS_PWRITE64             = 18
	SYS_PWRITEV2             = 328
	SYS_RESTART_SYSCALL      = 219
	SYS_SETGID               = 106
	SYS_SETGROUPS            = 116
	SYS_SETITIMER            = 38
	SYS_SETREGID             = 114
	SYS_SETREUID             = 113
	SYS_SETUID               = 105
	SYS_SIGALTSTACK          = 131
	SYS_STATX                = 332
	SYS_TIME                 = 201
	SYS_TIMER_CREATE         = 222
	SYS_TIMER_DELETE         = 226
	SYS_TIMER_SETTIME        = 223
	TCP_KEEPCNT              = 0x6
	TCP_KEEPIDLE             = 0x4
	TCP_KEEPINTVL            = 0x5
	TCP_NODELAY              = 0x1
	TIOCINQ                  = 0x541b
	TIOCOUTQ                 = 0x5411
	WEXITED                  = 0x4
	WNOWAIT                  = 0x1000000
)

func IoctlGetTermios(fd int, req uint) (*Termios, error) { return unix.IoctlGetTermios(fd, req) }

func IoctlSetTermios(fd int, req uint, t *Termios) error {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(t)))
	if e != 0 {
		return e
	}
	return nil
}

func IoctlFionread(fd int) (uint32, error) {
	var v uint32
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCINQ, uintptr(unsafe.Pointer(&v)))
	if e != 0 {
		return 0, e
	}
	return v, nil
}

// ClaimControllingTTY makes fd the calling process's controlling
// terminal. On Linux the spawn path already did this via
// SysProcAttr.Setctty (see sandbox.go), so this is a no-op twin
// of the Hurd helper needed there because Hurd's stdlib spawn
// cannot claim a ctty (Setctty maps to tcsetpgrp alone).
func ClaimControllingTTY(fd int) error { return nil }

func Unlinkat(dirfd int, path string, flags int) error { return unix.Unlinkat(dirfd, path, flags) }

func Poll(fds []PollFd, timeout int) (int, error) { return unix.Poll(fds, timeout) }

// IsPollable is the Linux twin of the Hurd helper: a zero-timeout
// poll that does not error means the fd supports readiness
// notification. On Linux epoll succeeds first, so this is only a
// compile-time counterpart for the shared isEpollable fallback.
func IsPollable(fd int) bool {
	fds := []PollFd{{Fd: int32(fd), Events: POLLIN}}
	_, err := Poll(fds, 0)
	return err == nil
}

func PidfdOpen(pid int, flags uint) (int, error) { return unix.PidfdOpen(pid, int(flags)) }

func PidfdSendSignal(pidfd int, sig Signal, info *Siginfo, flags uint) error {
	return unix.PidfdSendSignal(pidfd, sig, info, int(flags))
}

func Linkat(olddirfd int, oldname string, newdirfd int, newname string, flags int) error {
	return unix.Linkat(olddirfd, oldname, newdirfd, newname, flags)
}

// IsVirtualFD reports whether fd is a virtual placeholder fd.
// Linux has real O_PATH handles, so no fd is ever virtual.
func IsVirtualFD(fd int) bool { return false }

func Major(dev uint64) uint64 { return uint64(unix.Major(dev)) }

func Minor(dev uint64) uint64 { return uint64(unix.Minor(dev)) }

const SYS_RSEQ = unix.SYS_RSEQ

func Exec(argv0 string, argv []string, envv []string) error { return unix.Exec(argv0, argv, envv) }

func Renameat(olddirfd int, oldname string, newdirfd int, newname string) error {
	return unix.Renameat(olddirfd, oldname, newdirfd, newname)
}

func Renameat2(olddirfd int, oldname string, newdirfd int, newname string, flags uint) error {
	return unix.Renameat2(olddirfd, oldname, newdirfd, newname, flags)
}

const SizeofOpenHow = unix.SizeofOpenHow

// Remaining aliases for parity with the Hurd shim surface.
const (
	AT_NO_AUTOMOUNT         = unix.AT_NO_AUTOMOUNT
	AT_RECURSIVE            = unix.AT_RECURSIVE
	MOVE_MOUNT_F_EMPTY_PATH = unix.MOVE_MOUNT_F_EMPTY_PATH
	MOVE_MOUNT_T_EMPTY_PATH = unix.MOVE_MOUNT_T_EMPTY_PATH
	OPEN_TREE_CLOEXEC       = unix.OPEN_TREE_CLOEXEC
	OPEN_TREE_CLONE         = unix.OPEN_TREE_CLONE
	O_DIRECT                = unix.O_DIRECT
	R_OK                    = unix.R_OK
	SIGCLD                  = unix.SIGCLD
	SIGIOT                  = unix.SIGIOT
	SIGPOLL                 = unix.SIGPOLL
	SIGPWR                  = unix.SIGPWR
	SIGSTKFLT               = unix.SIGSTKFLT
	ST_NOATIME              = unix.ST_NOATIME
	ST_NODEV                = unix.ST_NODEV
	ST_NODIRATIME           = unix.ST_NODIRATIME
	ST_NOEXEC               = unix.ST_NOEXEC
	ST_NOSUID               = unix.ST_NOSUID
	ST_MANDLOCK             = unix.ST_MANDLOCK
	ST_SYNCHRONOUS          = unix.ST_SYNCHRONOUS
	ST_RDONLY               = unix.ST_RDONLY
	ST_RELATIME             = unix.ST_RELATIME
	SizeofUcred             = unix.SizeofUcred
)

type MountAttr = unix.MountAttr

type Dirent = unix.Dirent

type Ucred = unix.Ucred

func Access(path string, mode uint32) error { return unix.Access(path, mode) }

func Chroot(path string) error { return unix.Chroot(path) }

func Getgroups() ([]int, error) { return unix.Getgroups() }

func IoctlRetInt(fd int, req uint) (int, error) { return unix.IoctlRetInt(fd, req) }

func MountSetattr(dirfd int, pathname string, flags uint, attr *MountAttr) error {
	return unix.MountSetattr(dirfd, pathname, flags, attr)
}

func MoveMount(fromDirfd int, fromPath string, toDirfd int, toPath string, flags uint) error {
	return unix.MoveMount(fromDirfd, fromPath, toDirfd, toPath, int(flags))
}

func OpenTree(dfd int, path string, flags uint) (int, error) {
	return unix.OpenTree(dfd, path, flags)
}

func SetsockoptTimeval(fd int, level int, optname int, tv *Timeval) error {
	return unix.SetsockoptTimeval(fd, level, optname, tv)
}

func Umask(newmask int) int { return unix.Umask(newmask) }

const PR_SET_NAME = unix.PR_SET_NAME

const (
	IPPROTO_ICMPV6           = unix.IPPROTO_ICMPV6
	IPPROTO_RAW              = unix.IPPROTO_RAW
	MSG_EOR                  = unix.MSG_EOR
	MSG_ERRQUEUE             = unix.MSG_ERRQUEUE
	MSG_FASTOPEN             = unix.MSG_FASTOPEN
	MSG_MORE                 = unix.MSG_MORE
	PR_SCHED_CORE_GET        = unix.PR_SCHED_CORE_GET
	PR_SCHED_CORE_SHARE_FROM = unix.PR_SCHED_CORE_SHARE_FROM
	SizeofSockaddrInet6      = unix.SizeofSockaddrInet6
)

func ByteSliceFromString(s string) ([]byte, error) { return unix.ByteSliceFromString(s) }

type NetlinkMessage = syscall.NetlinkMessage

type NetlinkHeader = syscall.NlMsghdr

const SizeofCmsghdr = unix.SizeofCmsghdr

const (
	SO_ACCEPTCONN   = unix.SO_ACCEPTCONN
	SO_REUSEPORT    = unix.SO_REUSEPORT
	SO_BINDTODEVICE = unix.SO_BINDTODEVICE
	SOL_TCP         = unix.SOL_TCP
	EPOLLIN         = unix.EPOLLIN
	EPOLLOUT        = unix.EPOLLOUT
	EPOLLERR        = unix.EPOLLERR
	EPOLLHUP        = unix.EPOLLHUP
	EPOLL_CTL_ADD   = unix.EPOLL_CTL_ADD
	EPOLL_CTL_DEL   = unix.EPOLL_CTL_DEL
	EPOLL_CTL_MOD   = unix.EPOLL_CTL_MOD
	O_DSYNC         = unix.O_DSYNC
)

func GetsockoptString(fd int, level int, optname int) (string, error) {
	return unix.GetsockoptString(fd, level, optname)
}

func SetsockoptString(fd int, level int, optname int, val string) error {
	return unix.SetsockoptString(fd, level, optname, val)
}

// SetMsgIovlen sets Msghdr.Iovlen (field type differs per OS).
func SetMsgIovlen(m *Msghdr, n int) { m.Iovlen = uint64(n) }

// SetMsgControllen sets Msghdr.Controllen (field type differs per OS).
func SetMsgControllen(m *Msghdr, n int) { m.SetControllen(n) }

const (
	IP_RECVERR   = unix.IP_RECVERR
	IPV6_RECVERR = unix.IPV6_RECVERR
	TCP_INFO     = unix.TCP_INFO
)

func Mkdev(major, minor uint32) uint64 { return unix.Mkdev(major, minor) }

// ErrnoLow returns the low errno number (Hurd Mach errnos are
// 0x40000000|n; Linux errnos are n). For seccomp RET_ERRNO data
// which must be a Linux errno number < 65536.
func ErrnoLow(e Errno) uint16 { return uint16(uintptr(e) & 0xffff) }

const (
	SYS_SHMCTL = unix.SYS_SHMCTL
	SYS_SEMCTL = unix.SYS_SEMCTL
)

func ParseDirent(buf []byte, max int, names []string) (int, int, []string) {
	return unix.ParseDirent(buf, max, names)
}

const (
	Stdin                        = 0
	Stdout                       = 1
	Stderr                       = 2
	CLONE_PTRACE                 = unix.CLONE_PTRACE
	CLONE_PARENT                 = unix.CLONE_PARENT
	PR_SET_SYSCALL_USER_DISPATCH = unix.PR_SET_SYSCALL_USER_DISPATCH
	PR_SYS_DISPATCH_ON           = unix.PR_SYS_DISPATCH_ON
	PR_SYS_DISPATCH_OFF          = unix.PR_SYS_DISPATCH_OFF
)

func Tgkill(tgid int, tid int, sig Signal) error { return unix.Tgkill(tgid, tid, sig) }

const (
	IFA_F_NODAD           = unix.IFA_F_NODAD
	IFLA_ADDRESS          = unix.IFLA_ADDRESS
	IFLA_IFNAME           = unix.IFLA_IFNAME
	IFLA_LINK             = unix.IFLA_LINK
	IFLA_MASTER           = unix.IFLA_MASTER
	IFLA_MTU              = unix.IFLA_MTU
	PTRACE_ATTACH         = unix.PTRACE_ATTACH
	PTRACE_CONT           = unix.PTRACE_CONT
	PTRACE_DETACH         = unix.PTRACE_DETACH
	PTRACE_EVENT_EXIT     = unix.PTRACE_EVENT_EXIT
	PTRACE_GETEVENTMSG    = unix.PTRACE_GETEVENTMSG
	PTRACE_GETREGSET      = unix.PTRACE_GETREGSET
	PTRACE_GETSIGINFO     = unix.PTRACE_GETSIGINFO
	PTRACE_O_EXITKILL     = unix.PTRACE_O_EXITKILL
	PTRACE_O_TRACEEXIT    = unix.PTRACE_O_TRACEEXIT
	PTRACE_O_TRACEFORK    = unix.PTRACE_O_TRACEFORK
	PTRACE_O_TRACESYSGOOD = unix.PTRACE_O_TRACESYSGOOD
	PTRACE_SETOPTIONS     = unix.PTRACE_SETOPTIONS
	PTRACE_SETREGSET      = unix.PTRACE_SETREGSET
	RTM_DELROUTE          = unix.RTM_DELROUTE
	RTM_GETADDR           = unix.RTM_GETADDR
	RTM_GETLINK           = unix.RTM_GETLINK
	RTM_GETNEIGH          = unix.RTM_GETNEIGH
	RTM_GETROUTE          = unix.RTM_GETROUTE
	RTM_NEWADDR           = unix.RTM_NEWADDR
	RTM_NEWLINK           = unix.RTM_NEWLINK
	RTM_NEWNEIGH          = unix.RTM_NEWNEIGH
	RTM_NEWROUTE          = unix.RTM_NEWROUTE
	SizeofIfAddrmsg       = unix.SizeofIfAddrmsg
	SizeofIfInfomsg       = unix.SizeofIfInfomsg
	SizeofIfa             = 8
	SizeofNfGenMsg        = 4
	SizeofRtAttr          = unix.SizeofRtAttr
	SizeofRtNexthop       = unix.SizeofRtNexthop
	SizeofRtMsg           = unix.SizeofRtMsg
)

const (
	IFA_ADDRESS               = unix.IFA_ADDRESS
	RTA_DST                   = unix.RTA_DST
	RTA_SRC                   = unix.RTA_SRC
	RTA_GATEWAY               = unix.RTA_GATEWAY
	RTA_OIF                   = unix.RTA_OIF
	MAP_FILE                  = unix.MAP_FILE
	PRIO_PROCESS              = unix.PRIO_PROCESS
	PRIO_PGRP                 = unix.PRIO_PGRP
	PRIO_USER                 = unix.PRIO_USER
	PR_PAC_APIAKEY            = unix.PR_PAC_APIAKEY
	PR_PAC_APIBKEY            = unix.PR_PAC_APIBKEY
	PR_PAC_APDAKEY            = unix.PR_PAC_APDAKEY
	PR_PAC_APDBKEY            = unix.PR_PAC_APDBKEY
	PR_PAC_SET_ENABLED_KEYS   = unix.PR_PAC_SET_ENABLED_KEYS
	PTRACE_EVENT_FORK         = unix.PTRACE_EVENT_FORK
	PTRACE_SYSEMU             = unix.PTRACE_SYSEMU
	PTRACE_SYSEMU_SINGLESTEP  = unix.PTRACE_SYSEMU_SINGLESTEP
	SYS_SETPRIORITY           = unix.SYS_SETPRIORITY
	SYS_SETSID                = unix.SYS_SETSID
	SYS_GETSID                = unix.SYS_GETSID
	SYS_GETPGID               = unix.SYS_GETPGID
	SYS_GETPRIORITY           = unix.SYS_GETPRIORITY
	SYS_SCHED_RR_GET_INTERVAL = unix.SYS_SCHED_RR_GET_INTERVAL
	SYS_MSEAL                 = unix.SYS_MSEAL
)

func Getpriority(which int, who int) (int, error) { return unix.Getpriority(which, who) }

func Setpriority(which int, who int, prio int) error { return unix.Setpriority(which, who, prio) }

func NsecToTimespec(nsec int64) Timespec { return unix.NsecToTimespec(nsec) }
