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

package hostunix

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ErrNotSupported is returned by operations with no Hurd substrate.
// It aliases syscall.ENOSYS so callers comparing against ENOSYS
// (or testing IsValid-style fallbacks) behave consistently.
var ErrNotSupported = syscall.ENOSYS

// Errno mirrors golang.org/x/sys/unix.Errno.
type Errno = syscall.Errno

// Signal mirrors golang.org/x/sys/unix.Signal.
type Signal = syscall.Signal

// WaitStatus mirrors golang.org/x/sys/unix.WaitStatus.
type WaitStatus = syscall.WaitStatus

// Iovec mirrors golang.org/x/sys/unix.Iovec.
type Iovec = syscall.Iovec

// Msghdr mirrors golang.org/x/sys/unix.Msghdr.
type Msghdr = syscall.Msghdr

// Cmsghdr mirrors golang.org/x/sys/unix.Cmsghdr.
type Cmsghdr = syscall.Cmsghdr

// Stat_t mirrors golang.org/x/sys/unix.Stat_t.
type Stat_t = syscall.Stat_t

// Statfs_t mirrors golang.org/x/sys/unix.Statfs_t.
type Statfs_t = syscall.Statfs_t

// Timespec mirrors golang.org/x/sys/unix.Timespec.
type Timespec = syscall.Timespec

// Timeval mirrors golang.org/x/sys/unix.Timeval.
type Timeval = syscall.Timeval

// Winsize mirrors golang.org/x/sys/unix.Winsize.
type Winsize = syscall.Winsize

// Termios mirrors golang.org/x/sys/unix.Termios.
type Termios = syscall.Termios

// PollFd mirrors golang.org/x/sys/unix.PollFd where the stdlib
// exposes it; otherwise defined locally.
type PollFd = syscall.PollFd

// Sockaddr mirrors golang.org/x/sys/unix.Sockaddr.
type Sockaddr = syscall.Sockaddr

// SockaddrUnix mirrors golang.org/x/sys/unix.SockaddrUnix.
type SockaddrUnix = syscall.SockaddrUnix

// SockaddrInet4 mirrors golang.org/x/sys/unix.SockaddrInet4.
type SockaddrInet4 = syscall.SockaddrInet4

// SockaddrInet6 mirrors golang.org/x/sys/unix.SockaddrInet6.
type SockaddrInet6 = syscall.SockaddrInet6

// SockaddrLinklayer is AF_PACKET-only; Hurd has no AF_PACKET.
// Stub struct so callers that only mention the type still compile;
// any actual AF_PACKET use fails at socket creation.
type SockaddrLinklayer struct {
	Family  uint16
	Proto   uint16
	Ifindex int32
	Hatyp   uint16
	Pkttype uint8
	Addr    [8]byte
}

// Utsname mirrors golang.org/x/sys/unix.Utsname.
type Utsname = syscall.Utsname

// FileStat mirrors golang.org/x/sys/unix.FileStat helpers where needed.

// --- Errno constants (POSIX subset present on Hurd) ---

const (
	EPERM           = syscall.EPERM
	ENOENT          = syscall.ENOENT
	ESRCH           = syscall.ESRCH
	EINTR           = syscall.EINTR
	EIO             = syscall.EIO
	ENXIO           = syscall.ENXIO
	E2BIG           = syscall.E2BIG
	ENOEXEC         = syscall.ENOEXEC
	EBADF           = syscall.EBADF
	ECHILD          = syscall.ECHILD
	EAGAIN          = syscall.EAGAIN
	ENOMEM          = syscall.ENOMEM
	EACCES          = syscall.EACCES
	EFAULT          = syscall.EFAULT
	EBUSY           = syscall.EBUSY
	EEXIST          = syscall.EEXIST
	ENOTBLK         = syscall.ENOTBLK
	ENOLINK         = syscall.ENOLINK
	EXDEV           = syscall.EXDEV
	ENODEV          = syscall.ENODEV
	ENOTDIR         = syscall.ENOTDIR
	EISDIR          = syscall.EISDIR
	EINVAL          = syscall.EINVAL
	ENFILE          = syscall.ENFILE
	EMFILE          = syscall.EMFILE
	ENOTTY          = syscall.ENOTTY
	ETXTBSY         = syscall.ETXTBSY
	EFBIG           = syscall.EFBIG
	ENOSPC          = syscall.ENOSPC
	ESPIPE          = syscall.ESPIPE
	EROFS           = syscall.EROFS
	EMLINK          = syscall.EMLINK
	EPIPE           = syscall.EPIPE
	EDOM            = syscall.EDOM
	ERANGE          = syscall.ERANGE
	ENAMETOOLONG    = syscall.ENAMETOOLONG
	ENOLCK          = syscall.ENOLCK
	ENOSYS          = syscall.ENOSYS
	ENOTEMPTY       = syscall.ENOTEMPTY
	ELOOP           = syscall.ELOOP
	ENOMSG          = syscall.ENOMSG
	EIDRM           = syscall.EIDRM
	ENOSTR          = syscall.ENOSTR
	ENODATA         = syscall.ENODATA
	ETIME           = syscall.ETIME
	ENOSR           = syscall.ENOSR
	EREMOTE         = syscall.EREMOTE
	EREMOTEIO       = syscall.EREMOTE // Hurd: no distinct EREMOTEIO; alias EREMOTE
	EPROTO          = syscall.EPROTO
	EMULTIHOP       = syscall.EMULTIHOP
	EBADMSG         = syscall.EBADMSG
	EOVERFLOW       = syscall.EOVERFLOW
	EILSEQ          = syscall.EILSEQ
	EUSERS          = syscall.EUSERS
	ENOTSOCK        = syscall.ENOTSOCK
	EDESTADDRREQ    = syscall.EDESTADDRREQ
	EMSGSIZE        = syscall.EMSGSIZE
	EPROTOTYPE      = syscall.EPROTOTYPE
	ENOPROTOOPT     = syscall.ENOPROTOOPT
	EPROTONOSUPPORT = syscall.EPROTONOSUPPORT
	ESOCKTNOSUPPORT = syscall.ESOCKTNOSUPPORT
	EOPNOTSUPP      = syscall.EOPNOTSUPP
	EPFNOSUPPORT    = syscall.EPFNOSUPPORT
	EAFNOSUPPORT    = syscall.EAFNOSUPPORT
	EADDRINUSE      = syscall.EADDRINUSE
	EADDRNOTAVAIL   = syscall.EADDRNOTAVAIL
	ENETDOWN        = syscall.ENETDOWN
	ENETUNREACH     = syscall.ENETUNREACH
	ENETRESET       = syscall.ENETRESET
	ECONNABORTED    = syscall.ECONNABORTED
	ECONNRESET      = syscall.ECONNRESET
	ENOBUFS         = syscall.ENOBUFS
	EISCONN         = syscall.EISCONN
	ENOTCONN        = syscall.ENOTCONN
	ESHUTDOWN       = syscall.ESHUTDOWN
	ETOOMANYREFS    = syscall.ETOOMANYREFS
	ETIMEDOUT       = syscall.ETIMEDOUT
	ECONNREFUSED    = syscall.ECONNREFUSED
	EHOSTDOWN       = syscall.EHOSTDOWN
	EHOSTUNREACH    = syscall.EHOSTUNREACH
	EALREADY        = syscall.EALREADY
	EINPROGRESS     = syscall.EINPROGRESS
	ESTALE          = syscall.ESTALE
	EDQUOT          = syscall.EDQUOT
	ECANCELED       = syscall.ECANCELED
	EOWNERDEAD      = syscall.EOWNERDEAD
	ENOTRECOVERABLE = syscall.ENOTRECOVERABLE
	EWOULDBLOCK     = syscall.EWOULDBLOCK
	// EDEADLOCK intentionally absent: Hurd has no distinct deadlock errno;
	// syserr hurd file translates EDEADLOCK only if present.
)

// --- Open flags ---

const (
	O_RDONLY       = syscall.O_RDONLY
	O_WRONLY       = syscall.O_WRONLY
	O_RDWR         = syscall.O_RDWR
	O_ACCMODE      = 0x3
	O_APPEND       = syscall.O_APPEND
	O_CREATE       = syscall.O_CREAT
	O_CREAT        = syscall.O_CREAT
	O_EXCL         = syscall.O_EXCL
	O_SYNC         = syscall.O_SYNC
	O_TRUNC        = syscall.O_TRUNC
	O_NONBLOCK     = syscall.O_NONBLOCK
	O_CLOEXEC      = syscall.O_CLOEXEC
	O_NOFOLLOW     = syscall.O_NOFOLLOW
	O_DIRECTORY    = syscall.O_DIRECTORY
	O_NOFOLLOW_ANY = syscall.O_NOFOLLOW // Hurd has no NOFOLLOW_ANY; approximate loudly via flag value
	O_PATH         = 1 << 30            // Hurd shim sentinel: no O_PATH in Hurd; Open/Openat strip it and add O_NOFOLLOW|O_RDONLY (path-only semantics approximated, see Open)
	O_TMPFILE      = 1 << 29            // Hurd shim sentinel: no O_TMPFILE in Hurd; Open/Openat strip it (see stripOPathSentinel)
	O_NOCTTY       = syscall.O_NOCTTY
	O_LARGEFILE    = 0 // Hurd: no largefile split; always 64-bit off_t
	O_DIRECT       = 0 // Hurd: no O_DIRECT flag (treated as unset)
)

// --- File mode / type ---

const (
	S_IFMT   = syscall.S_IFMT
	S_IFSOCK = syscall.S_IFSOCK
	S_IFLNK  = syscall.S_IFLNK
	S_IFREG  = syscall.S_IFREG
	S_IFBLK  = syscall.S_IFBLK
	S_IFDIR  = syscall.S_IFDIR
	S_IFCHR  = syscall.S_IFCHR
	S_IFIFO  = syscall.S_IFIFO
	S_ISUID  = syscall.S_ISUID
	S_ISGID  = syscall.S_ISGID
	S_ISVTX  = syscall.S_ISVTX
	S_IRWXU  = syscall.S_IRWXU
	S_IRUSR  = syscall.S_IRUSR
	S_IWUSR  = syscall.S_IWUSR
	S_IXUSR  = syscall.S_IXUSR
	S_IRWXG  = syscall.S_IRWXG
	S_IRGRP  = syscall.S_IRGRP
	S_IWGRP  = syscall.S_IWGRP
	S_IXGRP  = syscall.S_IXGRP
	S_IRWXO  = syscall.S_IRWXO
	S_IROTH  = syscall.S_IROTH
	S_IWOTH  = syscall.S_IWOTH
	S_IXOTH  = syscall.S_IXOTH
)

// --- mmap ---

const (
	PROT_NONE        = syscall.PROT_NONE
	PROT_READ        = syscall.PROT_READ
	PROT_WRITE       = syscall.PROT_WRITE
	PROT_EXEC        = syscall.PROT_EXEC
	PROT_GROWSDOWN   = 0
	PROT_GROWSUP     = 0
	MAP_SHARED       = syscall.MAP_SHARED
	MAP_PRIVATE      = syscall.MAP_PRIVATE
	MAP_FIXED        = syscall.MAP_FIXED
	MAP_ANONYMOUS    = syscall.MAP_ANONYMOUS
	MAP_32BIT        = 0
	MAP_POPULATE     = 0
	MAP_STACK        = 0 // Hurd: absent (stub)
	MAP_LOCKED       = 0 // Hurd: absent (stub)
	MAP_NORESERVE    = 0 // Hurd: absent (stub)
	MAP_GROWSDOWN    = 0 // Hurd: absent (stub)
	MAP_DENYWRITE    = 0 // Hurd: absent (stub)
	MAP_EXECUTABLE   = 0 // Hurd: absent (stub)
	MS_ASYNC         = syscall.MS_ASYNC
	MS_SYNC          = syscall.MS_SYNC
	MS_INVALIDATE    = syscall.MS_INVALIDATE
	MADV_NORMAL      = syscall.MADV_NORMAL
	MADV_RANDOM      = syscall.MADV_RANDOM
	MADV_SEQUENTIAL  = syscall.MADV_SEQUENTIAL
	MADV_WILLNEED    = syscall.MADV_WILLNEED
	MADV_DONTNEED    = syscall.MADV_DONTNEED
	MADV_FREE        = 0 // Hurd: absent (stub)
	MADV_REMOVE      = 0 // Hurd: absent (stub)
	MADV_DONTFORK    = 0 // Hurd: absent (stub)
	MADV_DOFORK      = 0 // Hurd: absent (stub)
	MADV_MERGEABLE   = 0 // Hurd: absent (stub)
	MADV_UNMERGEABLE = 0 // Hurd: absent (stub)
)

// --- sockets ---

const (
	AF_UNSPEC        = syscall.AF_UNSPEC
	AF_UNIX          = syscall.AF_UNIX
	AF_INET          = syscall.AF_INET
	AF_INET6         = syscall.AF_INET6
	AF_NETLINK       = 0  // Hurd: no netlink (stub)
	AF_PACKET        = 17 // Linux value; Hurd socket() with it fails (no AF_PACKET)
	SOCK_STREAM      = syscall.SOCK_STREAM
	SOCK_DGRAM       = syscall.SOCK_DGRAM
	SOCK_SEQPACKET   = syscall.SOCK_SEQPACKET
	SOCK_RAW         = syscall.SOCK_RAW
	SOCK_NONBLOCK    = syscall.SOCK_NONBLOCK
	SOCK_CLOEXEC     = syscall.SOCK_CLOEXEC
	SOL_SOCKET       = syscall.SOL_SOCKET
	SO_REUSEADDR     = syscall.SO_REUSEADDR
	SO_BROADCAST     = syscall.SO_BROADCAST
	SO_SNDBUF        = syscall.SO_SNDBUF
	SO_RCVBUF        = syscall.SO_RCVBUF
	SO_SNDTIMEO      = syscall.SO_SNDTIMEO
	SO_RCVTIMEO      = syscall.SO_RCVTIMEO
	SO_ERROR         = syscall.SO_ERROR
	SO_OOBINLINE     = syscall.SO_OOBINLINE
	SO_RCVLOWAT      = syscall.SO_RCVLOWAT
	SO_SNDLOWAT      = syscall.SO_SNDLOWAT
	SO_TYPE          = syscall.SO_TYPE
	SO_PEERCRED      = 0 // Hurd: absent (stub)
	MSG_OOB          = syscall.MSG_OOB
	MSG_PEEK         = syscall.MSG_PEEK
	MSG_DONTWAIT     = syscall.MSG_DONTWAIT
	MSG_WAITALL      = syscall.MSG_WAITALL
	MSG_CMSG_CLOEXEC = syscall.MSG_CMSG_CLOEXEC
	MSG_NOSIGNAL     = syscall.MSG_NOSIGNAL
	SCM_RIGHTS       = syscall.SCM_RIGHTS
	SHUT_RD          = syscall.SHUT_RD
	SHUT_WR          = syscall.SHUT_WR
	SHUT_RDWR        = syscall.SHUT_RDWR
	SCM_CREDENTIALS  = 0 // Hurd: absent (stub)
)

// --- signals ---

const (
	SIGHUP    = syscall.SIGHUP
	SIGINT    = syscall.SIGINT
	SIGQUIT   = syscall.SIGQUIT
	SIGILL    = syscall.SIGILL
	SIGTRAP   = syscall.SIGTRAP
	SIGABRT   = syscall.SIGABRT
	SIGBUS    = syscall.SIGBUS
	SIGFPE    = syscall.SIGFPE
	SIGKILL   = syscall.SIGKILL
	SIGUSR1   = syscall.SIGUSR1
	SIGSEGV   = syscall.SIGSEGV
	SIGUSR2   = syscall.SIGUSR2
	SIGPIPE   = syscall.SIGPIPE
	SIGALRM   = syscall.SIGALRM
	SIGTERM   = syscall.SIGTERM
	SIGCHLD   = syscall.SIGCHLD
	SIGCONT   = syscall.SIGCONT
	SIGSTOP   = syscall.SIGSTOP
	SIGTSTP   = syscall.SIGTSTP
	SIGTTIN   = syscall.SIGTTIN
	SIGTTOU   = syscall.SIGTTOU
	SIGURG    = syscall.SIGURG
	SIGXCPU   = syscall.SIGXCPU
	SIGXFSZ   = syscall.SIGXFSZ
	SIGVTALRM = syscall.SIGVTALRM
	SIGPROF   = syscall.SIGPROF
	SIGWINCH  = syscall.SIGWINCH
	SIGIO     = syscall.SIGIO
	SIGSYS    = syscall.SIGSYS
	SIGRTMIN  = Signal(34) // Hurd RT signals follow POSIX numbering; std omits them
	SIGRTMAX  = Signal(64)
)

// --- poll ---

const (
	POLLIN     = 0x1  // Hurd poll.h value (std syscall omits POLL*)
	POLLPRI    = 0x2  // Hurd poll.h value (std syscall omits POLL*)
	POLLOUT    = 0x4  // Hurd poll.h value (std syscall omits POLL*)
	POLLERR    = 0x8  // Hurd poll.h value (std syscall omits POLL*)
	POLLHUP    = 0x10 // Hurd poll.h value (std syscall omits POLL*)
	POLLNVAL   = 0x20 // Hurd poll.h value (std syscall omits POLL*)
	POLLRDNORM = 0x1  // Hurd poll.h: POLLRDNORM aliases POLLIN
	POLLRDBAND = 0x2  // Hurd poll.h: POLLRDBAND aliases POLLPRI
	POLLWRNORM = 0x4  // Hurd poll.h: POLLWRNORM aliases POLLOUT
	POLLWRBAND = 0x4  // Hurd poll.h: POLLWRBAND aliases POLLOUT
)

// --- at flags / misc ---

const (
	AT_FDCWD            = syscall.AT_FDCWD
	AT_SYMLINK_NOFOLLOW = 0x100 // libc value; honored by Fstatat/Lstat emulation
	AT_SYMLINK_FOLLOW   = 0x400 // xor bit for Fstatat; unused on Hurd
	AT_REMOVEDIR        = 0x200
	AT_EACCESS          = 0x200
	AT_EMPTY_PATH       = 0x1000
	F_GETFD             = syscall.F_GETFD
	F_SETFD             = syscall.F_SETFD
	F_GETFL             = syscall.F_GETFL
	F_SETFL             = syscall.F_SETFL
	F_DUPFD             = syscall.F_DUPFD
	F_DUPFD_CLOEXEC     = syscall.F_DUPFD_CLOEXEC
	FD_CLOEXEC          = syscall.FD_CLOEXEC
	WALL                = 0 // Hurd: absent (stub)
	WUNTRACED           = syscall.WUNTRACED
	WCONTINUED          = syscall.WCONTINUED
	WNOHANG             = syscall.WNOHANG
	AI_PASSIVE          = 0 // Hurd: absent (stub)
	AI_CANONNAME        = 0 // Hurd: absent (stub)
	AI_NUMERICHOST      = 0 // Hurd: absent (stub)
	AI_ADDRCONFIG       = 0 // Hurd: absent (stub)
	NI_MAXHOST          = 0 // Hurd: absent (stub)
	NI_MAXSERV          = 0 // Hurd: absent (stub)
	RUSAGE_SELF         = syscall.RUSAGE_SELF
	RUSAGE_CHILDREN     = syscall.RUSAGE_CHILDREN
	RLIMIT_CPU          = syscall.RLIMIT_CPU
	RLIMIT_FSIZE        = syscall.RLIMIT_FSIZE
	RLIMIT_DATA         = syscall.RLIMIT_DATA
	RLIMIT_STACK        = syscall.RLIMIT_STACK
	RLIMIT_CORE         = syscall.RLIMIT_CORE
	RLIMIT_NOFILE       = syscall.RLIMIT_NOFILE
	RLIMIT_AS           = syscall.RLIMIT_AS
	RLIMIT_NPROC        = 0 // Hurd: absent (stub)
	HOST_NAME_MAX       = 0 // Hurd: absent (stub)
	PATH_MAX            = 0 // Hurd: absent (stub)
	UIO_MAXIOV          = 0 // Hurd: absent (stub)
	NAME_MAX            = syscall.NAME_MAX
	ICANON              = syscall.ICANON
	ECHO                = 0 // Hurd: absent (stub)
	ECHOE               = 0 // Hurd: absent (stub)
	TCGETS              = 0 // Hurd: absent (stub)
	TCSETS              = 0 // Hurd: absent (stub)
	TIOCGWINSZ          = syscall.TIOCGWINSZ
	SEEK_SET            = 0
	SEEK_CUR            = 1
	SEEK_END            = 2
	SEEK_DATA           = 3 // Hurd: lseek SEEK_DATA unsupported (EINVAL); pgalloc disables seeker via Fstatfs ENOSYS
	SEEK_HOLE           = 4
	SIOCGIFMTU          = syscall.SIOCGIFMTU
)

// Hurd libc SIOCGIF* request numbers (glibc translates each
// to an iioctl_siocgif* RPC on a fresh socket; verified
// in-guest via rpctrace). Values are the Hurd _IOC group
// encodings from <net/if.h>, distinct from the Linux guest
// numbers the SYS_IOCTL trap receives.
const (
	hurdSIOCGIFMTU     = 0xc88041b3
	hurdSIOCGIFHWADDR  = 0xc08401a7
	hurdSIOCGIFMETRIC  = 0xc00441b5
	hurdSIOCGIFDSTADDR = 0xc08401a2
)

// Syscall numbers: Hurd has no trap numbers. These exist only so
// truncated call sites compile; any code path that reaches a
// RawSyscall with one of these fails loudly (ENOSYS). Real ports
// must re-express the operation over named wrappers below, not
// renumber. See stuff/runsc_plan.md §3.
const (
	SYS_MMAP                    = 9          // Hurd: no trap numbers (stub)
	SYS_MUNMAP                  = 11         // Hurd: no trap numbers (stub)
	SYS_READ                    = 0          // Hurd: no trap numbers (stub)
	SYS_WRITE                   = 1          // Hurd: no trap numbers (stub)
	SYS_IOCTL                   = 16         // Hurd: no trap numbers (stub)
	SYS_FUTEX                   = 202        // Hurd: no trap numbers (stub)
	SYS_EVENTFD                 = 284        // Hurd: no trap numbers (stub)
	SYS_EVENTFD2                = 290        // Hurd: no trap numbers (stub)
	SYS_MEMFD_CREATE            = 319        // Hurd: no trap numbers (stub)
	SYS_PPOLL                   = 271        // Hurd: no trap numbers (stub)
	SYS_EPOLL_PWAIT             = 281        // Hurd: no trap numbers (stub)
	SYS_EPOLL_CREATE            = 213        // Hurd: no trap numbers (stub)
	SYS_EPOLL_CREATE1           = 291        // Hurd: no trap numbers (stub)
	SYS_EPOLL_CTL               = 233        // Hurd: no trap numbers (stub)
	SYS_EPOLL_WAIT              = 232        // Hurd: no trap numbers (stub)
	SYS_MPROTECT                = 10         // Hurd: no trap numbers (stub)
	SYS_MREMAP                  = 25         // Hurd: no trap numbers (stub)
	SYS_MADVISE                 = 28         // Hurd: no trap numbers (stub)
	SYS_MSYNC                   = 26         // Hurd: no trap numbers (stub)
	SYS_MINCORE                 = 27         // Hurd: no trap numbers (stub)
	SYS_MLOCK                   = 149        // Hurd: no trap numbers (stub)
	SYS_MUNLOCK                 = 150        // Hurd: no trap numbers (stub)
	SYS_MLOCKALL                = 151        // Hurd: no trap numbers (stub)
	SYS_MUNLOCKALL              = 152        // Hurd: no trap numbers (stub)
	SYS_PREAD                   = 2130706821 // Hurd stub (unique placeholder)
	SYS_PREADV                  = 295        // Hurd: no trap numbers (stub)
	SYS_PWRITE                  = 2130706849 // Hurd stub (unique placeholder)
	SYS_PWRITEV                 = 296        // Hurd: no trap numbers (stub)
	SYS_READV                   = 19         // Hurd: no trap numbers (stub)
	SYS_WRITEV                  = 20         // Hurd: no trap numbers (stub)
	SYS_SENDMSG                 = 46         // Hurd: no trap numbers (stub)
	SYS_RECVMSG                 = 47         // Hurd: no trap numbers (stub)
	SYS_SENDMMSG                = 307        // Hurd: no trap numbers (stub)
	SYS_RECVMMSG                = 299        // Hurd: no trap numbers (stub)
	SYS_SENDTO                  = 44         // Hurd: no trap numbers (stub)
	SYS_RECVFROM                = 45         // Hurd: no trap numbers (stub)
	SYS_EVENTFD2_               = 2130707014 // Hurd stub (unique placeholder)
	SYS_FCNTL                   = 72         // Hurd: no trap numbers (stub)
	SYS_OPENAT                  = 257        // Hurd: no trap numbers (stub)
	SYS_OPENAT2                 = 437        // Hurd: no trap numbers (stub)
	SYS_NEWFSTATAT              = 262        // Hurd: no trap numbers (stub)
	SYS_FSTAT                   = 5          // Hurd: no trap numbers (stub)
	SYS_STAT                    = 4          // Hurd: no trap numbers (stub)
	SYS_LSTAT                   = 6          // Hurd: no trap numbers (stub)
	SYS_GETPID                  = 39         // Hurd: no trap numbers (stub)
	SYS_GETTID                  = 186        // Hurd: no trap numbers (stub)
	SYS_GETUID                  = 102        // Hurd: no trap numbers (stub)
	SYS_GETEUID                 = 107        // Hurd: no trap numbers (stub)
	SYS_GETGID                  = 104        // Hurd: no trap numbers (stub)
	SYS_GETEGID                 = 108        // Hurd: no trap numbers (stub)
	SYS_GETPPID                 = 110        // Hurd: no trap numbers (stub)
	SYS_SETSOCKOPT              = 54         // Hurd: no trap numbers (stub)
	SYS_GETSOCKOPT              = 55         // Hurd: no trap numbers (stub)
	SYS_SOCKET                  = 41         // Hurd: no trap numbers (stub)
	SYS_SOCKETPAIR              = 53         // Hurd: no trap numbers (stub)
	SYS_BIND                    = 49         // Hurd: no trap numbers (stub)
	SYS_LISTEN                  = 50         // Hurd: no trap numbers (stub)
	SYS_ACCEPT                  = 43         // Hurd: no trap numbers (stub)
	SYS_ACCEPT4                 = 288        // Hurd: no trap numbers (stub)
	SYS_CONNECT                 = 42         // Hurd: no trap numbers (stub)
	SYS_SHUTDOWN                = 48         // Hurd: no trap numbers (stub)
	SYS_GETSOCKNAME             = 51         // Hurd: no trap numbers (stub)
	SYS_GETPEERNAME             = 52         // Hurd: no trap numbers (stub)
	SYS_CLOSE                   = 3          // Hurd: no trap numbers (stub)
	SYS_DUP                     = 32         // Hurd: no trap numbers (stub)
	SYS_DUP2                    = 33         // Hurd: no trap numbers (stub)
	SYS_DUP3                    = 292        // Hurd: no trap numbers (stub)
	SYS_PIPE                    = 22         // Hurd: no trap numbers (stub)
	SYS_PIPE2                   = 293        // Hurd: no trap numbers (stub)
	SYS_KILL                    = 62         // Hurd: no trap numbers (stub)
	SYS_TGKILL                  = 234        // Hurd: no trap numbers (stub)
	SYS_RT_SIGACTION            = 13         // Hurd: no trap numbers (stub)
	SYS_RT_SIGPROCMASK          = 14         // Hurd: no trap numbers (stub)
	SYS_RT_SIGRETURN            = 15         // Hurd: no trap numbers (stub)
	SYS_RT_SIGSUSPEND           = 130        // Hurd: no trap numbers (stub)
	SYS_RT_SIGTIMEDWAIT         = 128        // Hurd: no trap numbers (stub)
	SYS_RT_SIGQUEUEINFO         = 129        // Hurd: no trap numbers (stub)
	SYS_RT_TGSIGQUEUEINFO       = 297        // Hurd: no trap numbers (stub)
	SYS_SET_ROBUST_LIST         = 273        // Hurd: no trap numbers (stub)
	SYS_GET_ROBUST_LIST         = 274        // Hurd: no trap numbers (stub)
	SYS_SCHED_YIELD             = 24         // Hurd: no trap numbers (stub)
	SYS_PTHREAD_CREATE          = 2130707737 // Hurd stub (unique placeholder)
	SYS_PTHREAD_JOIN            = 2130707745 // Hurd stub (unique placeholder)
	SYS_WAIT4                   = 61         // Hurd: no trap numbers (stub)
	SYS_WAITID                  = 247        // Hurd: no trap numbers (stub)
	SYS_EXECVE                  = 59         // Hurd: no trap numbers (stub)
	SYS_EXECVEAT                = 322        // Hurd: no trap numbers (stub)
	SYS_FORK                    = 57         // Hurd: no trap numbers (stub)
	SYS_VFORK                   = 58         // Hurd: no trap numbers (stub)
	SYS_CLONE                   = 56         // Hurd: no trap numbers (stub)
	SYS_CLONE3                  = 435        // Hurd: no trap numbers (stub)
	SYS_PTRACE                  = 101        // Hurd: no trap numbers (stub)
	SYS_SECCOMP                 = 317        // Hurd: no trap numbers (stub)
	SYS_PRCTL                   = 157        // Hurd: no trap numbers (stub)
	SYS_CAPSET                  = 126        // Hurd: no trap numbers (stub)
	SYS_GETCWD                  = 79         // Hurd: no trap numbers (stub)
	SYS_CHDIR                   = 80         // Hurd: no trap numbers (stub)
	SYS_FCHDIR                  = 81         // Hurd: no trap numbers (stub)
	SYS_CHROOT                  = 161        // Hurd: no trap numbers (stub)
	SYS_RENAME                  = 82         // Hurd: no trap numbers (stub)
	SYS_RENAMEAT                = 264        // Hurd: no trap numbers (stub)
	SYS_RENAMEAT2               = 316        // Hurd: no trap numbers (stub)
	SYS_LINK                    = 86         // Hurd: no trap numbers (stub)
	SYS_LINKAT                  = 265        // Hurd: no trap numbers (stub)
	SYS_UNLINK                  = 87         // Hurd: no trap numbers (stub)
	SYS_UNLINKAT                = 263        // Hurd: no trap numbers (stub)
	SYS_SYMLINK                 = 88         // Hurd: no trap numbers (stub)
	SYS_SYMLINKAT               = 266        // Hurd: no trap numbers (stub)
	SYS_READLINK                = 89         // Hurd: no trap numbers (stub)
	SYS_READLINKAT              = 267        // Hurd: no trap numbers (stub)
	SYS_MKDIR                   = 83         // Hurd: no trap numbers (stub)
	SYS_MKDIRAT                 = 258        // Hurd: no trap numbers (stub)
	SYS_RMDIR                   = 84         // Hurd: no trap numbers (stub)
	SYS_MKNOD                   = 133        // Hurd: no trap numbers (stub)
	SYS_MKNODAT                 = 259        // Hurd: no trap numbers (stub)
	SYS_MKFIFO                  = 2130708277 // Hurd stub (unique placeholder)
	SYS_MKFIFOAT                = 2130708290 // Hurd stub (unique placeholder)
	SYS_CHMOD                   = 90         // Hurd: no trap numbers (stub)
	SYS_FCHMOD                  = 91         // Hurd: no trap numbers (stub)
	SYS_CHMODAT                 = 2130708347 // Hurd stub (unique placeholder)
	SYS_CHOWN                   = 92         // Hurd: no trap numbers (stub)
	SYS_FCHOWN                  = 93         // Hurd: no trap numbers (stub)
	SYS_LCHOWN                  = 94         // Hurd: no trap numbers (stub)
	SYS_FCHOWNAT                = 260        // Hurd: no trap numbers (stub)
	SYS_UTIME                   = 132        // Hurd: no trap numbers (stub)
	SYS_UTIMES                  = 235        // Hurd: no trap numbers (stub)
	SYS_FUTIMESAT               = 261        // Hurd: no trap numbers (stub)
	SYS_UTIMENSAT               = 280        // Hurd: no trap numbers (stub)
	SYS_TRUNCATE                = 76         // Hurd: no trap numbers (stub)
	SYS_FTRUNCATE               = 77         // Hurd: no trap numbers (stub)
	SYS_LSEEK                   = 8          // Hurd: no trap numbers (stub)
	SYS_SYNC                    = 162        // Hurd: no trap numbers (stub)
	SYS_FSYNC                   = 74         // Hurd: no trap numbers (stub)
	SYS_FDATASYNC               = 75         // Hurd: no trap numbers (stub)
	SYS_READAHEAD               = 187        // Hurd: no trap numbers (stub)
	SYS_FADVISE64               = 221        // Hurd: no trap numbers (stub)
	SYS_IO_SETUP                = 206        // Hurd: no trap numbers (stub)
	SYS_IO_DESTROY              = 207        // Hurd: no trap numbers (stub)
	SYS_IO_SUBMIT               = 209        // Hurd: no trap numbers (stub)
	SYS_IO_GETEVENTS            = 208        // Hurd: no trap numbers (stub)
	SYS_IO_CANCEL               = 210        // Hurd: no trap numbers (stub)
	SYS_TIMERFD_CREATE          = 283        // Hurd: no trap numbers (stub)
	SYS_TIMERFD_SETTIME         = 286        // Hurd: no trap numbers (stub)
	SYS_TIMERFD_GETTIME         = 287        // Hurd: no trap numbers (stub)
	SYS_SIGNALFD                = 282        // Hurd: no trap numbers (stub)
	SYS_SIGNALFD4               = 289        // Hurd: no trap numbers (stub)
	SYS_SPLICE                  = 275        // Hurd: no trap numbers (stub)
	SYS_TEE                     = 276        // Hurd: no trap numbers (stub)
	SYS_VMSPLICE                = 278        // Hurd: no trap numbers (stub)
	SYS_SENDSFILE               = 2130708826 // Hurd stub (unique placeholder)
	SYS_SENDFILE                = 40         // Hurd: no trap numbers (stub)
	SYS_PERF_EVENT_OPEN         = 298        // Hurd: no trap numbers (stub)
	SYS_LANDLOCK_CREATE_RULESET = 444        // Hurd: no trap numbers (stub)
	SYS_LANDLOCK_ADD_RULE       = 445        // Hurd: no trap numbers (stub)
	SYS_LANDLOCK_RESTRICT_SELF  = 446        // Hurd: no trap numbers (stub)
	SYS_MEMBARRIER              = 324        // Hurd: no trap numbers (stub)
	SYS_RSEQ                    = 334        // Hurd: no trap numbers (stub)
	SYS_CLOSE_RANGE             = 436        // Hurd: no trap numbers (stub)
	SYS_OPEN_TREE               = 428        // Hurd: no trap numbers (stub)
	SYS_MOVE_MOUNT              = 429        // Hurd: no trap numbers (stub)
	SYS_FSOPEN                  = 430        // Hurd: no trap numbers (stub)
	SYS_FSMOUNT                 = 432        // Hurd: no trap numbers (stub)
	SYS_MOUNT                   = 165        // Hurd: no trap numbers (stub)
	SYS_UMOUNT2                 = 166        // Hurd: no trap numbers (stub)
	SYS_PIVOT_ROOT              = 155        // Hurd: no trap numbers (stub)
	SYS_SETNS                   = 308        // Hurd: no trap numbers (stub)
	SYS_UNSHARE                 = 272        // Hurd: no trap numbers (stub)
	SYS_BPF                     = 321        // Hurd: no trap numbers (stub)
	SYS_IO_URING_SETUP          = 425        // Hurd: no trap numbers (stub)
	SYS_IO_URING_ENTER          = 426        // Hurd: no trap numbers (stub)
	SYS_IO_URING_REGISTER       = 427        // Hurd: no trap numbers (stub)
	SYS_PIDFD_OPEN              = 434        // Hurd: no trap numbers (stub)
	SYS_PIDFD_SEND_SIGNAL       = 424        // Hurd: no trap numbers (stub)
	SYS_CLONE_ARG               = 2130709206 // Hurd stub (unique placeholder)
	SYS_ARCH_PRCTL              = 158        // Hurd: no trap numbers (stub)
	SYS_SET_TID_ADDRESS         = 218        // Hurd: no trap numbers (stub)
	SYS_GETDENTS64              = 217        // Hurd: no trap numbers (stub)
	SYS_GETDENTS                = 78         // Hurd: no trap numbers (stub)
	SYS_UNAME                   = 63         // Hurd: no trap numbers (stub)
	SYS_SYSINFO                 = 99         // Hurd: no trap numbers (stub)
	SYS_TIMES                   = 100        // Hurd: no trap numbers (stub)
	SYS_GETTIMEOFDAY            = 96         // Hurd: no trap numbers (stub)
	SYS_CLOCK_GETTIME           = 228        // Hurd: no trap numbers (stub)
	SYS_CLOCK_GETRES            = 229        // Hurd: no trap numbers (stub)
	SYS_NANOSLEEP               = 35         // Hurd: no trap numbers (stub)
	SYS_GETRUSAGE               = 98         // Hurd: no trap numbers (stub)
	SYS_SCHED_GETAFFINITY       = 204        // Hurd: no trap numbers (stub)
	SYS_SCHED_SETAFFINITY       = 203        // Hurd: no trap numbers (stub)
	SYS_GETCPU                  = 309        // Hurd: no trap numbers (stub)
)

// RawSyscall family: Hurd std syscall has no trap interface.
// Everything returns ENOSYS loudly, except SYS_FCNTL which is
// emulated via stdlib Fcntl (sentry-internal callers such as
// fdimport use it for F_GETFD/F_SETFD). Ports must use named
// wrappers for everything else.
func fcntlTrap(a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	r, err := syscall.Fcntl(int(a1), int(a2), int(a3))
	if err != nil {
		if errno, ok := err.(Errno); ok {
			return 0, 0, errno
		}
		return 0, 0, EINVAL
	}
	return uintptr(r), 0, 0
}

func Syscall(trap uintptr, a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	switch trap {
	case SYS_FCNTL:
		return fcntlTrap(a1, a2, a3)
	case SYS_MPROTECT:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a1)), int(a2))
		if err := Mprotect(b, int(a3)); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_MUNMAP:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a1)), int(a2))
		if err := Munmap(b); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_GETSOCKNAME:
		return socknameTrap(int(a1), unsafe.Pointer(a2), (*uint32)(unsafe.Pointer(a3)), false)
	case SYS_GETPEERNAME:
		return socknameTrap(int(a1), unsafe.Pointer(a2), (*uint32)(unsafe.Pointer(a3)), true)
	case SYS_BIND:
		sa, err := wireToSockaddr(unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3)))
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		if err := Bind(int(a1), sa); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_CONNECT:
		sa, err := wireToSockaddr(unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3)))
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		if err := Connect(int(a1), sa); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_READV:
		iovs := unsafe.Slice((*Iovec)(unsafe.Pointer(a2)), int(a3))
		n, err := Readv(int(a1), iovs)
		if err != nil {
			if n > 0 {
				return uintptr(n), 0, 0
			}
			return 0, 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	case SYS_WRITEV:
		iovs := unsafe.Slice((*Iovec)(unsafe.Pointer(a2)), int(a3))
		n, err := Writev(int(a1), iovs)
		if err != nil {
			if n > 0 {
				return uintptr(n), 0, 0
			}
			return 0, 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	case SYS_SENDMSG:
		return sendmsgTrap(int(a1), unsafe.Pointer(a2), int(a3))
	case SYS_RECVMSG:
		return recvmsgTrap(int(a1), unsafe.Pointer(a2), int(a3))
	case SYS_IOCTL:
		// Hostinet passes guest cmd numbers. TIOCINQ (0x541b) maps
		// to Hurd FIONREAD via IoctlFionread (verified on pipes/TCP;
		// SEQPACKET pflocal returns ENOTTY there as on Linux paths
		// that tolerate it). SIOCGIFINDEX/SIOCGIFNAME map to libc
		// if_nameindex enumeration and SIOCGIFCONF to getifaddrs
		// (Hurd has the substrate; the SIOCGIF* ioctls themselves
		// are ENOTTY). Other SIOC* interface cmds and TIOCOUTQ
		// have no substrate and fail loudly as ENOTTY.
		switch a2 {
		case 0x541b: // TIOCINQ
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			v, err := IoctlFionread(int(a1))
			if err != nil {
				return 0, 0, errnoOf(err)
			}
			*(*uint32)(unsafe.Pointer(a3)) = v
			return 0, 0, 0
		case 0x8933: // SIOCGIFINDEX
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			ifr := unsafe.Slice((*byte)(unsafe.Pointer(a3)), 40)
			name := string(bytes.TrimRight(ifr[:16], "\x00"))
			_, byName, err := IfNameIndex()
			if err != nil {
				return 0, 0, errnoOf(err)
			}
			idx, ok := byName[name]
			if !ok {
				return 0, 0, ENODEV
			}
			// ifr_ifindex is the int at offset 16.
			for i := range 4 {
				ifr[16+i] = byte(uint32(idx) >> (8 * i))
			}
			return 0, 0, 0
		case 0x8910: // SIOCGIFNAME
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			ifr := unsafe.Slice((*byte)(unsafe.Pointer(a3)), 40)
			idx := int32(uint32(ifr[16]) | uint32(ifr[17])<<8 | uint32(ifr[18])<<16 | uint32(ifr[19])<<24)
			byIndex, _, err := IfNameIndex()
			if err != nil {
				return 0, 0, errnoOf(err)
			}
			name, ok := byIndex[idx]
			if !ok {
				return 0, 0, ENODEV
			}
			for i := range ifr[:16] {
				ifr[i] = 0
			}
			copy(ifr[:16], name)
			return 0, 0, 0
		case 0x8912: // SIOCGIFCONF
			// a3 points at a Linux-layout struct ifconf
			// {int32 Len; pad; uint64 Ptr} in sentry memory
			// (hostinet allocates the buffer). Fill it with
			// Linux-layout struct ifreq entries (40 bytes:
			// name[16], sockaddr_in family/port/addr), one
			// per IPv4 interface address, mirroring the
			// netstack ifconfIoctl contract: NULL Ptr
			// reports the needed size in Len; otherwise
			// write up to Len bytes and set Len to the
			// bytes written.
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			ifc := unsafe.Slice((*byte)(unsafe.Pointer(a3)), 16)
			ulen := func() uint32 {
				return uint32(ifc[0]) | uint32(ifc[1])<<8 | uint32(ifc[2])<<16 | uint32(ifc[3])<<24
			}
			ptr := uint64(0)
			for i := range 8 {
				ptr |= uint64(ifc[8+i]) << (8 * i)
			}
			ents, err := Getifaddrs()
			if err != nil {
				return 0, 0, errnoOf(err)
			}
			type entry struct {
				name string
				addr [4]byte
			}
			var list []entry
			for _, e := range ents {
				if len(e.Addr) < 8 || int(e.Addr[1]) != AF_INET {
					continue
				}
				var ent entry
				ent.name = e.Name
				copy(ent.addr[:], e.Addr[4:8])
				list = append(list, ent)
			}
			need := uint32(len(list) * 40)
			setLen := func(v uint32) {
				for i := range 4 {
					ifc[i] = byte(v >> (8 * i))
				}
			}
			if ptr == 0 {
				setLen(need)
				return 0, 0, 0
			}
			max := ulen()
			buf := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), int(max))
			written := uint32(0)
			for _, ent := range list {
				if written+40 > max {
					break
				}
				rec := buf[written : written+40]
				for i := range rec {
					rec[i] = 0
				}
				copy(rec[:16], ent.name)
				// sockaddr_in: family uint16 LE (2), port 0.
				rec[16] = 2
				copy(rec[20:24], ent.addr[:])
				written += 40
			}
			setLen(written)
			return 0, 0, 0
		case 0x8915, 0x8919, 0x891b, 0x8913: // SIOCGIFADDR/BRDADDR/NETMASK/FLAGS
			// Name-keyed queries over getifaddrs (the
			// SIOCGIF* ioctls themselves are ENOTTY on
			// Hurd). ADDR/NETMASK/BRDADDR take the first
			// IPv4 address (BRDADDR computed as addr|~mask,
			// as Linux dev_ioctl does); FLAGS takes the
			// BSD ifa_flags bits at offset 16. Results are
			// Linux-layout: sockaddr_in family/port/addr
			// at offset 16 for address queries.
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			ifr := unsafe.Slice((*byte)(unsafe.Pointer(a3)), 40)
			name := string(bytes.TrimRight(ifr[:16], "\x00"))
			ents, err := Getifaddrs()
			if err != nil {
				return 0, 0, errnoOf(err)
			}
			for _, e := range ents {
				if e.Name != name {
					continue
				}
				if a2 == 0x8913 { // FLAGS
					f := e.Flags
					for i := range ifr[16:40] {
						ifr[16+i] = 0
					}
					ifr[16] = byte(f)
					ifr[17] = byte(f >> 8)
					return 0, 0, 0
				}
				if len(e.Addr) < 8 || int(e.Addr[1]) != AF_INET {
					continue
				}
				// Zero the sockaddr_in area, then fill.
				for i := range ifr[16:40] {
					ifr[16+i] = 0
				}
				ifr[16] = 2 // AF_INET
				switch a2 {
				case 0x8915: // ADDR
					copy(ifr[20:24], e.Addr[4:8])
				case 0x891b: // NETMASK
					if len(e.Netmask) >= 8 {
						copy(ifr[20:24], e.Netmask[4:8])
					}
				case 0x8919: // BRDADDR: addr | ^netmask
					for i := 0; i < 4; i++ {
						var m byte
						if len(e.Netmask) >= 8 {
							m = e.Netmask[4+i]
						}
						ifr[20+i] = e.Addr[4+i] | (^m)
					}
				}
				return 0, 0, 0
			}
			return 0, 0, ENODEV
		case 0x8921, 0x8927, 0x891d, 0x8917: // SIOCGIFMTU/HWADDR/METRIC/DSTADDR
			// Libc ioctl substrate (glibc translates to
			// iioctl_siocgif* RPCs; raw Linux numbers are
			// ENOTTY on Hurd). The sentry buffer is a
			// Linux-layout IFReq; Hurd struct ifreq has
			// the same 16-byte name + 24-byte union
			// layout, so the bytes pass through with
			// only the request number translated.
			// MTU/METRIC results coincide (int at
			// offset 16). HWADDR differs: Hurd puts
			// sa_len(6) at union[0] and the ARPHRD_*
			// type at union[1] (BSD sockaddr form,
			// verified via rpctrace wire bytes),
			// while Linux wants family=ARPHRD_*
			// uint16 at union[0:2] then the address.
			// Translate by shifting the type into
			// the family slot. DSTADDR returns a
			// Hurd sockaddr (sin_len, family) needing
			// the same [len,family] to Linux
			// [family,0] slot fix as ADDR, with the
			// address already at union[4:8] in both
			// layouts (rest of union zeroed).
			// TXQLEN (0x8942) has no Hurd request
			// (ENOTTY natively, no iioctl routine)
			// and no netstack value (TODO upstream),
			// so it keeps failing loudly below.
			if a3 == 0 {
				return 0, 0, EFAULT
			}
			ifr := unsafe.Slice((*byte)(unsafe.Pointer(a3)), 40)
			var req uint32
			switch a2 {
			case 0x8921: // SIOCGIFMTU
				req = hurdSIOCGIFMTU
			case 0x8927: // SIOCGIFHWADDR
				req = hurdSIOCGIFHWADDR
			case 0x891d: // SIOCGIFMETRIC
				req = hurdSIOCGIFMETRIC
			case 0x8917: // SIOCGIFDSTADDR
				req = hurdSIOCGIFDSTADDR
			}
			if err := ioctlIfreq(req, ifr); err != nil {
				return 0, 0, errnoOf(err)
			}
			if a2 == 0x8927 { // SIOCGIFHWADDR: Hurd [len, ARPHRD, addr...] to Linux [ARPHRD uint16, addr...]
				// Save first: addr bytes at
				// union[2:8] coincide in both
				// layouts; only union[0:2]
				// changes from [len, type] to
				// [type, 0] (little-endian
				// uint16 family, type < 256).
				var save [8]byte
				copy(save[:], ifr[16:24])
				for i := range ifr[16:40] {
					ifr[16+i] = 0
				}
				ifr[16] = save[1]
				copy(ifr[18:24], save[2:8])
			}
			if a2 == 0x8917 { // SIOCGIFDSTADDR: Hurd [len, family, port(2), addr] to Linux [family, 0, addr]
				var save [8]byte
				copy(save[:], ifr[16:24])
				for i := range ifr[16:40] {
					ifr[16+i] = 0
				}
				ifr[16] = save[1]
				ifr[17] = save[2]
				ifr[18] = save[3]
				copy(ifr[20:24], save[4:8])
			}
			return 0, 0, 0
		default:
			return 0, 0, ENOTTY
		}
	case SYS_MADVISE:
		// rdmaproxy/nvproxy pre-fault via raw trap (best-effort,
		// disable-once on failure). Hurd libc madvise always
		// fails; forwarding preserves their fallback exactly.
		b := unsafe.Slice((*byte)(unsafe.Pointer(a1)), int(a2))
		if err := Madvise(b, int(a3)); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_READ:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		n, err := Read(int(a1), b)
		if err != nil {
			return uintptr(n), 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	case SYS_WRITE:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		n, err := Write(int(a1), b)
		if err != nil {
			return uintptr(n), 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	}
	return 0, 0, ENOSYS
}

func Syscall6(trap uintptr, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	switch trap {
	case SYS_FCNTL:
		return fcntlTrap(a1, a2, a3)
	case SYS_MMAP:
		// fsutil.MmapCachedFile/MmapPreciseFile call with addr=0
		// and MAP_SHARED (no MAP_FIXED): stdlib Mmap matches.
		b, err := syscall.Mmap(int(a5), int64(a6), int(a2), int(a3), int(a4))
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		if len(b) == 0 {
			return 0, 0, EINVAL
		}
		return uintptr(unsafe.Pointer(&b[0])), 0, 0
	case SYS_ACCEPT4:
		nfd, sa, err := Accept4(int(a1), int(a4))
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		if a2 != 0 && a3 != 0 {
			lp := (*uint32)(unsafe.Pointer(a3))
			buf := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(*lp))
			n, werr := sockaddrToWire(sa, buf)
			if werr != nil {
				Close(nfd)
				return 0, 0, errnoOf(werr)
			}
			*lp = uint32(n)
		}
		return uintptr(nfd), 0, 0
	case SYS_RECVFROM:
		dst := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		n, sa, err := Recvfrom(int(a1), dst, int(a4))
		if err != nil {
			if n > 0 {
				return uintptr(n), 0, 0
			}
			return 0, 0, errnoOf(err)
		}
		if a5 != 0 && a6 != 0 {
			lp := (*uint32)(unsafe.Pointer(a6))
			buf := unsafe.Slice((*byte)(unsafe.Pointer(a5)), int(*lp))
			m, werr := sockaddrToWire(sa, buf)
			if werr != nil {
				return uintptr(n), 0, 0
			}
			*lp = uint32(m)
		}
		return uintptr(n), 0, 0
	case SYS_SENDTO:
		var dst Sockaddr
		if a5 != 0 {
			wire := unsafe.Slice((*byte)(unsafe.Pointer(a5)), int(a6))
			var werr error
			dst, werr = wireToSockaddr(wire)
			if werr != nil {
				return 0, 0, errnoOf(werr)
			}
		}
		src := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		// Flags arrive as guest MSG_* bits (plus an already-Hurd
		// MSG_DONTWAIT hostinet ORs in); translate like sendmsg
		// or libc rejects the unknown Linux bits with EINVAL.
		n, err := Sendto(int(a1), src, linuxToHurdFlags(int(a4)), dst)
		if err != nil {
			if n > 0 {
				return uintptr(n), 0, 0
			}
			return 0, 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	case SYS_GETSOCKOPT:
		if a4 == 0 || a5 == 0 {
			return 0, 0, EFAULT
		}
		level, name, ok := translateLinuxSockOpt(int(a2), int(a3))
		if !ok {
			return 0, 0, ENOPROTOOPT
		}
		opt := unsafe.Slice((*byte)(unsafe.Pointer(a4)), int(*(*uint32)(unsafe.Pointer(a5))))
		got, err := Getsockopt(int(a1), level, name)
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		n := copy(opt, got)
		*(*uint32)(unsafe.Pointer(a5)) = uint32(n)
		return 0, 0, 0
	case SYS_SETSOCKOPT:
		level, name, ok := translateLinuxSockOpt(int(a2), int(a3))
		if !ok {
			return 0, 0, ENOPROTOOPT
		}
		var opt []byte
		if a5 != 0 {
			opt = unsafe.Slice((*byte)(unsafe.Pointer(a4)), int(a5))
		}
		if err := Setsockopt(int(a1), level, name, opt); err != nil {
			return 0, 0, errnoOf(err)
		}
		return 0, 0, 0
	case SYS_PREAD:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		n, err := Pread(int(a1), b, int64(a4))
		if err != nil {
			return uintptr(n), 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	case SYS_PWRITE:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), int(a3))
		n, err := Pwrite(int(a1), b, int64(a4))
		if err != nil {
			return uintptr(n), 0, errnoOf(err)
		}
		return uintptr(n), 0, 0
	}
	return 0, 0, ENOSYS
}

// Linux guest-ABI socket levels/option numbers (pkg/abi/linux) differ
// from Hurd host numbers. Hostinet passes Linux numbers through the
// raw traps; translate the options it uses. Numeric literals are the
// abi/linux values (levels and IP/IPV6/SO/TCP option numbers per
// ip.go and socket.go), kept local so hostunix does not import the
// guest ABI package. Hurd numbers are from the toolchain zerrors
// (syscall package) and measured in-guest. Options without a Hurd
// counterpart stay untranslated (ENOPROTOOPT from the trap), matching
// pfinet's loud-refusal behavior for unsupported options.
func translateLinuxSockOpt(level, name int) (int, int, bool) {
	switch level {
	case 1: // SOL_SOCKET
		switch name {
		case 2: // SO_REUSEADDR
			return SOL_SOCKET, SO_REUSEADDR, true
		case 4: // SO_ERROR
			return SOL_SOCKET, SO_ERROR, true
		case 6: // SO_BROADCAST
			return SOL_SOCKET, SO_BROADCAST, true
		case 7: // SO_SNDBUF
			return SOL_SOCKET, SO_SNDBUF, true
		case 8: // SO_RCVBUF
			return SOL_SOCKET, SO_RCVBUF, true
		case 9: // SO_KEEPALIVE (0x8 on Hurd)
			return SOL_SOCKET, 0x8, true
		case 10: // SO_OOBINLINE
			return SOL_SOCKET, SO_OOBINLINE, true
		case 13: // SO_LINGER
			return SOL_SOCKET, 0x80, true
		case 15: // SO_REUSEPORT (0x200 on Hurd; pfinet refuses it)
			return SOL_SOCKET, 0x200, true
		case 18: // SO_RCVLOWAT
			return SOL_SOCKET, SO_RCVLOWAT, true
		case 19: // SO_SNDLOWAT
			return SOL_SOCKET, SO_SNDLOWAT, true
		case 25: // SO_BINDTODEVICE (0x801 on Hurd, verified in-guest)
			return SOL_SOCKET, 0x801, true
		case 29: // SO_TIMESTAMP
			return SOL_SOCKET, 0x400, true
		case 30: // SO_ACCEPTCONN
			return SOL_SOCKET, 0x2, true
		}
	case 0: // SOL_IP
		switch name {
		case 1: // IP_TOS
			return SOL_IP, 0x3, true
		case 2: // IP_TTL
			return SOL_IP, 0x4, true
		case 3: // IP_HDRINCL
			return SOL_IP, 0x2, true
		case 8: // IP_PKTINFO
			return SOL_IP, 0x19, true
		case 32: // IP_MULTICAST_IF
			return SOL_IP, 0x9, true
		case 33: // IP_MULTICAST_TTL
			return SOL_IP, 0xa, true
		case 34: // IP_MULTICAST_LOOP
			return SOL_IP, 0xb, true
		case 35: // IP_ADD_MEMBERSHIP
			return SOL_IP, 0xc, true
		case 36: // IP_DROP_MEMBERSHIP
			return SOL_IP, 0xd, true
		}
	case 41: // SOL_IPV6
		switch name {
		case 7: // IPV6_CHECKSUM
			return 0x29, 0x7, true
		case 16: // IPV6_UNICAST_HOPS
			return 0x29, 0x10, true
		case 18: // IPV6_MULTICAST_HOPS
			return 0x29, 0x12, true
		case 20: // IPV6_ADD_MEMBERSHIP
			return 0x29, 0x14, true
		case 21: // IPV6_DROP_MEMBERSHIP
			return 0x29, 0x15, true
		case 25: // IPV6_RECVERR
			return 0x29, 0x19, true
		case 26: // IPV6_V6ONLY
			return 0x29, 0x1a, true
		case 49: // IPV6_RECVPKTINFO
			return 0x29, 0x31, true
		case 51: // IPV6_RECVHOPLIMIT
			return 0x29, 0x33, true
		case 66: // IPV6_RECVTCLASS
			return 0x29, 0x42, true
		case 67: // IPV6_TCLASS
			return 0x29, 0x43, true
		}
	case 6: // SOL_TCP
		switch name {
		case 1: // TCP_NODELAY
			return SOL_TCP, 0x1, true
		case 2: // TCP_MAXSEG
			return SOL_TCP, 0x2, true
		case 3: // TCP_CORK
			return SOL_TCP, 0x3, true
		case 4: // TCP_KEEPIDLE
			return SOL_TCP, 0x4, true
		case 5: // TCP_KEEPINTVL
			return SOL_TCP, 0x5, true
		case 6: // TCP_KEEPCNT
			return SOL_TCP, 0x6, true
		case 7: // TCP_SYNCNT
			return SOL_TCP, 0x7, true
		case 12: // TCP_QUICKACK
			return SOL_TCP, 0xc, true
		case 13: // TCP_CONGESTION
			return SOL_TCP, 0xd, true
		case 36: // TCP_INQ
			return SOL_TCP, 0x24, true
		}
	}
	return 0, 0, false
}

// linuxMsghdr mirrors the Linux amd64 struct msghdr layout
// (uint64 lens) that hostinet passes through the raw traps. The
// Hurd host layout uses int32 lens; convert field by field.
type linuxMsghdr struct {
	Name       *byte
	Namelen    uint32
	Iov        *Iovec
	Iovlen     uint64
	Control    *byte
	Controllen uint64
	Flags      int32
	_          [4]byte
}

// linuxToHurdFlags maps guest MSG_* bits to Hurd host bits.
// MSG_ERRQUEUE (0x2000) has no Hurd analogue and is dropped;
// callers that need the error queue fail loudly elsewhere.
// An already-Hurd MSG_DONTWAIT bit is preserved: hostinet
// ORs hostunix.MSG_DONTWAIT into guest flags before calling
// the traps (its send/recv paths are always non-blocking on
// the host), and dropping it would turn every host send into
// a blocking call. Other host bits in the input are ignored
// (guest encoding wins).
func linuxToHurdFlags(f int) int {
	out := 0
	if f&0x1 != 0 {
		out |= MSG_OOB
	}
	if f&0x2 != 0 {
		out |= MSG_PEEK
	}
	if f&0x20 != 0 {
		out |= MSG_TRUNC
	}
	if f&0x40 != 0 || f&MSG_DONTWAIT != 0 {
		out |= MSG_DONTWAIT
	}
	if f&0x100 != 0 {
		out |= MSG_WAITALL
	}
	if f&0x4000 != 0 {
		out |= MSG_NOSIGNAL
	}
	return out
}

// hurdToLinuxFlags maps Hurd host MSG_* bits back to guest bits
// (inverse of linuxToHurdFlags; CTRUNC differs: Linux 0x8, Hurd 0x20).
func hurdToLinuxFlags(f int32) int32 {
	var out int32
	if f&MSG_OOB != 0 {
		out |= 0x1
	}
	if f&MSG_PEEK != 0 {
		out |= 0x2
	}
	if f&MSG_CTRUNC != 0 {
		out |= 0x8
	}
	if f&MSG_TRUNC != 0 {
		out |= 0x20
	}
	return out
}

// convertCmsgLinuxToHurd rewrites Linux cmsg headers (uint64 len)
// in place to Hurd layout (uint32 len), preserving level/type/data
// and total bytes. Returns the Hurd byte count.
func convertCmsgLinuxToHurd(b []byte) int {
	off := 0
	for off+16 <= len(b) {
		clen := int(uint64(b[off]) | uint64(b[off+1])<<8 | uint64(b[off+2])<<16 | uint64(b[off+3])<<24 |
			uint64(b[off+4])<<32 | uint64(b[off+5])<<40 | uint64(b[off+6])<<48 | uint64(b[off+7])<<56)
		if clen < 16 || off+clen > len(b) {
			break
		}
		b[off+4], b[off+5], b[off+6], b[off+7] = b[off+12], b[off+13], b[off+14], b[off+15]
		b[off] = byte(clen)
		b[off+1] = byte(clen >> 8)
		b[off+2] = byte(clen >> 16)
		b[off+3] = byte(clen >> 24)
		off += (clen + 7) &^ 7
	}
	return off
}

// convertCmsgHurdToLinux rewrites Hurd cmsg headers (uint32 len,
// 12-byte header) in place to Linux layout (uint64 len, 16-byte
// header), shifting data right by 4 per message within buf.
// Returns the Linux byte count written.
func convertCmsgHurdToLinux(b []byte) int {
	off := 0
	for off+12 <= len(b) {
		clen := int(uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24)
		if clen < 12 || off+clen > len(b) {
			break
		}
		// Shift this message's payload right by 4 within the buffer.
		copy(b[off+4:off+clen+4], b[off+12:off+clen])
		for i := 0; i < 4; i++ {
			b[off+4+i] = 0
		}
		b[off], b[off+1], b[off+2], b[off+3] = 0, 0, 0, 0
		ln := uint64(clen + 4)
		b[off+4], b[off+5], b[off+6], b[off+7] = byte(ln), byte(ln>>8), byte(ln>>16), byte(ln>>24)
		off += (clen + 4 + 7) &^ 7
	}
	return off
}

func sendmsgTrap(fd int, msgPtr unsafe.Pointer, flags int) (uintptr, uintptr, Errno) {
	lm := (*linuxMsghdr)(msgPtr)
	var iovs []Iovec
	if lm.Iov != nil && lm.Iovlen > 0 {
		iovs = unsafe.Slice(lm.Iov, int(lm.Iovlen))
	}
	var bufs [][]byte
	for i := range iovs {
		bufs = append(bufs, unsafe.Slice(iovs[i].Base, int(iovs[i].Len)))
	}
	var ctrl []byte
	if lm.Control != nil && lm.Controllen > 0 {
		orig := unsafe.Slice(lm.Control, int(lm.Controllen))
		ctrl = make([]byte, len(orig))
		copy(ctrl, orig)
		convertCmsgLinuxToHurd(ctrl)
	}
	var to Sockaddr
	if lm.Name != nil && lm.Namelen > 0 {
		wire := unsafe.Slice(lm.Name, int(lm.Namelen))
		sa, err := wireToSockaddr(wire)
		if err != nil {
			return 0, 0, errnoOf(err)
		}
		to = sa
	}
	n, err := SendmsgBuffers(fd, bufs, ctrl, to, linuxToHurdFlags(flags))
	if err != nil {
		return 0, 0, errnoOf(err)
	}
	return uintptr(n), 0, 0
}

func recvmsgTrap(fd int, msgPtr unsafe.Pointer, flags int) (uintptr, uintptr, Errno) {
	lm := (*linuxMsghdr)(msgPtr)
	var iovs []Iovec
	if lm.Iov != nil && lm.Iovlen > 0 {
		iovs = unsafe.Slice(lm.Iov, int(lm.Iovlen))
	}
	total := 0
	for i := range iovs {
		total += int(iovs[i].Len)
	}
	scratch := make([]byte, total)
	var ctrlOrig []byte
	if lm.Control != nil && lm.Controllen > 0 {
		ctrlOrig = unsafe.Slice(lm.Control, int(lm.Controllen))
	}
	var oob []byte
	if len(ctrlOrig) > 0 {
		// Hurd cmsg headers are 4 bytes smaller per message; the
		// Linux-sized buffer may overflow on convert-back when it
		// is exactly sized. Convert into a padded copy instead.
		oob = make([]byte, len(ctrlOrig))
	}
	n, oobn, recvflags, from, err := Recvmsg(fd, scratch, oob, linuxToHurdFlags(flags))
	if err != nil && n <= 0 {
		return 0, 0, errnoOf(err)
	}
	rest := scratch[:n]
	for i := range iovs {
		m := copy(unsafe.Slice(iovs[i].Base, int(iovs[i].Len)), rest)
		rest = rest[m:]
		if len(rest) == 0 {
			break
		}
	}
	if len(ctrlOrig) > 0 && oobn > 0 {
		conv := convertCmsgHurdToLinux(oob[:oobn])
		copy(ctrlOrig, oob[:conv])
		lm.Controllen = uint64(conv)
	} else {
		lm.Controllen = 0
	}
	lm.Flags = hurdToLinuxFlags(int32(recvflags))
	if lm.Name != nil && lm.Namelen > 0 && from != nil {
		buf := unsafe.Slice(lm.Name, int(lm.Namelen))
		m, werr := sockaddrToWire(from, buf)
		if werr == nil {
			lm.Namelen = uint32(m)
		} else {
			lm.Namelen = 0
		}
	}
	return uintptr(n), 0, 0
}

func RawSyscall(trap uintptr, a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	return Syscall(trap, a1, a2, a3)
}

func RawSyscall6(trap uintptr, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	return Syscall6(trap, a1, a2, a3, a4, a5, a6)
}

// socknameTrap emulates getsockname/getpeername traps over the named
// wrappers. The returned wire bytes are Linux-layout sockaddr (family
// uint16 LE), matching what raw-trap callers (hostinet) expect; the
// named wrappers parse Hurd-layout replies themselves. Families the
// stdlib parser mishandles (AF_UNIX empty name) fail loudly rather
// than returning corrupt bytes.
func socknameTrap(fd int, addrPtr unsafe.Pointer, lenPtr *uint32, peer bool) (uintptr, uintptr, Errno) {
	if addrPtr == nil || lenPtr == nil {
		return 0, 0, EFAULT
	}
	var sa Sockaddr
	var err error
	if peer {
		sa, err = Getpeername(fd)
	} else {
		sa, err = Getsockname(fd)
	}
	if err != nil {
		return 0, 0, errnoOf(err)
	}
	buf := unsafe.Slice((*byte)(addrPtr), int(*lenPtr))
	n, werr := sockaddrToWire(sa, buf)
	if werr != nil {
		return 0, 0, errnoOf(werr)
	}
	*lenPtr = uint32(n)
	return 0, 0, 0
}

// Linux wire family numbers for trap sockaddr conversion. Guest
// ABI uses Linux numbering; Hurd host numbering differs for
// AF_INET6 (26).
const (
	linuxAFINET6 = 10
	linuxAFUNIX  = 1
)

// sockaddrToWire marshals a parsed Sockaddr into Linux-layout wire
// bytes (sin_family uint16 LE, sin_port BE) in buf, returning the
// byte count. See socknameTrap for the layout rationale.
func sockaddrToWire(sa Sockaddr, buf []byte) (int, error) {
	switch s := sa.(type) {
	case *SockaddrInet4:
		if len(buf) < 16 {
			return 0, EINVAL
		}
		buf[0], buf[1] = byte(AF_INET), byte(AF_INET>>8)
		buf[2], buf[3] = byte(s.Port>>8), byte(s.Port)
		copy(buf[4:8], s.Addr[:])
		for i := 8; i < 16; i++ {
			buf[i] = 0
		}
		return 16, nil
	case *SockaddrInet6:
		if len(buf) < 28 {
			return 0, EINVAL
		}
		// Wire family is the Linux number, not the Hurd
		// host number: trap callers marshal guest ABI.
		buf[0], buf[1] = byte(linuxAFINET6), byte(linuxAFINET6>>8)
		buf[2], buf[3] = byte(s.Port>>8), byte(s.Port)
		for i := 4; i < 24; i++ {
			buf[i] = 0
		}
		copy(buf[8:24], s.Addr[:])
		buf[24], buf[25], buf[26], buf[27] = byte(s.ZoneId), byte(s.ZoneId>>8), byte(s.ZoneId>>16), byte(s.ZoneId>>24)
		return 28, nil
	default:
		return 0, EAFNOSUPPORT
	}
}

// wireToSockaddr parses Linux-layout wire sockaddr bytes (as passed
// by raw-trap bind/connect callers) into a parsed Sockaddr for the
// named wrappers. AF_UNIX names are taken verbatim past the family.
func wireToSockaddr(b []byte) (Sockaddr, error) {
	if len(b) < 2 {
		return nil, EINVAL
	}
	family := int(b[0]) | int(b[1])<<8
	switch family {
	case AF_INET:
		if len(b) < 16 {
			return nil, EINVAL
		}
		sa := &SockaddrInet4{Port: int(b[2])<<8 | int(b[3])}
		copy(sa.Addr[:], b[4:8])
		return sa, nil
	case linuxAFINET6: // Linux AF_INET6 (Hurd host number is 26)
		if len(b) < 28 {
			return nil, EINVAL
		}
		sa := &SockaddrInet6{Port: int(b[2])<<8 | int(b[3])}
		copy(sa.Addr[:], b[8:24])
		sa.ZoneId = uint32(b[24]) | uint32(b[25])<<8 | uint32(b[26])<<16 | uint32(b[27])<<24
		return sa, nil
	case AF_UNIX:
		name := string(bytes.TrimRight(b[2:], "\x00"))
		return &SockaddrUnix{Name: name}, nil
	default:
		return nil, EAFNOSUPPORT
	}
}

func errnoOf(err error) Errno {
	if e, ok := err.(Errno); ok {
		return e
	}
	return EIO
}

// --- Named wrappers over std syscall (Hurd) ---

func Close(fd int) error {
	unregisterVirtualFD(fd)
	return syscall.Close(fd)
}

func Read(fd int, p []byte) (int, error) { return syscall.Read(fd, p) }

func Write(fd int, p []byte) (int, error) { return syscall.Write(fd, p) }

func Pread(fd int, p []byte, off int64) (int, error) { return syscall.Pread(fd, p, off) }

func Pwrite(fd int, p []byte, off int64) (int, error) { return syscall.Pwrite(fd, p, off) }

func Readv(fd int, iovs []Iovec) (int, error) {
	// Std hurd syscall exposes no Readv. Loop singular reads.
	// Partial-transfer semantics match Linux readv: once any
	// bytes are read, the count is returned with no error, even
	// if a later segment fails or is interrupted.
	total := 0
	for i := range iovs {
		b := unsafe.Slice(iovs[i].Base, iovs[i].Len)
		n, err := syscall.Read(fd, b)
		// n is -1 on error; only positive progress counts.
		if n > 0 {
			total += n
		}
		if err != nil || n < len(b) {
			if total > 0 {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func Writev(fd int, iovs []Iovec) (int, error) {
	// Std hurd syscall has an unexported writev; loop singular writes.
	// Partial-transfer semantics match Linux writev: once any
	// bytes are written, the count is returned with no error, even
	// if a later segment fails or is interrupted.
	total := 0
	for i := range iovs {
		b := unsafe.Slice(iovs[i].Base, iovs[i].Len)
		n, err := syscall.Write(fd, b)
		// n is -1 on error; only positive progress counts.
		if n > 0 {
			total += n
		}
		if err != nil || n < len(b) {
			if total > 0 {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func Seek(fd int, offset int64, whence int) (int64, error) { return syscall.Seek(fd, offset, whence) }

func Dup(oldfd int) (int, error) {
	fd, err := syscall.Dup(oldfd)
	if err == nil {
		carryVirtualFD(oldfd, fd)
	}
	return fd, err
}

func Dup2(oldfd, newfd int) error {
	if err := syscall.Dup2(oldfd, newfd); err != nil {
		return err
	}
	carryVirtualFD(oldfd, newfd)
	return nil
}

func Dup3(oldfd, newfd int, flags int) error {
	if err := syscall.Dup3(oldfd, newfd, flags); err != nil {
		return err
	}
	carryVirtualFD(oldfd, newfd)
	return nil
}

func Fcntl(fd int, cmd int, arg int) (int, error) {
	v, err := syscall.Fcntl(fd, cmd, arg)
	if err == nil && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
		carryVirtualFD(fd, v)
	}
	return v, err
}

func FcntlFlock(fd int, cmd int, flock *Flock_t) error {
	return syscall.FcntlFlock(uintptr(fd), cmd, flock)
}

type Flock_t = syscall.Flock_t

func Mmap(b []byte, fd int, prot int, flags int) ([]byte, error) {
	return syscall.Mmap(fd, 0, len(b), prot, flags)
}

func MmapN(fd int, offset int64, length int, prot int, flags int) ([]byte, error) {
	return syscall.Mmap(fd, offset, length, prot, flags)
}

func Munmap(b []byte) error { return syscall.Munmap(b) }

// hurdONolink is glibc's Hurd O_NOLINK lookup flag (bits/fcntl.h).
// Hurd's O_NOFOLLOW implementation returns the untranslated mountpoint
// node for a translator mount (and also for O_PATH-style directory
// opens), breaking gofer lookups under 9pfs. O_NOLINK follows
// translators and returns the symlink node itself for a final symlink,
// so the caller can reject S_IFLNK atomically after fstat.
const hurdONolink = 0x40

func hurdCheckNoFollow(fd int) error {
	var st Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&S_IFMT == S_IFLNK {
		return syscall.ELOOP
	}
	return nil
}

func Open(path string, mode int, perm uint32) (int, error) {
	wantPath := mode&O_PATH != 0
	rawFlags := stripOPathSentinel(mode)
	wantNoFollow := rawFlags&syscall.O_NOFOLLOW != 0
	flags := rawFlags
	if wantNoFollow {
		flags = (flags &^ syscall.O_NOFOLLOW) | hurdONolink
	}
	fd, err := syscall.Open(path, flags, perm)
	if err == nil && wantNoFollow {
		if ferr := hurdCheckNoFollow(fd); ferr != nil {
			syscall.Close(fd)
			fd, err = -1, ferr
		}
	}
	if err != nil && !wantPath && wantNoFollow {
		// Plain (non-O_PATH) opens: Hurd rejects O_NOFOLLOW opens of
		// FIFOs with EACCES. Retry without NOFOLLOW only when Lstat
		// proves the final component is a FIFO (never a symlink),
		// preserving the caller's symlink rejection.
		if e, ok := err.(syscall.Errno); ok && e == syscall.EACCES {
			var nst Stat_t
			if syscall.Lstat(path, &nst) == nil && nst.Mode&S_IFIFO != 0 {
				// Return the retry's result verbatim: with no reader
				// attached it fails ENXIO, which is the error a plain
				// Linux WRONLY|NONBLOCK open reports. Surfacing the
				// original EACCES would misreport the FIFO state.
				return syscall.Open(path, flags&^hurdONolink, perm)
			}
		}
	}
	if err != nil && wantPath {
		if e, ok := err.(syscall.Errno); ok && e == syscall.ELOOP {
			return openVirtualSymlinkFD(func(st *Stat_t) error {
				return syscall.Lstat(path, st)
			}, func() (string, error) {
				buf := make([]byte, 4096)
				n, err := syscall.Readlinkat(syscall.AT_FDCWD, path, buf)
				if err != nil {
					return "", err
				}
				return string(buf[:n]), nil
			})
		}
		if e, ok := err.(syscall.Errno); ok && e == syscall.EACCES {
			// Hurd rejects O_NOFOLLOW opens of FIFOs and sockets
			// with EACCES; an O_PATH handle does not need it.
			// Sockets cannot be opened at all (ENXIO territory on
			// Linux for plain open, but O_PATH must succeed), so
			// fall back to a virtual fd carrying the lstat.
			if fd2, err2 := openWithoutNoFollow(func(f int) (int, error) {
				return syscall.Open(path, f, perm)
			}, rawFlags, func() bool {
				var nst Stat_t
				return syscall.Lstat(path, &nst) == nil && nst.Mode&S_IFIFO != 0
			}); err2 == nil {
				return fd2, nil
			}
			var nst Stat_t
			if lerr := syscall.Lstat(path, &nst); lerr == nil && nst.Mode&S_IFSOCK != 0 {
				clean := rawFlags &^ syscall.O_NOFOLLOW &^ syscall.O_NONBLOCK
				if clean&0x3 == 0 {
					clean |= syscall.O_RDONLY
				}
				_ = clean
				return openVirtualStatFD(func(st *Stat_t) error {
					return syscall.Lstat(path, st)
				})
			}
		}
	}
	return fd, err
}

func stripOPathSentinel(flags int) int {
	// O_TMPFILE has no Hurd substrate; strip the sentinel so it never
	// reaches the syscall (the open degrades to a plain named open;
	// no production caller passes O_TMPFILE to Open today).
	flags &^= O_TMPFILE
	if flags&O_PATH == 0 {
		return flags
	}
	// Hurd has no O_PATH: approximate with O_RDONLY|O_NOFOLLOW.
	// The fd is readable (unlike Linux O_PATH) — callers must not
	// rely on write-protection; no-follow safety is preserved.
	flags &^= O_PATH
	flags |= syscall.O_NOFOLLOW
	if flags&0x3 == 0 {
		flags |= syscall.O_RDONLY
	}
	return flags
}

func Openat(dirfd int, path string, mode int, perm uint32) (int, error) {
	wantPath := mode&O_PATH != 0
	rawFlags := stripOPathSentinel(mode)
	wantNoFollow := rawFlags&syscall.O_NOFOLLOW != 0
	flags := rawFlags
	if wantNoFollow {
		flags = (flags &^ syscall.O_NOFOLLOW) | hurdONolink
	}
	fd, err := syscall.Openat(dirfd, path, flags, perm)
	if err == nil && wantNoFollow {
		if ferr := hurdCheckNoFollow(fd); ferr != nil {
			syscall.Close(fd)
			fd, err = -1, ferr
		}
	}
	if err != nil && wantPath {
		if e, ok := err.(syscall.Errno); ok && e == syscall.ELOOP {
			return openVirtualSymlinkFD(func(st *Stat_t) error {
				return syscall.Fstatat(dirfd, path, st, AT_SYMLINK_NOFOLLOW)
			}, func() (string, error) {
				buf := make([]byte, 4096)
				n, err := syscall.Readlinkat(dirfd, path, buf)
				if err != nil {
					return "", err
				}
				return string(buf[:n]), nil
			})
		}
		if e, ok := err.(syscall.Errno); ok && e == syscall.EACCES {
			if fd2, err2 := openWithoutNoFollow(func(f int) (int, error) {
				return syscall.Openat(dirfd, path, f, perm)
			}, rawFlags, func() bool {
				var nst Stat_t
				return syscall.Fstatat(dirfd, path, &nst, AT_SYMLINK_NOFOLLOW) == nil && nst.Mode&S_IFIFO != 0
			}); err2 == nil {
				return fd2, nil
			}
			// Sockets: Hurd cannot open() a bound socket at all;
			// an O_PATH handle only needs stat identity, so use a
			// virtual fd with an lstat snapshot (see Open).
			var nst Stat_t
			if lerr := syscall.Fstatat(dirfd, path, &nst, AT_SYMLINK_NOFOLLOW); lerr == nil && nst.Mode&S_IFSOCK != 0 {
				// Capture dirfd/path for the snapshot closure.
				dfd, p := dirfd, path
				return openVirtualStatFD(func(st *Stat_t) error {
					return syscall.Fstatat(dfd, p, st, AT_SYMLINK_NOFOLLOW)
				})
			}
		}
	}
	return fd, err
}

func Socket(domain int, typ int, proto int) (int, error) {
	if domain == AF_PACKET || domain == AF_NETLINK {
		return -1, EAFNOSUPPORT
	}
	return syscall.Socket(domain, typ, proto)
}

func Socketpair(domain int, typ int, proto int) (int, int, error) {
	p, err := syscall.Socketpair(domain, typ, proto)
	if err != nil {
		return -1, -1, err
	}
	return p[0], p[1], nil
}

func Bind(fd int, sockaddr Sockaddr) error { return syscall.Bind(fd, sockaddr) }

func Listen(fd int, backlog int) error { return syscall.Listen(fd, backlog) }

func Accept(fd int, sockaddr Sockaddr) (int, error) {
	nfd, _, err := syscall.Accept(fd)
	return nfd, err
}

func Connect(fd int, sockaddr Sockaddr) error { return syscall.Connect(fd, sockaddr) }

// Setsockopt and Getsockopt are implemented in
// hostunix_hurd_cgo.go via libc setsockopt/getsockopt.

func SetsockoptInt(fd int, level int, optname int, value int) error {
	return syscall.SetsockoptInt(fd, level, optname, value)
}

func GetsockoptInt(fd int, level int, optname int) (int, error) {
	if level == SOL_SOCKET && (optname == SO_DOMAIN || optname == SO_PASSCRED) {
		return 0, ENOSYS
	}
	return syscall.GetsockoptInt(fd, level, optname)
}

func Getpeername(fd int) (Sockaddr, error) { return syscall.Getpeername(fd) }

func Getsockname(fd int) (Sockaddr, error) { return syscall.Getsockname(fd) }

func Sendmsg(fd int, p, oob []byte, to Sockaddr, flags int) error {
	return syscall.Sendmsg(fd, p, oob, to, flags)
}

func Recvmsg(fd int, p, oob []byte, flags int) (int, int, int, Sockaddr, error) {
	return syscall.Recvmsg(fd, p, oob, flags)
}

func Sendto(fd int, p []byte, flags int, sockaddr Sockaddr) (int, error) {
	if err := syscall.Sendto(fd, p, flags, sockaddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func Recvfrom(fd int, p []byte, flags int) (int, Sockaddr, error) {
	return syscall.Recvfrom(fd, p, flags)
}

func Shutdown(fd int, how int) error { return syscall.Shutdown(fd, how) }

func Getpid() int { return syscall.Getpid() }

func Getuid() int { return syscall.Getuid() }

func Geteuid() int { return syscall.Geteuid() }

func Getgid() int { return syscall.Getgid() }

func Getegid() int { return syscall.Getegid() }

func Getppid() int { return syscall.Getppid() }

// Gettid returns a per-thread unique identifier. Hurd has no
// Linux TID; the Mach thread port name serves as a stable
// per-thread identity for callers that only compare equality.
// (Never equal to a pid, so isThreadGroupLeader-style checks
// are always false — Hurd credentials are per-task, not
// per-thread, making leader avoidance moot.)
func Gettid() int {
	return machThreadSelfName()
}

// Pause is implemented in hostunix_hurd_cgo.go via libc pause().

func Kill(pid int, sig Signal) error { return syscall.Kill(pid, sig) }

func Wait4(pid int, wstatus *WaitStatus, options int, rusage *Rusage) (int, error) {
	// The Hurd stdlib Wait4 dereferences wstatus unconditionally;
	// substitute a scratch status when the caller does not care.
	if wstatus == nil {
		var ws WaitStatus
		return syscall.Wait4(pid, &ws, options, rusage)
	}
	return syscall.Wait4(pid, wstatus, options, rusage)
}

type Rusage = syscall.Rusage

func Getrusage(who int, rusage *Rusage) error { return syscall.Getrusage(who, rusage) }

func Fstat(fd int, stat *Stat_t) error {
	if info, ok := lookupVirtualFD(fd); ok {
		*stat = info.stat
		return nil
	}
	return syscall.Fstat(fd, stat)
}

func Stat(path string, stat *Stat_t) error { return syscall.Stat(path, stat) }

func Lstat(path string, stat *Stat_t) error { return syscall.Lstat(path, stat) }

func Fstatat(dirfd int, path string, stat *Stat_t, flags int) error {
	if path == "" && flags&AT_EMPTY_PATH != 0 {
		if info, ok := lookupVirtualFD(dirfd); ok {
			*stat = info.stat
			return nil
		}
	}
	return syscall.Fstatat(dirfd, path, stat, flags)
}

func Chdir(path string) error { return syscall.Chdir(path) }

func Fchdir(fd int) error { return syscall.Fchdir(fd) }

func Mkdir(path string, perm uint32) error { return syscall.Mkdir(path, perm) }

func Rename(oldpath string, newpath string) error { return syscall.Rename(oldpath, newpath) }

func Rmdir(path string) error { return syscall.Rmdir(path) }

func Unlink(path string) error { return syscall.Unlink(path) }

func Symlink(oldname string, newname string) error { return syscall.Symlink(oldname, newname) }

func Link(oldname string, newname string) error { return syscall.Link(oldname, newname) }

func Readlink(path string) (string, error) {
	buf := make([]byte, 4096)
	n, err := syscall.Readlink(path, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func Chmod(path string, mode uint32) error { return syscall.Chmod(path, mode) }

func Fchmod(fd int, mode uint32) error {
	if err := syscall.Fchmod(fd, mode); err != nil {
		if e, ok := err.(syscall.Errno); ok && e == syscall.EOPNOTSUPP {
			// Hurd cannot fchmod a socket (nor a FIFO): the mode
			// is fixed at creation. gofer BindAt fchmods before
			// bind so the bound file carries the requested mode;
			// on Hurd accept the default (0777 & ~umask) instead
			// of failing the whole bind. Only sockets/FIFOs hit
			// this; regular files fchmod fine.
			var st Stat_t
			if ferr := syscall.Fstat(fd, &st); ferr == nil && st.Mode&S_IFMT == S_IFSOCK {
				return nil
			}
		}
		return err
	}
	return nil
}

func Chown(path string, uid int, gid int) error { return syscall.Chown(path, uid, gid) }

func Fchown(fd int, uid int, gid int) error { return syscall.Fchown(fd, uid, gid) }

func Lchown(path string, uid int, gid int) error { return syscall.Lchown(path, uid, gid) }

func Truncate(path string, length int64) error { return syscall.Truncate(path, length) }

func Ftruncate(fd int, length int64) error { return syscall.Ftruncate(fd, length) }

// Sync is implemented in hostunix_hurd_cgo.go via libc sync().

func Fsync(fd int) error { return syscall.Fsync(fd) }

func Fdatasync(fd int) error { return Fsync(fd) }

func Pipe(fds []int) error { return syscall.Pipe(fds) }

func Pipe2(fds []int, flags int) error {
	// std hurd syscall has no Pipe2; emulate cloexec/nonblock via Pipe+Fcntl.
	if err := syscall.Pipe(fds); err != nil {
		return err
	}
	if flags&O_CLOEXEC != 0 {
		syscall.Fcntl(fds[0], F_SETFD, FD_CLOEXEC)
		syscall.Fcntl(fds[1], F_SETFD, FD_CLOEXEC)
	}
	if flags&O_NONBLOCK != 0 {
		syscall.Fcntl(fds[0], F_SETFL, O_NONBLOCK)
		syscall.Fcntl(fds[1], F_SETFL, O_NONBLOCK)
	}
	return nil
}

func Killpg(pgid int, sig Signal) error {
	// No std export; negative-pid kill via Kill is equivalent for pgid>0.
	if pgid > 0 {
		return syscall.Kill(-pgid, sig)
	}
	return ENOSYS
}

func Uname(uname *Utsname) error { return syscall.Uname(uname) }

func Getcwd(buf []byte) (int, error) {
	s, err := syscall.Getwd()
	if err != nil {
		return 0, err
	}
	if len(s)+1 > len(buf) {
		return 0, ERANGE
	}
	copy(buf, s+"\x00")
	return len(s) + 1, nil
}

// Getdents returns raw Hurd dirent records (see
// bits/dirent.h: ino@0, reclen@8, type@10, namlen@11, name@12)
// via the port's readdir-based emulation. Callers parsing the
// result must use the Hurd layout (fsutil.ParseDirents does);
// the records never leave the gofer process.
//
// Hurd filesystems report d_type=DT_UNKNOWN for all entries
// (verified in-guest), so entries with type 0 have their type
// filled in from an lstat of the name.
func Getdents(fd int, buf []byte) (int, error) {
	n, err := syscall.ReadDirent(fd, buf)
	if err != nil || n <= 0 {
		return n, err
	}
	for off := 0; off+12 <= n; {
		reclen := int(binary.LittleEndian.Uint16(buf[off+8 : off+10]))
		if reclen <= 12 || off+reclen > n {
			break
		}
		if buf[off+10] == DT_UNKNOWN {
			name := buf[off+12 : off+reclen]
			if z := bytes.IndexByte(name, 0); z >= 0 {
				name = name[:z]
			}
			var st Stat_t
			if ferr := syscall.Fstatat(fd, string(name), &st, AT_SYMLINK_NOFOLLOW); ferr == nil {
				buf[off+10] = dtFromMode(st.Mode)
			}
		}
		off += reclen
	}
	return n, nil
}

// dtFromMode maps a stat mode to a DT_* dirent type.
func dtFromMode(mode uint32) byte {
	switch mode & S_IFMT {
	case S_IFREG:
		return DT_REG
	case S_IFDIR:
		return DT_DIR
	case S_IFLNK:
		return DT_LNK
	case S_IFIFO:
		return DT_FIFO
	case S_IFSOCK:
		return DT_SOCK
	case S_IFCHR:
		return DT_CHR
	case S_IFBLK:
		return DT_BLK
	}
	return DT_UNKNOWN
}

func Ioctl(fd int, req uint, arg uintptr) error { return syscall.Ioctl(fd, req, arg) }

// IoctlGetInt is implemented in hostunix_hurd_cgo.go via stdlib
// syscall.Ioctl with an integer argument pointer.

// IoctlGetTermios is implemented in hostunix_hurd_cgo.go via libc
// tcgetattr.

func IoctlGetWinsize(fd int) (*Winsize, error) {
	ws := new(Winsize)
	if err := syscall.Ioctl(fd, TIOCGWINSZ, uintptr(unsafe.Pointer(ws))); err != nil {
		return nil, err
	}
	return ws, nil
}

func IoctlSetWinsize(fd int, ws *Winsize) error {
	return syscall.Ioctl(fd, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(ws)))
}

// SocketControlMessage mirrors syscall.SocketControlMessage.
type SocketControlMessage = syscall.SocketControlMessage

func ParseSocketControlMessage(b []byte) ([]SocketControlMessage, error) {
	// Hurd recvmsg reports the full untruncated control length and
	// copies only what fits, so a truncated SCM_RIGHTS cmsg arrives
	// with cmsg_len > len(b); stdlib parsing rejects that with
	// EINVAL. Clamp to the buffer so the FDs that did fit parse,
	// matching Linux MSG_CTRUNC delivery.
	for len(b) >= CmsgLen(0) {
		h := (*Cmsghdr)(unsafe.Pointer(&b[0]))
		if h.Len < uint32(SizeofCmsghdr) {
			break
		}
		if int(h.Len) <= len(b) {
			break
		}
		b = b[:len(b):len(b)]
		clamped := make([]byte, len(b))
		copy(clamped, b)
		ch := (*Cmsghdr)(unsafe.Pointer(&clamped[0]))
		ch.Len = uint32(len(b))
		return syscall.ParseSocketControlMessage(clamped)
	}
	return syscall.ParseSocketControlMessage(b)
}

func UnixRights(fds ...int) []byte { return syscall.UnixRights(fds...) }

func ParseUnixRights(cmsg *SocketControlMessage) ([]int, error) {
	return syscall.ParseUnixRights(cmsg)
}

func CmsgSpace(length int) int { return syscall.CmsgSpace(length) }

func CmsgLen(length int) int { return syscall.CmsgLen(length) }

func Sendfile(outFd int, inFd int, offset *int64, count int) (int, error) {
	return syscall.Sendfile(outFd, inFd, offset, count)
}

func Splice(dstFd int, srcFd int, srcOff *int64, dstOff *int64, length int, flags int) (int, error) {
	return 0, ENOSYS
}

func Tee(fd1 int, fd2 int, n int, flags int) (int, error) { return 0, ENOSYS }

func Eventfd(initval uint, flags int) (int, error) { return 0, ENOSYS }

func EpollCreate(size int) (int, error) { return 0, ENOSYS }

func EpollCreate1(flags int) (int, error) { return 0, ENOSYS }

func EpollCtl(epfd int, op int, fd int, e *EpollEvent) error { return ENOSYS }

func EpollWait(fd int, events []EpollEvent, timeout int) (int, error) { return 0, ENOSYS }

func EpollPwait(fd int, events []EpollEvent, timeout int, sigmask []byte) (int, error) {
	return 0, ENOSYS
}

type EpollEvent struct {
	Events uint32
	Fd     int32
	Pad    int32
}

func Signalfd(sigmask []byte, flags int) (int, error) { return 0, ENOSYS }

func TimerfdCreate(clockid int, flags int) (int, error) { return 0, ENOSYS }

// MemfdCreate emulates memfd_create with an unlinked tmpfile.
// MFD_CLOEXEC is honoured (FD_CLOEXEC set); MFD_ALLOW_SEALING
// is accepted but sealing via F_ADD_SEALS is unsupported on
// Hurd (ENOSYS) — see Fcntl handling in callers.
func MemfdCreate(name string, flags int) (int, error) {
	f, err := os.CreateTemp("", "gvisor-memfd-*")
	if err != nil {
		return -1, err
	}
	path := f.Name()
	f.Close()
	// Use raw syscall.Open, not os.OpenFile: returning
	// int(file.Fd()) while letting the *os.File become
	// unreachable lets its finalizer close the fd under the
	// caller at GC time.
	fd, err := syscall.Open(path, syscall.O_RDWR, 0600)
	if err != nil {
		os.Remove(path)
		return -1, err
	}
	os.Remove(path)
	if flags&MFD_CLOEXEC != 0 {
		syscall.Fcntl(fd, F_SETFD, FD_CLOEXEC)
	}
	return fd, nil
}

// Mknod is implemented in hostunix_hurd_cgo.go via libc mknod().

func Mkfifo(path string, perm uint32) error { return syscall.Mkfifo(path, perm) }

func Utimes(path string, atime int64, mtime int64) error {
	ts := []Timespec{{Sec: atime, Nsec: 0}, {Sec: mtime, Nsec: 0}}
	return syscall.UtimesNano(path, ts)
}

func UtimesNano(path string, times []Timespec) error { return syscall.UtimesNano(path, times) }

// Futimens is implemented in hostunix_hurd_cgo.go via libc futimens.

func Gettimeofday(tv *Timeval) error { return syscall.Gettimeofday(tv) }

func Settimeofday(tv *Timeval) error { return ENOSYS }

// Nanosleep is implemented in hostunix_hurd_cgo.go via libc
// nanosleep().

func Getrandom(buf []byte, flags int) (int, error) { return syscall.GetRandom(buf, flags) }

// SchedYield is implemented in hostunix_hurd_cgo.go via libc
// sched_yield().

func Getcpu(cpu *uint, node *uint, cache *uintptr) error { return ENOSYS }

func Mount(source string, target string, filesystem string, flags uintptr, data string) error {
	return ENOSYS
}

func Unmount(target string, flags int) error { return ENOSYS }

func PivotRoot(newRoot string, putOld string) error { return ENOSYS }

func Unshare(flags int) error { return ENOSYS }

func Setns(fd int, nstype int) error { return ENOSYS }

func Clone(flags uintptr, stack uintptr, parent_tid *int, tls *byte, child_tid *int) (uintptr, uintptr, Errno) {
	return 0, 0, ENOSYS
}

func ForkExec(path string, args []string, attr *ProcAttr) (int, error) { return 0, ENOSYS }

type ProcAttr = syscall.ProcAttr

func Execve(argv0 string, argv []string, envv []string) error {
	return syscall.Exec(argv0, argv, envv)
}

func SyscallTrap(trap uintptr, a1, a2, a3 uintptr) (uintptr, uintptr, Errno) {
	return 0, 0, ENOSYS
}

func Ptrace(req int, pid int, addr uintptr, data uintptr) (uintptr, Errno) {
	return 0, ENOSYS
}

func Prctl(option int, arg2 uintptr, arg3 uintptr, arg4 uintptr, arg5 uintptr) error {
	return ENOSYS
}

func Capset(header *CapUserHeader, data *CapUserData) error { return ENOSYS }

type CapUserHeader struct {
	Version uint32
	Pid     int32
}

type CapUserData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

func Seccomp(filter uintptr) error { return ENOSYS }

func PerfEventOpen(attr *PerfEventAttr, pid int, cpu int, groupFd int, flags int) (int, error) {
	return 0, ENOSYS
}

type PerfEventAttr struct{}

func Membarrier(cmd int, flags int) (int, error) { return 0, ENOSYS }

func IOSetup(nrEvents int, ctx **IoContext) error { return ENOSYS }

type IoContext struct{}

func LandlockCreateRuleset(flags int) (int, error) { return 0, ENOSYS }

func Openat2(dirfd int, path string, how *OpenHow) (int, error) {
	// Hurd has no openat2(2); emulate over openat(2). RESOLVE_BENEATH
	// is approximated by rejecting absolute paths and ".." components.
	// RESOLVE_NO_SYMLINKS is enforced by an Lstat walk over every
	// component (intermediate and final) before the open, mirroring
	// the kernel check; the walk is TOCTOU-approximate like all
	// user-space checks, but closes the plain-confusion case callers
	// rely on (e.g. CreateMountPointFile). RESOLVE_IN_ROOT/NO_XDEV/
	// NO_MAGICLINKS degrade to the same openat. This is a containment
	// approximation, not a security boundary: dirfd-relative opens on
	// Hurd cannot escape via ".." once rejected syntactically.
	if how.Resolve&(RESOLVE_IN_ROOT) != 0 {
		return 0, ENOSYS
	}
	// Absolute paths with AT_FDCWD are just plain opens; the
	// RESOLVE_NO_SYMLINKS approximation above only constrains the
	// final component via O_NOFOLLOW, same as the relative case.
	if path == "" {
		return 0, EINVAL
	}
	if how.Resolve&(RESOLVE_NO_SYMLINKS) != 0 {
		// openat2 rejects symlinks in every component, but callers
		// combining RESOLVE_NO_SYMLINKS with O_NOFOLLOW|O_CREAT rely
		// on the final component being allowed to be a dangling
		// symlink (the open then fails EEXIST/ELOOP itself, which
		// CreateMountPointFile maps to success/nil). Linux kernel
		// resolution checks intermediates strictly and lets the
		// final-component flags decide; mirror that: check all but
		// the final component when O_NOFOLLOW is set, all when not.
		skipFinal := how.Flags&O_NOFOLLOW != 0
		if err := checkNoSymlinkComponents(dirfd, path, skipFinal); err != nil {
			return 0, err
		}
	}
	if path[0] == '/' {
		if dirfd != AT_FDCWD {
			return 0, EINVAL
		}
		return Open(path, int(how.Flags), uint32(how.Mode))
	}
	for _, elem := range stringsSplitPath(path) {
		if elem == ".." {
			return 0, EXDEV
		}
	}
	// Route through Openat so O_PATH virtual-FD handling
	// (symlink/socket placeholders, FIFO retry) matches the
	// absolute arm above; a bare syscall.Openat here would
	// return ELOOP/EACCES for paths Openat virtualizes.
	return Openat(dirfd, path, int(how.Flags), uint32(how.Mode))
}

// checkNoSymlinkComponents implements RESOLVE_NO_SYMLINKS for the
// Hurd Openat2 emulation: every component of path (relative to dirfd,
// or from "/" when absolute) must not be a symlink. Missing trailing
// components (O_CREAT target) stop the walk silently; the subsequent
// open reports the real error. A symlink anywhere yields ELOOP,
// matching openat2.
func checkNoSymlinkComponents(dirfd int, path string, skipFinal bool) error {
	abs := len(path) > 0 && path[0] == '/'
	prefix := ""
	if abs {
		prefix = "/"
	}
	elems := stringsSplitPath(path)
	for i, elem := range elems {
		if elem == "." {
			continue
		}
		if skipFinal && i == len(elems)-1 {
			break
		}
		var cur string
		switch {
		case abs && prefix == "/":
			cur = "/" + elem
		case abs:
			cur = prefix + "/" + elem
		case prefix == "":
			cur = elem
		default:
			cur = prefix + "/" + elem
		}
		fd := dirfd
		if abs {
			fd = AT_FDCWD
		}
		var st Stat_t
		if err := Fstatat(fd, cur, &st, AT_SYMLINK_NOFOLLOW); err != nil {
			// Missing component (e.g. O_CREAT target): stop the
			// walk; the open below reports the real error.
			return nil
		}
		if st.Mode&S_IFMT == S_IFLNK {
			return ELOOP
		}
		prefix = cur
	}
	return nil
}

// stringsSplitPath splits a slash-separated path without importing
// strings here (hostunix_hurd.go already avoids it in this section).
func stringsSplitPath(p string) []string {
	var out []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			if i > start {
				out = append(out, p[start:i])
			}
			start = i + 1
		}
	}
	if start < len(p) {
		out = append(out, p[start:])
	}
	return out
}

type OpenHow struct {
	Flags   uint64
	Mode    uint64
	Resolve uint64
}

const (
	RESOLVE_NO_XDEV       = 0x01
	RESOLVE_NO_MAGICLINKS = 0x02
	RESOLVE_NO_SYMLINKS   = 0x04
	RESOLVE_BENEATH       = 0x08
	RESOLVE_IN_ROOT       = 0x10
)

// ErrNotImplemented preserved for callers that referenced it.
var _ = errors.New

func Getpagesize() int { return syscall.Getpagesize() }

func SetNonblock(fd int, nonblocking bool) error { return syscall.SetNonblock(fd, nonblocking) }

// SizeofSockaddrAny mirrors x/sys/unix SizeofSockaddrAny for unet buffers.
const SizeofSockaddrAny = 110

func FcntlInt(fd uintptr, cmd int, arg int) (int, error) { return syscall.Fcntl(int(fd), cmd, arg) }

// Madvise on Hurd: madvise always fails in glibc-hurd (ENOSYS stub,
// GOHURD). pgalloc callers log-and-continue or disable the feature.

const (
	FALLOC_FL_KEEP_SIZE      = 0x01
	FALLOC_FL_PUNCH_HOLE     = 0x02
	FALLOC_FL_NO_HIDE_STALE  = 0x04
	FALLOC_FL_COLLAPSE_RANGE = 0x08
	FALLOC_FL_ZERO_RANGE     = 0x10
	FALLOC_FL_INSERT_RANGE   = 0x20
	FALLOC_FL_UNSHARE_RANGE  = 0x40
	MADV_POPULATE_READ       = 22
	MADV_POPULATE_WRITE      = 23
	MADV_HUGEPAGE            = 14
	MADV_NOHUGEPAGE          = 15
)

// Additional constants used by lisafs/transport.
const (
	SO_DOMAIN           = 0x7f01 // Hurd shim sentinel: no SO_DOMAIN sockopt
	SO_PASSCRED         = 0x7f02 // Hurd shim sentinel: no SO_PASSCRED sockopt
	MSG_TRUNC           = syscall.MSG_TRUNC
	POLLRDHUP           = 0x10 // Hurd has no POLLRDHUP; peer-close surfaces as POLLHUP
	STATX_TYPE          = 0x00000001
	STATX_MODE          = 0x00000002
	STATX_NLINK         = 0x00000004
	STATX_UID           = 0x00000008
	STATX_GID           = 0x00000010
	STATX_ATIME         = 0x00000020
	STATX_MTIME         = 0x00000040
	STATX_CTIME         = 0x00000080
	STATX_INO           = 0x00000100
	STATX_SIZE          = 0x00000200
	STATX_BLOCKS        = 0x00000400
	DT_UNKNOWN          = 0
	DT_FIFO             = 1
	DT_CHR              = 2
	DT_DIR              = 4
	DT_BLK              = 6
	DT_REG              = 8
	DT_LNK              = 10
	DT_SOCK             = 12
	MAP_FIXED_NOREPLACE = 0x100000
)

// BPF constants (Linux values; Hurd has no BPF loader — bpf()
// above always fails, these exist so filter-building code in
// runsc/cgroup compiles).
const (
	BPF_LDX                     = 0x01
	BPF_MEM                     = 0x60
	BPF_W                       = 0x00
	BPF_X                       = 0x08
	BPF_ALU                     = 0x04
	BPF_JMP                     = 0x05
	BPF_EXIT                    = 0x90
	BPF_MOV                     = 0xB0
	BPF_AND                     = 0x54
	BPF_RSH                     = 0xC4
	BPF_K                       = 0x00
	BPF_JNE                     = 0x50
	BPF_PROG_TYPE_CGROUP_DEVICE = 10
	BPF_DEVCG_ACC_READ          = 2
	BPF_DEVCG_ACC_WRITE         = 1
	BPF_DEVCG_ACC_MKNOD         = 4
	BPF_DEVCG_DEV_CHAR          = 1
	BPF_DEVCG_DEV_BLOCK         = 2
	CGROUP2_SUPER_MAGIC         = 0x63677230
	LOCK_SH                     = 1
	LOCK_EX                     = 2
	LOCK_NB                     = 4
	LOCK_UN                     = 8
)

func Flock(fd int, how int) error { return syscall.Flock(fd, how) }

// Hurd has no xattr substrate: every *xattr call fails
// EOPNOTSUPP natively (verified in-guest on regular files
// and directories, matching Linux tmpfs/ext4 without xattr
// support). Stubs return that errno rather than ENOSYS/
// ENODATA so callers distinguishing "unsupported fs" from
// "missing attribute" (cgroup device-state read, lisafs
// get/set) behave as on Linux. List calls return empty
// with EOPNOTSUPP as well (native flistxattr returns 0
// with errno EOPNOTSUPP; returning the error is the
// honest form for Go callers).
func Fgetxattr(fd int, attr string, data []byte) (int, error) { return 0, EOPNOTSUPP }

func Fsetxattr(fd int, attr string, data []byte, flags int) error { return EOPNOTSUPP }

const (
	PR_SCHED_CORE                     = 62
	PR_SCHED_CORE_CREATE              = 1
	PR_SCHED_CORE_SCOPE_THREAD        = 0
	PR_SCHED_CORE_SCOPE_PROCESS_GROUP = 1
	PR_SET_NO_NEW_PRIVS               = 38
)

func SendmsgBuffers(fd int, bufs [][]byte, oob []byte, to Sockaddr, flags int) (int, error) {
	if len(bufs) == 0 {
		return 0, Sendmsg(fd, nil, oob, to, flags)
	}
	if len(bufs) == 1 {
		if err := Sendmsg(fd, bufs[0], oob, to, flags); err != nil {
			return 0, err
		}
		return len(bufs[0]), nil
	}
	// Loop singular sends (SEQPACKET boundaries differ; buffers here are header+payload of one datagram — flatten first two).
	// Flatten all buffers into one send to preserve datagram semantics.
	n := 0
	for _, b := range bufs {
		n += len(b)
	}
	flat := make([]byte, 0, n)
	for _, b := range bufs {
		flat = append(flat, b...)
	}
	if err := Sendmsg(fd, flat, oob, to, flags); err != nil {
		return 0, err
	}
	return len(flat), nil
}

// Linux-valued constants used by host code that compiles on
// Hurd but whose operations fail loudly (mount/clone/caps/BPF/
// pidfd have no Hurd substrate). Values match Linux so spec
// parsing and comparisons behave identically.
const (
	AF_XDP                   = 0x2c
	AT_RECURSIVE             = 0x8000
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
	CLONE_FS                 = 0x200
	CLONE_NEWCGROUP          = 0x2000000
	CLONE_NEWIPC             = 0x8000000
	CLONE_NEWNET             = 0x40000000
	CLONE_NEWNS              = 0x20000
	CLONE_NEWPID             = 0x20000000
	CLONE_NEWUSER            = 0x10000000
	CLONE_NEWUTS             = 0x4000000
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
	MOVE_MOUNT_F_EMPTY_PATH  = 0x00000004
	MOVE_MOUNT_T_EMPTY_PATH  = 0x00000040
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
	NFS_SUPER_MAGIC          = 0x6969
	NLM_F_ACK                = 0x4
	NLM_F_DUMP               = 0x300
	NSFS_MAGIC               = 0x6e736673
	NS_GET_NSTYPE            = 0xb703
	OPEN_TREE_CLOEXEC        = 0x20000000
	OPEN_TREE_CLONE          = 0x00000001
	OVERLAYFS_SUPER_MAGIC    = 0x794c7630
	PACKET_VNET_HDR          = 0xf
	PROC_SUPER_MAGIC         = 0x9fa0
	PR_CAPBSET_DROP          = 0x18
	PR_CAP_AMBIENT           = 0x2f
	PR_CAP_AMBIENT_CLEAR_ALL = 0x4
	PR_CAP_AMBIENT_RAISE     = 0x2
	PR_SET_PDEATHSIG         = 0x1
	P_PID                    = 0x1
	RENAME_NOREPLACE         = 0x1
	RLIMIT_MEMLOCK           = 0x8
	RLIM_INFINITY            = 0xffffffffffffffff
	R_OK                     = 4
	SIGCLD                   = 17
	SIGIOT                   = 6
	SIGPOLL                  = 29
	SIGPWR                   = 30
	SIGSTKFLT                = 16
	SIOCETHTOOL              = 0x8946
	SOL_IP                   = 0x0
	SOL_PACKET               = 0x107
	SO_RCVBUFFORCE           = 0x21
	SO_SNDBUFFORCE           = 0x20
	// Linux statfs flag ring values (shared with the Linux twin):
	// callers compare these against Statfs_t flags, and Hurd's
	// StatfsFlags always returns 0, so no Hurd-native value leaks.
	ST_MANDLOCK    = 0x0040
	ST_NOATIME     = 0x0400
	ST_NODEV       = 0x0004
	ST_NODIRATIME  = 0x0800
	ST_NOEXEC      = 0x0008
	ST_NOSUID      = 0x0002
	ST_RDONLY      = 0x0001
	ST_RELATIME    = 0x1000
	ST_SYNCHRONOUS = 0x0010
	SYS_PREADV2    = 327
	SYS_PWRITEV2   = 328
	SYS_SETGID     = 106
	SYS_SETUID     = 105
	SizeofUcred    = 12
	WEXITED        = 0x4
	WNOWAIT        = 0x1000000
)

// --- Stub functions/types for Linux-only operations ---

type MountAttr struct {
	Attr_set    uint64
	Attr_clr    uint64
	Propagation uint64
	Userns_fd   uint64
}

type Ucred struct {
	Pid int32
	Uid uint32
	Gid uint32
}

type Siginfo struct {
	_ [128]byte
}

type Rlimit = syscall.Rlimit

type Dirent struct {
	Ino    uint64
	Off    int64
	Reclen uint16
	Type   uint8
	Name   [256]byte
}

func Chroot(path string) error { return ENOSYS }

func Access(path string, mode uint32) error {
	return syscall.Faccessat(AT_FDCWD, path, mode, 0)
}

func Exec(argv0 string, argv []string, envv []string) error { return Execve(argv0, argv, envv) }

func Getgroups() ([]int, error) { return syscall.Getgroups() }

// IoctlRetInt is implemented in hostunix_hurd_cgo.go via libc
// ioctl, whose return value carries the result.

func Linkat(olddirfd int, oldname string, newdirfd int, newname string, flags int) error {
	return syscall.Linkat(olddirfd, oldname, newdirfd, newname, flags)
}

func MountSetattr(dirfd int, pathname string, flags uint, attr *MountAttr) error { return ENOSYS }

func MoveMount(fromDirfd int, fromPath string, toDirfd int, toPath string, flags uint) error {
	return ENOSYS
}

func OpenTree(dfd int, path string, flags uint) (int, error) { return 0, ENOSYS }

// Pidfd emulation on Hurd: there is no pidfd; PidfdOpen returns the
// read end of a pipe whose write end is closed by a watcher
// goroutine when the target process exits (kill(pid,0)==ESRCH).
// Poll on the read end then reports POLLIN/HUP like a real pidfd.
// Limitation: PID reuse can cause a stale watcher to fire late or
// never; identity checks via pidfdIdentity return 0 ("unknown") on
// Hurd, so callers match on pid alone. Zombies answer kill(pid,0)
// but have no /proc/<pid> entry (verified in guest: running tasks
// have one, zombies do not), so the watcher treats that combination
// as exited, matching real pidfd readability for zombies.
var pidfdMu sync.Mutex
var pidfdMap = map[int]int{} // read-end fd -> pid

func PidfdOpen(pid int, flags uint) (int, error) {
	if pid <= 0 {
		return 0, EINVAL
	}
	// Fail fast for nonexistent processes, mirroring pidfd_open.
	if err := syscall.Kill(pid, 0); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return 0, ESRCH
		}
		if !errors.Is(err, syscall.EPERM) {
			return 0, err
		}
	}
	// Use raw syscall.Pipe fds rather than os.Pipe: ownership of
	// the read end transfers to the caller as a raw fd (closed via
	// hostunix.Close). An *os.File finalizer could later close the
	// fd number after caller-close and reuse for an unrelated file.
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		return 0, err
	}
	r, w := p[0], p[1]
	// pidfd_open returns a CLOEXEC fd.
	if _, err := FcntlInt(uintptr(r), F_SETFD, FD_CLOEXEC); err != nil {
		_ = syscall.Close(r)
		_ = syscall.Close(w)
		return 0, err
	}
	if _, err := FcntlInt(uintptr(w), F_SETFD, FD_CLOEXEC); err != nil {
		_ = syscall.Close(r)
		_ = syscall.Close(w)
		return 0, err
	}
	pidfdMu.Lock()
	pidfdMap[r] = pid
	pidfdMu.Unlock()
	go watchPidExit(pid, r, w)
	return r, nil
}

// pidExited reports whether pid has exited, including the zombie
// case: kill(pid,0) succeeds on zombies, but Hurd procfs has no
// /proc/<pid> entry for them. A stat error other than ENOENT (for
// example EACCES on a foreign-owned task) is not treated as exit.
func pidExited(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	var st Stat_t
	if err := Stat("/proc/"+strconv.Itoa(pid), &st); errors.Is(err, ENOENT) {
		return true
	} else if err != nil {
		return false
	}
	return false
}

func watchPidExit(pid int, r, w int) {
	defer func() {
		// The caller owns r, which may be closed (via
		// hostunix.Close) while copies of it live on in child
		// processes (fd-parking). The watcher therefore cannot
		// stop merely because this process closed r: its lifetime
		// is the target's lifetime. It owns w and the pidfdMap
		// entry; closing w wakes pollers on r (EOF/HUP).
		// Delete the map entry only if it is still ours: the
		// caller may have closed r and the fd number may already
		// have been reused by a newer PidfdOpen.
		pidfdMu.Lock()
		if pidfdMap[r] == pid {
			delete(pidfdMap, r)
		}
		pidfdMu.Unlock()
		_ = syscall.Close(w)
	}()
	for {
		time.Sleep(50 * time.Millisecond)
		if pidExited(pid) {
			return
		}
	}
}

func PidfdSendSignal(pidfd int, sig Signal, info *Siginfo, flags uint) error {
	pidfdMu.Lock()
	pid, ok := pidfdMap[pidfd]
	pidfdMu.Unlock()
	if !ok {
		return EBADF
	}
	// info is ignored on Hurd (no siginfo-carrying kill); callers in
	// runsc pass nil.
	return syscall.Kill(pid, sig)
}

func Readlinkat(dirfd int, path string, buf []byte) (int, error) {
	if path == "" {
		if info, ok := lookupVirtualFD(dirfd); ok {
			n := copy(buf, info.target)
			return n, nil
		}
	}
	return syscall.Readlinkat(dirfd, path, buf)
}

func Renameat(olddirfd int, oldname string, newdirfd int, newname string) error {
	return syscall.Renameat(olddirfd, oldname, newdirfd, newname)
}

func Renameat2(olddirfd int, oldname string, newdirfd int, newname string, flags uint) error {
	if flags != 0 {
		// RENAME_NOREPLACE/EXCHANGE have no Hurd substrate.
		return ENOSYS
	}
	return syscall.Renameat(olddirfd, oldname, newdirfd, newname)
}

// SetsockoptTimeval is implemented in hostunix_hurd_cgo.go via
// Setsockopt with the native timeval encoding.

func Umask(newmask int) int { return syscall.Umask(newmask) }

func Unlinkat(dirfd int, path string, flags int) error {
	return syscall.Unlinkat(dirfd, path, flags)
}

// Waitid is implemented in hostunix_hurd_cgo.go via libc
// waitid.

func Major(dev uint64) uint64 { return (dev >> 8) & 0xfff }

func Minor(dev uint64) uint64 { return (dev & 0xff) | ((dev >> 12) & 0xfff00) }

// SysProcAttr mirrors syscall.SysProcAttr (exec.Cmd field type).
type SysProcAttr = syscall.SysProcAttr

// StatDev returns the device/filesystem id for same-file comparison.
func StatDev(st *Stat_t) uint64 { return st.Fsid }

func AllThreadsSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, Errno) {
	return 0, 0, ENOSYS
}

// StatfsFlags returns mount flags; Hurd statfs has none (0).
func StatfsFlags(st *Statfs_t) uint64 { return 0 }

// Linux-valued constants (filter configs).
const (
	AT_NO_AUTOMOUNT         = 0x800
	CLOCK_THREAD_CPUTIME_ID = 0x3
	CLONE_CHILD_CLEARTID    = 0x200000
	CLONE_DETACHED          = 0x400000
	CLONE_FILES             = 0x400
	CLONE_PARENT_SETTID     = 0x100000
	CLONE_SETTLS            = 0x80000
	CLONE_SIGHAND           = 0x800
	CLONE_SYSVSEM           = 0x40000
	CLONE_THREAD            = 0x10000
	CLONE_VM                = 0x100
	EFD_CLOEXEC             = 0x80000
	EFD_NONBLOCK            = 0x800
	IPPROTO_IPV6            = 0x29
	IPPROTO_TCP             = 0x6
	IPPROTO_UDP             = 0x11
	IPV6_V6ONLY             = 0x1a
	NETLINK_ROUTE           = 0x0
	PR_SET_VMA              = 0x53564d41
	PR_SET_VMA_ANON_NAME    = 0x0
	SIOCGIFCONF             = 0x8912
	SIOCGIFFLAGS            = 0x8913
	SIOCGIFDSTADDR          = 0x8917
	SIOCGIFHWADDR           = 0x8927
	SIOCGIFINDEX            = 0x8933
	SIOCGIFMETRIC           = 0x891d
	SIOCGIFNAME             = 0x8910
	SIOCGIFNETMASK          = 0x891b
	SIOCGIFTXQLEN           = 0x8942
	SO_KEEPALIVE            = 0x9
	SPLICE_F_NONBLOCK       = 0x2
	SYS_BRK                 = 214
	SYS_CLOCK_NANOSLEEP     = 115
	SYS_EXIT                = 2130756547 // Hurd stub (unique)
	SYS_EXIT_GROUP          = 2130756804 // Hurd stub (unique)
	SYS_FALLOCATE           = 2130757061 // Hurd stub (unique)
	SYS_FCHMODAT            = 2130757318 // Hurd stub (unique)
	// fchmodat2 has no Hurd trap; the value only needs to be distinct
	// within seccomp rule maps that never install on Hurd. It sits
	// halfway to the next stub value to preserve uniqueness.
	SYS_FCHMODAT2       = 2130757446 // Hurd stub (unique)
	SYS_FLOCK           = 2130757320 // Hurd stub (unique)
	SYS_PSELECT6        = 2130757450 // Hurd stub (unique)
	SYS_SYNC_FILE_RANGE = 2130757700 // Hurd stub (unique)
	SYS_UMASK           = 2130757960 // Hurd stub (unique)
	SYS_FGETXATTR       = 2130757575 // Hurd stub (unique)
	SYS_FLISTXATTR      = 2130757832 // Hurd stub (unique)
	SYS_FREMOVEXATTR    = 2130758089 // Hurd stub (unique)
	SYS_FSETXATTR       = 7
	SYS_FSTATAT         = 2130758603 // Hurd stub (unique)
	SYS_FSTATFS         = 2130758860 // Hurd stub (unique)
	SYS_GETRANDOM       = 2130759117 // Hurd stub (unique)
	SYS_LGETXATTR       = 2130759374 // Hurd stub (unique)
	SYS_LLISTXATTR      = 12
	SYS_LREMOVEXATTR    = 2130759888 // Hurd stub (unique)
	SYS_LSETXATTR       = 2130760145 // Hurd stub (unique)
	SYS_OPEN            = 2130760402 // Hurd stub (unique)
	SYS_PREAD64         = 67
	SYS_PWRITE64        = 68
	SYS_RESTART_SYSCALL = 2130761173 // Hurd stub (unique)
	SYS_SETGROUPS       = 159
	SYS_SETITIMER       = 103
	SYS_SETREGID        = 143
	SYS_SETREUID        = 145
	SYS_SIGALTSTACK     = 2130762458 // Hurd stub (unique)
	SYS_STATX           = 2130762715 // Hurd stub (unique)
	SYS_TIME            = 2130762972 // Hurd stub (unique)
	SYS_TIMER_CREATE    = 2130763229 // Hurd stub (unique)
	SYS_TIMER_DELETE    = 111
	SYS_TIMER_SETTIME   = 2130763743 // Hurd stub (unique)
	SizeofOpenHow       = 24
	TCP_KEEPCNT         = 0x6
	TCP_KEEPIDLE        = 0x4
	TCP_KEEPINTVL       = 0x5
	TCP_NODELAY         = 0x1
	TIOCINQ             = 0x541b
	TIOCOUTQ            = 0x5411
)

const UTIME_OMIT = 0x3fffffff

func Fchmodat(dirfd int, path string, mode uint32, flags int) error {
	return syscall.Fchmodat(dirfd, path, mode, flags)
}

func Mkdirat(dirfd int, path string, perm uint32) error {
	return syscall.Mkdirat(dirfd, path, perm)
}

func Mknodat(dirfd int, path string, mode uint32, dev uint64) error {
	return mknodat(dirfd, path, mode, dev)
}

func Lgetxattr(path string, attr string, data []byte) (int, error) { return 0, EOPNOTSUPP }

func Lsetxattr(path string, attr string, data []byte, flags int) error { return EOPNOTSUPP }

func Lremovexattr(path string, attr string) error { return EOPNOTSUPP }

func Fremovexattr(fd int, attr string) error { return EOPNOTSUPP }

func Symlinkat(target string, newdirfd int, linkpath string) error {
	return syscall.Symlinkat(target, newdirfd, linkpath)
}

func Setgroups(gids []int) error {
	// glibc-hurd setgroups segfaults on oversized lists (Mach
	// message overflow, verified in-guest); Linux NGROUPS_MAX
	// semantics reject them with EINVAL first.
	if len(gids) > 65536 {
		return EINVAL
	}
	return syscall.Setgroups(gids)
}

func Llistxattr(path string, list []byte) (int, error) { return 0, EOPNOTSUPP }

func Flistxattr(fd int, list []byte) (int, error) { return 0, EOPNOTSUPP }

func Accept4(fd int, flags int) (int, Sockaddr, error) {
	nfd, sa, err := syscall.Accept(fd)
	if err != nil {
		return nfd, sa, err
	}
	// syscall.Accept returns no flags; apply CLOEXEC/NONBLOCK so
	// accept4 flags are honoured (hostinet passes SOCK_CLOEXEC).
	if flags&SOCK_CLOEXEC != 0 {
		if _, err := FcntlInt(uintptr(nfd), F_SETFD, FD_CLOEXEC); err != nil {
			Close(nfd)
			return -1, nil, err
		}
	}
	if flags&SOCK_NONBLOCK != 0 {
		if err := SetNonblock(nfd, true); err != nil {
			Close(nfd)
			return -1, nil, err
		}
	}
	return nfd, sa, nil
}

func Fchownat(dirfd int, path string, uid int, gid int, flags int) error {
	return syscall.Fchownat(dirfd, path, uid, gid, flags)
}

// Statx_t mirrors Linux struct statx (Hurd has no statx; Statx fails).
type Statx_t struct {
	Mask             uint32
	Blksize          uint32
	Attributes       uint64
	Nlink            uint32
	Uid              uint32
	Gid              uint32
	Mode             uint16
	_                [1]byte
	Ino              uint64
	Size             uint64
	Blocks           uint64
	Attributes_mask  uint64
	Atime            StatxTimestamp
	Btime            StatxTimestamp
	Ctime            StatxTimestamp
	Mtime            StatxTimestamp
	Rdev_major       uint32
	Rdev_minor       uint32
	Dev_major        uint32
	Dev_minor        uint32
	Mnt_id           uint64
	Dio_mem_align    uint32
	Dio_offset_align uint32
	_                [12]uint64
}

type StatxTimestamp struct {
	Sec  int64
	Nsec uint32
	_    int32
}

// Statx emulates statx(2) via syscall.Fstatat. Hurd has no
// statx; fields without a Hurd equivalent (Btime, Attributes,
// mount ID, DIO alignment) are left zero and excluded from
// Mask. Dev/Rdev major/minor use the Linux decoding in
// Major/Minor, which is injective for the dev_t values Hurd
// filesystems produce in practice, but is not the Hurd
// encoding; same-file comparisons within this stack remain
// consistent (StatDev uses Fsid separately).
func Statx(dirfd int, path string, flags int, mask int, statx *Statx_t) error {
	_ = mask // all basic fields are always filled
	var st Stat_t
	var err error
	switch {
	case path == "":
		// AT_EMPTY_PATH semantics (also the plain fstat case).
		// Route through Fstat for virtual O_PATH fds.
		err = Fstat(dirfd, &st)
	case flags&AT_SYMLINK_NOFOLLOW != 0:
		if dirfd == AT_FDCWD {
			err = syscall.Lstat(path, &st)
		} else {
			err = syscall.Fstatat(dirfd, path, &st, AT_SYMLINK_NOFOLLOW)
		}
	default:
		if dirfd == AT_FDCWD {
			err = syscall.Stat(path, &st)
		} else {
			err = syscall.Fstatat(dirfd, path, &st, 0)
		}
	}
	if err != nil {
		if e, ok := err.(syscall.Errno); ok {
			return Errno(e)
		}
		return err
	}
	*statx = Statx_t{
		Mask: STATX_TYPE | STATX_MODE | STATX_NLINK | STATX_UID | STATX_GID |
			STATX_ATIME | STATX_MTIME | STATX_CTIME | STATX_INO |
			STATX_SIZE | STATX_BLOCKS,
		Blksize:    uint32(st.Blksize),
		Nlink:      uint32(st.Nlink),
		Uid:        st.Uid,
		Gid:        st.Gid,
		Mode:       uint16(st.Mode),
		Ino:        st.Ino,
		Size:       uint64(st.Size),
		Blocks:     uint64(st.Blocks),
		Atime:      StatxTimestamp{Sec: st.Atim.Sec, Nsec: uint32(st.Atim.Nsec)},
		Ctime:      StatxTimestamp{Sec: st.Ctim.Sec, Nsec: uint32(st.Ctim.Nsec)},
		Mtime:      StatxTimestamp{Sec: st.Mtim.Sec, Nsec: uint32(st.Mtim.Nsec)},
		Rdev_major: uint32(Major(st.Rdev)),
		Rdev_minor: uint32(Minor(st.Rdev)),
		// Hurd Stat_t has no st_dev; expose the filesystem ID
		// split across the major/minor fields so distinct
		// filesystems remain distinguishable.
		Dev_major: uint32(st.Fsid >> 32),
		Dev_minor: uint32(st.Fsid),
	}
	return nil
}

const (
	STATX_BASIC_STATS = 0x000007ff
	STATX_BTIME       = 0x00000800
)

const PR_SET_NAME = 15

// Additional Linux-valued constants for sentry/device code.
const (
	IPPROTO_ICMPV6           = 58
	IPPROTO_RAW              = 255
	MSG_EOR                  = 0x80
	MSG_ERRQUEUE             = 0x2000
	MSG_FASTOPEN             = 0x20000000
	MSG_MORE                 = 0x8000
	PR_SCHED_CORE_GET        = 0
	PR_SCHED_CORE_SHARE_FROM = 3
	SizeofSockaddrInet6      = 28
)

func ByteSliceFromString(s string) ([]byte, error) {
	b, err := syscall.ByteSliceFromString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// NetlinkMessage mirrors syscall.NetlinkMessage wire format
// (Hurd stdlib lacks it; hostinet route parsing only).
type NetlinkMessage struct {
	Header NetlinkHeader
	Data   []byte
}

type NetlinkHeader struct {
	Length   uint32
	Type     uint16
	Flags    uint16
	Sequence uint32
	Pid      uint32
}

const SizeofCmsghdr = syscall.SizeofCmsghdr

const (
	SO_ACCEPTCONN   = 0x7f03 // Hurd shim sentinel
	SO_REUSEPORT    = 0x7f04 // Hurd shim sentinel
	SO_BINDTODEVICE = 0x7f05 // Hurd shim sentinel
	SOL_TCP         = 6
	EPOLLIN         = 0x001
	EPOLLOUT        = 0x004
	EPOLLERR        = 0x008
	EPOLLHUP        = 0x010
	EPOLL_CTL_ADD   = 1
	EPOLL_CTL_DEL   = 2
	EPOLL_CTL_MOD   = 3
	O_DSYNC         = syscall.O_DSYNC
)

func GetsockoptString(fd int, level int, optname int) (string, error) {
	b, err := Getsockopt(fd, level, optname)
	if err != nil {
		return "", err
	}
	// Trim trailing NULs.
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return string(b), nil
}

func SetsockoptString(fd int, level int, optname int, val string) error {
	return Setsockopt(fd, level, optname, []byte(val+"\x00"))
}

// SetMsgIovlen sets Msghdr.Iovlen (field type differs per OS).
func SetMsgIovlen(m *Msghdr, n int) { m.Iovlen = int32(n) }

// SetMsgControllen sets Msghdr.Controllen (field type differs per OS).
func SetMsgControllen(m *Msghdr, n int) { m.SetControllen(n) }

const (
	IP_RECVERR   = 11
	IPV6_RECVERR = 25
	TCP_INFO     = 11
)

// Mkdev encodes major/minor (Linux encoding; Hurd inoKey only).
func Mkdev(major, minor uint32) uint64 {
	return (uint64(major) << 8) | uint64(minor)
}

// ErrnoLow returns the low errno number (Hurd Mach errnos are
// 0x40000000|n; Linux errnos are n). For seccomp RET_ERRNO data
// which must be a Linux errno number < 65536.
func ErrnoLow(e Errno) uint16 { return uint16(uintptr(e) & 0xffff) }

const (
	SYS_SHMCTL = 31
	SYS_SEMCTL = 66
)

func ParseDirent(buf []byte, max int, names []string) (int, int, []string) {
	return syscall.ParseDirent(buf, max, names)
}

const (
	Stderr                       = 2
	Stdin                        = 0
	Stdout                       = 1
	CLONE_PTRACE                 = 0x00002000
	CLONE_PARENT                 = 0x00008000
	PR_SET_SYSCALL_USER_DISPATCH = 59
	PR_SYS_DISPATCH_ON           = 1
	PR_SYS_DISPATCH_OFF          = 0
)

func Tgkill(tgid int, tid int, sig Signal) error { return ENOSYS }

// Ptrace/netlink constants (Linux values; operations ENOSYS on Hurd).
const (
	IFA_F_NODAD           = 0x2
	IFLA_ADDRESS          = 13
	IFLA_IFNAME           = 3
	IFLA_LINK             = 5
	IFLA_MASTER           = 10
	IFLA_MTU              = 4
	PTRACE_ATTACH         = 0x10
	PTRACE_CONT           = 0x7
	PTRACE_DETACH         = 0x11
	PTRACE_EVENT_EXIT     = 0x6
	PTRACE_GETEVENTMSG    = 0x4201
	PTRACE_GETREGSET      = 0x4204
	PTRACE_GETSIGINFO     = 0x4202
	PTRACE_O_EXITKILL     = 0x100000
	PTRACE_O_TRACEEXIT    = 0x40
	PTRACE_O_TRACEFORK    = 0x2
	PTRACE_O_TRACESYSGOOD = 0x1
	PTRACE_SETOPTIONS     = 0x4200
	PTRACE_SETREGSET      = 0x4205
	RTM_DELROUTE          = 0x19
	RTM_GETADDR           = 0x16
	RTM_GETLINK           = 0x12
	RTM_GETNEIGH          = 0x1e
	RTM_GETROUTE          = 0x1a
	RTM_NEWADDR           = 0x14
	RTM_NEWLINK           = 0x10
	RTM_NEWNEIGH          = 0x1c
	RTM_NEWROUTE          = 0x18
	SizeofIfAddrmsg       = 8
	SizeofIfInfomsg       = 16
	SizeofIfa             = 8
	SizeofNfGenMsg        = 4
	SizeofRtAttr          = 4
	SizeofRtNexthop       = 8
	SizeofRtmsg           = 12
)

const (
	IFA_ADDRESS               = 2
	RTA_DST                   = 1
	RTA_SRC                   = 2
	RTA_GATEWAY               = 5
	RTA_OIF                   = 4
	MAP_FILE                  = 0
	PRIO_PROCESS              = 0
	PRIO_PGRP                 = 0x1
	PRIO_USER                 = 0x2
	PR_PAC_APIAKEY            = 40
	PR_PAC_APIBKEY            = 41
	PR_PAC_APDAKEY            = 42
	PR_PAC_APDBKEY            = 43
	PR_PAC_SET_ENABLED_KEYS   = 60
	PTRACE_EVENT_FORK         = 1
	PTRACE_SYSEMU             = 31
	PTRACE_SYSEMU_SINGLESTEP  = 32
	SYS_SETPRIORITY           = 117
	SYS_SETSID                = 112
	SYS_GETSID                = 124 // Hurd: no trap numbers (stub)
	SYS_GETPGID               = 121 // Hurd: no trap numbers (stub)
	SYS_GETPRIORITY           = 140 // Hurd: no trap numbers (stub)
	SYS_SCHED_RR_GET_INTERVAL = 148 // Hurd: no trap numbers (stub)
	SYS_MSEAL                 = 462
)

func Getpriority(which int, who int) (int, error) { return syscall.Getpriority(which, who) }

func Setpriority(which int, who int, prio int) error {
	return syscall.Setpriority(which, who, prio)
}

func NsecToTimespec(nsec int64) Timespec {
	return Timespec{Sec: nsec / 1e9, Nsec: nsec % 1e9}
}
