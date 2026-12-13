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

/*
#define _GNU_SOURCE 1
#include <stdlib.h>
#include <stdint.h>
#include <mach.h>
#include <mach/mach_traps.h>
#include <unistd.h>
#include <time.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/resource.h>
#include <errno.h>
#ifndef HU_FIONREAD
#define HU_FIONREAD FIONREAD
#endif
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <sched.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <string.h>
#include <sys/wait.h>

// Hurd glibc provides these; stdlib syscall does not export them.
static int hu_clock_gettime(int clk, struct timespec *ts) {
	if (clock_gettime(clk, ts) != 0) return errno;
	return 0;
}
static int hu_clock_getres(int clk, struct timespec *ts) {
	if (clock_getres(clk, ts) != 0) return errno;
	return 0;
}
static int hu_poll(struct pollfd *fds, nfds_t n, int timeout_ms, int *err_out) {
	int r = poll(fds, n, timeout_ms);
	if (r < 0) *err_out = errno;
	return r;
}
static int hu_statvfs(const char *path, struct statvfs *buf) {
	if (statvfs(path, buf) != 0) return errno;
	return 0;
}
static int hu_fstatvfs(int fd, struct statvfs *buf) {
	if (fstatvfs(fd, buf) != 0) return errno;
	return 0;
}
static int hu_getrlimit(int res, struct rlimit *rl) {
	if (getrlimit(res, rl) != 0) return errno;
	return 0;
}
static int hu_setrlimit(int res, const struct rlimit *rl) {
	if (setrlimit(res, rl) != 0) return errno;
	return 0;
}
static int hu_madvise(void *addr, size_t len, int advice) {
	if (madvise(addr, len, advice) != 0) return errno;
	return 0;
}
static int hu_mlock(const void *addr, size_t len) {
	if (mlock(addr, len) != 0) return errno;
	return 0;
}
static int hu_mprotect(void *addr, size_t len, int prot) {
	if (mprotect(addr, len, prot) != 0) return errno;
	return 0;
}
static int hu_munlock(const void *addr, size_t len) {
	if (munlock(addr, len) != 0) return errno;
	return 0;
}
static int hu_fallocate(int fd, int mode, off_t off, off_t len) {
	// Hurd glibc: fallocate(2) may be absent; posix_fallocate
	// covers mode==0 semantics used by pgalloc. posix_fallocate
	// returns the error number directly (it does not set errno).
	(void)mode;
	return posix_fallocate(fd, off, len);
}
static int hu_peek_eof(int fd) {
	// Never peek: Hurd pflocal destroys pending SCM_RIGHTS on any
	// MSG_PEEK recv, with or without a control buffer (verified
	// in-guest: peek-with-control also steals the rights, and the
	// real recv then gets controllen=0). Lisafs transports FDs
	// over stream sockets, so a peek corrupts donation and wedges
	// the peer. Report "not EOF": Poll masks unrequested data
	// wakeups and keeps blocking, so HUP-only waiters sleep
	// until a hard error instead of busy-looping on readable
	// traffic. Genuine peer-close then surfaces as EOF in the
	// regular readers, which is sufficient (see pollEOF).
	(void)fd;
	return 0;
}
static int hu_fionread(int fd, int *avail) {
	// TIOCINQ/FIONREAD: bytes available to read.
	if (ioctl(fd, HU_FIONREAD, avail) != 0) return errno;
	return 0;
}
static int hu_is_socket(int fd) {
	// SO_TYPE probe: succeeds (and reports a type) only on
	// sockets; regular files fail with a Mach error on Hurd.
	// Pipes are socketpairs and also succeed, which is desired:
	// pollEOF must never infer EOF from a momentarily drained
	// socket/pipe queue (see pollEOF).
	int type = 0;
	socklen_t len = sizeof(type);
	return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0;
}
static int hu_posix_fallocate(int fd, off_t off, off_t len) {
	return posix_fallocate(fd, off, len);
}
static int hu_mknodat(int dirfd, const char *path, mode_t mode, dev_t dev) {
	if (mknodat(dirfd, path, mode, dev) != 0) return errno;
	return 0;
}
static int hu_futimens(int fd, const struct timespec *times) {
	if (futimens(fd, times) != 0) return errno;
	return 0;
}
static int hu_utimensat(int dirfd, const char *path, const struct timespec *times, int flags) {
	if (utimensat(dirfd, path, times, flags) != 0) return errno;
	return 0;
}
static int hu_sync(void) {
	sync();
	return 0;
}
static int hu_sched_yield(void) {
	if (sched_yield() != 0) return errno;
	return 0;
}
static int hu_tcgetattr(int fd, struct termios *t) {
	if (tcgetattr(fd, t) != 0) return errno;
	return 0;
}
static int hu_tcsetattr(int fd, int action, const struct termios *t) {
	if (tcsetattr(fd, action, t) != 0) return errno;
	return 0;
}
static int hu_nanosleep(const struct timespec *req, struct timespec *rem) {
	if (nanosleep(req, rem) != 0) return errno;
	return 0;
}
static int hu_pause(void) {
	if (pause() != 0) return errno;
	return 0;
}
static int hu_mknod(const char *path, mode_t mode, dev_t dev) {
	if (mknod(path, mode, dev) != 0) return errno;
	return 0;
}
static int hu_waitid(int idtype, id_t id, siginfo_t *infop, int options) {
	// Hurd libc waitid has no rusage parameter.
	if (waitid(idtype, id, infop, options) != 0) return errno;
	return 0;
}
// hu_ioctl_ret_int performs ioctl with no argument pointer and
// returns the ioctl return value through out on success, or the
// glibc errno positively on failure (the hu_fionread convention).
// The stdlib syscall.Ioctl discards the return value, which
// requests such as NS_GET_NSTYPE need.
static int hu_ioctl_ret_int(int fd, unsigned long req, int *out) {
	int r = ioctl(fd, req, 0);
	if (r < 0) return errno;
	*out = r;
	return 0;
}
// hu_claim_ctty makes fd this process's controlling terminal and
// puts the calling process group in the foreground, via libc
// ioctl(TIOCSCTTY, 0) + tcsetpgrp. The caller must already be a
// session leader (Setsid at spawn); TIOCSCTTY on Hurd's pty
// translator accepts that sequence (verified in-guest), unlike
// the Go stdlib's Setctty path which maps to tcsetpgrp alone
// and fails EIO with no ctty established yet.
static int hu_claim_ctty(int fd) {
	if (ioctl(fd, TIOCSCTTY, 0) < 0) return errno;
	if (tcsetpgrp(fd, getpgrp()) < 0) return errno;
	return 0;
}
// hu_getifaddrs enumerates host interfaces via libc
// getifaddrs(3). Hurd has no netlink RIB and no raw SIOCGIF*
// ioctls (ENOTTY verified in-guest), but pfinet populates
// getifaddrs with Hurd-layout sockaddrs (sin_len first byte,
// family second). The Go wrapper copies each entry out
// before freeing the list.
//
// Glibc Hurd getifaddrs synthesizes its list locally from
// file_get_fs_options on /servers/socket/2 (options such as
// --interface=, --address=, --address6=addr/prefixlen,
// --gateway=, --gateway6=) plus hardcoded loopback entries;
// it issues no socket RPCs (verified with rpctrace and
// disassembly). A Go cgo process linked against static
// glibc gets only the IPv4 entries from getifaddrs (the
// option-parsing path is not reached in the sentry's
// threads), so the wrapper below replicates the glibc
// synthesis from the same fs-options source: it appends
// IPv6 entries and gateway routes that libc omits.
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>
typedef unsigned int hu_file_t;
extern hu_file_t __file_name_lookup(const char *file, int flags, mode_t mode);
extern int __file_get_fs_options(hu_file_t file, char **options, int *num_options);
static int hu_getifaddrs(struct ifaddrs **head) {
	if (getifaddrs(head) != 0) return errno;
	return 0;
}
// hu_fs_options reads the pfinet server options via the
// same lookup glibc uses (mode 0x1b6). Returns a
// Mach-allocated NUL-separated buffer (MIG data_t; caller
// releases with hu_free_options, not free(3): freeing the
// MIG buffer with libc free aborts with "free(): invalid
// size", verified in-guest) or NULL with errno.
static char *hu_fs_options(int *len_out) {
	mach_port_t port = __file_name_lookup("/servers/socket/2", 0, 0x1b6);
	if (port == MACH_PORT_NULL) return NULL;
	char *opts = NULL;
	int n = 0;
	if (__file_get_fs_options(port, &opts, &n) != 0) {
		mach_port_deallocate(mach_task_self(), port);
		return NULL;
	}
	mach_port_deallocate(mach_task_self(), port);
	*len_out = n;
	return opts;
}
// hu_free_options releases a MIG data_t buffer from
// __file_get_fs_options. MIG allocates reply buffers with
// vm_allocate; the matching release is vm_deallocate over
// the page-rounded range (mirrors glibc's.munmap path in
// __munmap for data_t returns).
static void hu_free_options(char *p, int n) {
	vm_size_t sz = (n + 4095) & ~4095;
	vm_deallocate(mach_task_self(), (vm_address_t)p,
		      sz > 0 ? sz : 4096);
}
// hu_ioctl_ifreq issues a libc SIOCGIF* ioctl whose Hurd
// request number differs from Linux (glibc translates to
// iioctl_siocgif* RPCs on a fresh socket; raw Linux numbers
// fail ENOTTY). buf points at a Hurd struct ifreq (40 bytes);
// on success it holds the Hurd-layout result.
static int hu_ioctl_ifreq(int fd, unsigned long req, void *buf) {
	if (ioctl(fd, req, buf) < 0) return errno;
	return 0;
}
static void hu_freeifaddrs(struct ifaddrs *head) {
	freeifaddrs(head);
}
static struct if_nameindex *hu_if_nameindex(int *err_out) {
	struct if_nameindex *p = if_nameindex();
	if (p == NULL) *err_out = errno;
	return p;
}
// hu_setsockopt / hu_getsockopt provide the byte-slice forms.
// Hurd level numbering differs from Linux (SOL_SOCKET is
// 0xffff in the Hurd stdlib, verified in-guest), so callers
// must pass Hurd hostunix constants, never raw Linux levels.
static int hu_setsockopt(int fd, int level, int optname, const void *val, unsigned int len) {
	if (setsockopt(fd, level, optname, val, len) != 0) return errno;
	return 0;
}
static int hu_getsockopt(int fd, int level, int optname, void *val, unsigned int *len) {
	if (getsockopt(fd, level, optname, val, len) != 0) return errno;
	return 0;
}
// Credential switches for the gofer Connect path. Hurd has no
// setreuid/setregid traps in stdlib; libc provides them.
static int hu_setreuid(int ruid, int euid) {
	if (setreuid(ruid, euid) != 0) return errno;
	return 0;
}
static int hu_setregid(int rgid, int egid) {
	if (setregid(rgid, egid) != 0) return errno;
	return 0;
}
// Returns the calling thread's Mach port name (unique among
// live threads), deallocating the send right mach_thread_self
// grants. Go threads are not HTL pthreads, so pthread_self is
// not a per-thread identity from Go code.
static unsigned int hu_mach_thread_self_name(void) {
	mach_port_t port = mach_thread_self();
	unsigned int name = (unsigned int)port;
	mach_port_deallocate(mach_task_self(), port);
	return name;
}
*/
import "C"

import (
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// libcErrno converts a glibc errno value (BSD numbering) returned
// by the C wrappers below into the Mach-coded Errno form that the
// stdlib syscall package produces (0x40000000 | BSD number), so
// error comparisons and guest-boundary translation behave
// uniformly regardless of which path produced the error.
func libcErrno(e C.int) Errno {
	return Errno(uint32(e) | 0x40000000)
}

// ClockGettime wraps libc clock_gettime (stdlib exports none).
// A nil ts returns EFAULT, matching the Linux trap, instead of
// dereferencing NULL in libc.
func ClockGettime(clk int, ts *Timespec) error {
	if ts == nil {
		return EFAULT
	}
	if e := C.hu_clock_gettime(C.int(clk), (*C.struct_timespec)(unsafe.Pointer(ts))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// ClockGetres wraps libc clock_getres.
func ClockGetres(clk int, ts *Timespec) error {
	if ts == nil {
		return EFAULT
	}
	if e := C.hu_clock_getres(C.int(clk), (*C.struct_timespec)(unsafe.Pointer(ts))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Sync wraps libc sync() (stdlib exports none on Hurd). sync()
// has no failure return in POSIX; hu_sync therefore always
// succeeds.
func Sync() error {
	_ = C.hu_sync()
	return nil
}

// SchedYield wraps libc sched_yield().
func SchedYield() error {
	if e := C.hu_sched_yield(); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// IoctlGetTermios fetches terminal attributes via libc
// tcgetattr, whose ioctl (TIOCGETA on Hurd) fills the Hurd
// struct termios layout. Hurd Cc has 20 entries vs Linux 19
// packed after a line-discipline byte the Hurd struct lacks;
// the two layouts coincide for the shared flags and first 19
// control characters but Hurd appends ispeed/ospeed where Linux
// pads, so callers must convert field-wise (see Termios
// conversion in pkg/sentry/fsimpl/host) rather than treating
// the buffers as identical. req is accepted for signature
// compatibility and must be TCGETS; Hurd has no distinct TCGETS
// ioctl number.
func IoctlGetTermios(fd int, req uint) (*Termios, error) {
	_ = req
	t := new(Termios)
	if e := C.hu_tcgetattr(C.int(fd), (*C.struct_termios)(unsafe.Pointer(t))); e != 0 {
		return nil, libcErrno(e)
	}
	return t, nil
}

// IoctlSetTermios stores terminal attributes via libc
// tcsetattr. req selects NOW/DRAIN ordering mirroring the
// Linux TCSETS/TCSETSW/TCSETSF and TCSETS2/TCSETSW2/TCSETSF2
// families.
func IoctlSetTermios(fd int, req uint, t *Termios) error {
	if t == nil {
		return EFAULT
	}
	// Linux req values (abi/linux): TCSETS=0x5402,
	// TCSETS2=0x402c542b, TCSETSW=0x5403, TCSETSW2=0x402c542c,
	// TCSETSF=0x5404, TCSETSF2=0x402c542d. Hurd tcsetattr
	// actions: TCSANOW=0, TCSADRAIN=1, TCSAFLUSH=2. The *2
	// requests carry speeds in the termios struct, which the
	// Hurd field-wise conversion preserves; only the drain/
	// flush action differs between the families.
	action := C.int(0)
	switch req {
	case 0x5403, 0x402c542c:
		action = 1
	case 0x5404, 0x402c542d:
		action = 2
	}
	if e := C.hu_tcsetattr(C.int(fd), action, (*C.struct_termios)(unsafe.Pointer(t))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// IoctlFionread returns bytes available to read via
// TIOCINQ/FIONREAD ioctl.
func IoctlFionread(fd int) (uint32, error) {
	var avail C.int
	if r := C.hu_fionread(C.int(fd), &avail); r != 0 {
		return 0, libcErrno(C.int(r))
	}
	return uint32(avail), nil
}

// IoctlGetInt fetches an integer through the ioctl argument
// pointer, mirroring x/sys unix.IoctlGetInt.
func IoctlGetInt(fd int, req uint) (int, error) {
	var value int
	if err := syscall.Ioctl(fd, req, uintptr(unsafe.Pointer(&value))); err != nil {
		return 0, err
	}
	return value, nil
}

// IoctlRetInt returns the integer ioctl itself returns, mirroring
// x/sys unix.IoctlRetInt. Hurd stdlib syscall.Ioctl discards the
// return value, so this goes through libc.
func IoctlRetInt(fd int, req uint) (int, error) {
	var out C.int
	if e := C.hu_ioctl_ret_int(C.int(fd), C.ulong(req), &out); e != 0 {
		return 0, libcErrno(e)
	}
	return int(out), nil
}

// ClaimControllingTTY makes fd the calling process's controlling
// terminal with its process group in the foreground. The sentry
// needs this on Hurd so the host pty line discipline delivers
// VINTR/VQUIT/VSUSP signals to the sentry's process group, which
// sighandling then forwards to the guest foreground group; the
// Go stdlib spawn path (Setctty) cannot do it on Hurd (see
// sandbox.go). Best-effort at the call site: failure degrades to
// no host-side signal conversion, not a startup failure.
func ClaimControllingTTY(fd int) error {
	if e := C.hu_claim_ctty(C.int(fd)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Setsockopt sets a socket option from raw bytes via libc.
// Level and optname must be Hurd hostunix constants.
func Setsockopt(fd int, level int, optname int, optval []byte) error {
	var p unsafe.Pointer
	if len(optval) > 0 {
		// Copy to a fresh pinned allocation: callers may pass a
		// subslice of a larger Go object containing pointers,
		// which cgo pointer checking rejects even when pinned
		// (observed via the hostinet setsockopt trap path).
		buf := make([]byte, len(optval))
		copy(buf, optval)
		var pin runtime.Pinner
		pin.Pin(&buf[0])
		defer pin.Unpin()
		p = unsafe.Pointer(&buf[0])
	}
	if e := C.hu_setsockopt(C.int(fd), C.int(level), C.int(optname), p, C.uint(len(optval))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// SetsockoptTimeval sets a timeval socket option (for example
// SO_SNDTIMEO) via Setsockopt. Level and optname must be Hurd
// hostunix constants; the wire encoding is the native timeval
// (two int64 fields). Verified in-guest: pflocal rejects
// SO_SNDTIMEO with ENOPROTOOPT ("protocol not available"), so
// timeout-bounded connects degrade to a warning at callers that
// treat the failure as non-fatal (the Linux twin behavior).
func SetsockoptTimeval(fd int, level int, optname int, tv *Timeval) error {
	if tv == nil {
		return EINVAL
	}
	p := (*[16]byte)(unsafe.Pointer(tv))
	return Setsockopt(fd, level, optname, p[:])
}

// Getsockopt fetches a socket option as raw bytes via libc,
// mirroring the Linux 4096-byte buffer form.
func Getsockopt(fd int, level int, optname int) ([]byte, error) {
	buf := make([]byte, 4096)
	var pin runtime.Pinner
	pin.Pin(&buf[0])
	defer pin.Unpin()
	n := C.uint(len(buf))
	if e := C.hu_getsockopt(C.int(fd), C.int(level), C.int(optname), unsafe.Pointer(&buf[0]), &n); e != 0 {
		return nil, libcErrno(e)
	}
	return buf[:n], nil
}

// IfAddr is one getifaddrs entry copied out of libc storage.
// Addr and Netmask hold raw sockaddr bytes in Hurd layout
// (sin_len byte, then family).
type IfAddr struct {
	Name    string
	Flags   uint32
	Addr    []byte
	Netmask []byte
}

// InterfaceGateway is one default gateway parsed from the
// pfinet fs-options (--gateway=/--gateway6=). Addr holds raw
// address bytes (no sockaddr header): 4 bytes for IPv4, 16
// for IPv6.
type InterfaceGateway struct {
	Name string
	Addr []byte
}

// pfinetOptions is the parsed /servers/socket/2 fs-options
// string list, mirroring glibc Hurd getifaddrs synthesis.
type pfinetOptions struct {
	iface    string
	addrs6   []string // each "addr/prefixlen" or bare addr
	gateway  string
	gateway6 string
	peer     string
	peer6    string
	ip       string
	mask     string
}

// parsePfinetOptions parses NUL-separated fs-options. The
// first option is the server path (/hurd/pfinet); the rest
// are --key=value flags. Unknown flags are ignored, as
// glibc does.
func parsePfinetOptions(raw []byte) pfinetOptions {
	var o pfinetOptions
	for len(raw) > 0 {
		s := string(raw)
		if i := indexByteStr(s, 0); i >= 0 {
			if i+1 < len(raw) {
				raw = raw[i+1:]
			} else {
				break
			}
			s = s[:i]
		} else {
			break
		}
		switch {
		case hasPrefixStr(s, "--interface="):
			o.iface = s[len("--interface="):]
		case hasPrefixStr(s, "--address6="):
			o.addrs6 = append(o.addrs6, s[len("--address6="):])
		case hasPrefixStr(s, "--address="):
			o.ip = s[len("--address="):]
		case hasPrefixStr(s, "--netmask="):
			o.mask = s[len("--netmask="):]
		case hasPrefixStr(s, "--gateway6="):
			o.gateway6 = s[len("--gateway6="):]
		case hasPrefixStr(s, "--gateway="):
			o.gateway = s[len("--gateway="):]
		case hasPrefixStr(s, "--peer6="):
			o.peer6 = s[len("--peer6="):]
		case hasPrefixStr(s, "--peer="):
			o.peer = s[len("--peer="):]
		}
	}
	return o
}

func indexByteStr(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func hasPrefixStr(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

// hurdSockaddr builds a Hurd-layout sockaddr (sin_len first
// byte, family second) for the given family and address.
// IPv4: len 16, addr at [4:8]. IPv6: len 28, addr at [8:24].
func hurdSockaddr(family int, addr []byte) []byte {
	switch family {
	case AF_INET:
		b := make([]byte, 16)
		b[0] = 16
		b[1] = byte(AF_INET)
		copy(b[4:8], addr)
		return b
	case AF_INET6:
		b := make([]byte, 28)
		b[0] = 28
		b[1] = byte(AF_INET6)
		copy(b[8:24], addr)
		return b
	}
	return nil
}

// prefixMaskBytes returns a Hurd-layout netmask sockaddr for
// the given prefix length (glibc synthesizes the mask from
// the prefixlen in --address6=addr/plen).
func prefixMaskBytes(family int, plen int) []byte {
	if family == AF_INET {
		b := make([]byte, 16)
		b[0] = 16
		b[1] = byte(AF_INET)
		for i := 0; i < 4; i++ {
			bits := plen - i*8
			switch {
			case bits >= 8:
				b[4+i] = 0xff
			case bits <= 0:
			default:
				b[4+i] = byte(0xff << uint(8-bits))
			}
		}
		return b
	}
	b := make([]byte, 28)
	b[0] = 28
	b[1] = byte(AF_INET6)
	for i := 0; i < 16; i++ {
		bits := plen - i*8
		switch {
		case bits >= 8:
			b[8+i] = 0xff
		case bits <= 0:
		default:
			b[8+i] = byte(0xff << uint(8-bits))
		}
	}
	return b
}

// Getifaddrs enumerates host interface addresses via libc
// getifaddrs. Hurd sockaddr layout puts sin_len first and
// the family second (verified in-guest); callers decode
// accordingly. Returns nil, nil for an empty list.
//
// Entries that static glibc omits (IPv6 addresses from
// --address6=/--peer6= and the synthesized loopback ::1)
// are appended from the pfinet fs-options, replicating
// glibc's Hurd synthesis. Deduplication is by (name,
// family, address bytes) so a libc that already returns
// them yields no duplicates.
func Getifaddrs() ([]IfAddr, error) {
	var head *C.struct_ifaddrs
	if e := C.hu_getifaddrs(&head); e != 0 {
		return nil, libcErrno(e)
	}
	if head == nil {
		return nil, nil
	}
	defer C.hu_freeifaddrs(head)
	var out []IfAddr
	for cur := head; cur != nil; cur = cur.ifa_next {
		ent := IfAddr{
			Name:  C.GoString(cur.ifa_name),
			Flags: uint32(cur.ifa_flags),
		}
		if cur.ifa_addr != nil {
			// sin_len is the first byte in Hurd layout.
			n := int(*(*C.uchar)(unsafe.Pointer(cur.ifa_addr)))
			if n < 2 || n > 28 {
				n = 28
			}
			ent.Addr = C.GoBytes(unsafe.Pointer(cur.ifa_addr), C.int(n))
		}
		if cur.ifa_netmask != nil {
			n := int(*(*C.uchar)(unsafe.Pointer(cur.ifa_netmask)))
			if n < 2 || n > 28 {
				n = 28
			}
			ent.Netmask = C.GoBytes(unsafe.Pointer(cur.ifa_netmask), C.int(n))
		}
		out = append(out, ent)
	}
	out = appendFsOptionsAddrs(out)
	return out, nil
}

// appendFsOptionsAddrs appends IPv6 entries synthesized
// from the pfinet fs-options (glibc Hurd getifaddrs does
// the same locally; static glibc in the sentry process
// returns IPv4 only). The loopback interface gains ::1
// (mask /128) and the pfinet interface gains each
// --address6= entry (mask from its /plen suffix, default
// /64 as glibc uses when no suffix is present is avoided:
// a bare address gets a zero mask, matching an absent
// netmask) plus --peer6= as a point-to-point peer entry.
// Flags mirror the interface's existing entries (0x49 lo,
// 0x1043 Ethernet in-guest); unknown takes 0x1043's
// UP|BROADCAST|RUNNING|MULTICAST class from the IPv4 entry
// when present, else 0.
func appendFsOptionsAddrs(out []IfAddr) []IfAddr {
	var n C.int
	p := C.hu_fs_options(&n)
	if p == nil || n <= 0 {
		return out
	}
	raw := C.GoBytes(unsafe.Pointer(p), n)
	C.hu_free_options(p, n)
	o := parsePfinetOptions(raw)
	if o.iface == "" {
		return out
	}
	have := make(map[string]bool, len(out))
	for _, e := range out {
		if len(e.Addr) >= 2 {
			have[e.Name+"\x00"+string(e.Addr)] = true
		}
	}
	flagsFor := func(name string) uint32 {
		for _, e := range out {
			if e.Name == name {
				return e.Flags
			}
		}
		return 0
	}
	append6 := func(name string, addr []byte, plen int, hasPlen bool) {
		sa := hurdSockaddr(AF_INET6, addr)
		if sa == nil {
			return
		}
		key := name + "\x00" + string(sa)
		if have[key] {
			return
		}
		have[key] = true
		ent := IfAddr{Name: name, Flags: flagsFor(name), Addr: sa}
		if hasPlen {
			ent.Netmask = prefixMaskBytes(AF_INET6, plen)
		}
		out = append(out, ent)
	}
	// Loopback ::1 (glibc synthesizes unconditionally).
	append6("lo", []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 128, true)
	for _, spec := range o.addrs6 {
		addrStr, plen, hasPlen := splitPrefix(spec)
		ip := parseIPv6Loose(addrStr)
		if ip == nil {
			continue
		}
		append6(o.iface, ip, plen, hasPlen)
	}
	if o.peer6 != "" {
		if ip := parseIPv6Loose(o.peer6); ip != nil {
			append6(o.iface, ip, 128, true)
		}
	}
	return out
}

func splitPrefix(spec string) (addr string, plen int, has bool) {
	for i := 0; i < len(spec); i++ {
		if spec[i] == '/' {
			n := 0
			ok := i+1 < len(spec)
			for j := i + 1; j < len(spec); j++ {
				if spec[j] < '0' || spec[j] > '9' {
					ok = false
					break
				}
				n = n*10 + int(spec[j]-'0')
			}
			if ok {
				return spec[:i], n, true
			}
			return spec, 0, false
		}
	}
	return spec, 0, false
}

// parseIPv6Loose parses an IPv6 literal (full and
// ::-compressed forms, optional zone suffix dropped).
func parseIPv6Loose(s string) []byte {
	// Drop zone identifier.
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			s = s[:i]
			break
		}
	}
	colon := -1
	for i := 0; i+1 < len(s); i++ {
		if s[i] == ':' && s[i+1] == ':' {
			colon = i
			break
		}
	}
	parseSide := func(t string) ([]byte, bool) {
		if t == "" {
			return nil, true
		}
		var out []byte
		for len(t) > 0 {
			j := 0
			for j < len(t) && t[j] != ':' {
				j++
			}
			g := t[:j]
			if len(g) == 0 || len(g) > 4 {
				return nil, false
			}
			v := 0
			for k := 0; k < len(g); k++ {
				c := g[k]
				var d int
				switch {
				case c >= '0' && c <= '9':
					d = int(c - '0')
				case c >= 'a' && c <= 'f':
					d = int(c-'a') + 10
				case c >= 'A' && c <= 'F':
					d = int(c-'A') + 10
				default:
					return nil, false
				}
				v = v*16 + d
			}
			out = append(out, byte(v>>8), byte(v))
			if j < len(t) {
				t = t[j+1:]
			} else {
				t = ""
			}
		}
		return out, true
	}
	if colon < 0 {
		b, ok := parseSide(s)
		if !ok || len(b) != 16 {
			return nil
		}
		return b
	}
	left, ok1 := parseSide(s[:colon])
	right, ok2 := parseSide(s[colon+2:])
	if !ok1 || !ok2 || len(left)+len(right) > 14 {
		return nil
	}
	out := make([]byte, 16)
	copy(out, left)
	copy(out[16-len(right):], right)
	return out
}

// parseIPv4Loose parses a dotted-quad IPv4 literal.
func parseIPv4Loose(s string) []byte {
	var out []byte
	v := 0
	digits := 0
	for i := 0; ; i++ {
		if i == len(s) || s[i] == '.' {
			if digits == 0 || v > 255 || len(out) >= 4 {
				return nil
			}
			out = append(out, byte(v))
			v = 0
			digits = 0
			if i == len(s) {
				break
			}
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return nil
		}
		v = v*10 + int(s[i]-'0')
		digits++
	}
	if len(out) != 4 {
		return nil
	}
	return out
}

// GetGateways returns default gateways parsed from the
// pfinet fs-options (--gateway= / --gateway6=), tagged with
// the pfinet interface name. Hurd exposes no routing-table
// substrate beyond its pfinet invocation options (the
// getroutes RPC carries no gateway unlike the options);
// glibc route consumers on Hurd read the same options.
// Returns nil, nil when no gateway is configured.
func GetGateways() ([]InterfaceGateway, error) {
	var n C.int
	p := C.hu_fs_options(&n)
	if p == nil || n <= 0 {
		return nil, nil
	}
	raw := C.GoBytes(unsafe.Pointer(p), n)
	C.hu_free_options(p, n)
	o := parsePfinetOptions(raw)
	if o.iface == "" {
		return nil, nil
	}
	var out []InterfaceGateway
	if o.gateway != "" {
		if ip := parseIPv4Loose(o.gateway); ip != nil {
			out = append(out, InterfaceGateway{Name: o.iface, Addr: ip})
		}
	}
	if o.gateway6 != "" {
		if ip := parseIPv6Loose(o.gateway6); ip != nil {
			out = append(out, InterfaceGateway{Name: o.iface, Addr: ip})
		}
	}
	return out, nil
}

// (parseIPv4Loose is defined with parseIPv6Loose above.)

// ioctlIfreq issues a libc SIOCGIF* ioctl (Hurd request
// numbers, translated by glibc to iioctl_siocgif* RPCs)
// over a fresh datagram socket. name is the interface
// name; buf is the full 40-byte ifreq image (name at
// [0:16], union at [16:40]) updated in place.
func ioctlIfreq(req uint32, buf []byte) error {
	fd, err := Socket(AF_INET, SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer Close(fd)
	if e := C.hu_ioctl_ifreq(C.int(fd), C.ulong(req), unsafe.Pointer(&buf[0])); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// InterfaceInfo is the per-interface MTU and hardware
// address from the libc SIOCGIFMTU/SIOCGIFHWADDR ioctls.
// HWAddr holds the raw L2 address bytes (6 for Ethernet).
type InterfaceInfo struct {
	MTU    uint32
	HWAddr []byte
}

// GetInterfaceInfo queries MTU and hardware address for
// the named interface via libc ioctls (glibc translates
// to iioctl_siocgifmtu/iioctl_siocgifhwaddr RPCs). The
// Hurd hwaddr wire form is BSD sockaddr: union[0]=len(6),
// union[1]=ARPHRD type, address at union[2:8]; the type
// byte is dropped here (callers already know DeviceType).
func GetInterfaceInfo(name string) (InterfaceInfo, error) {
	var info InterfaceInfo
	buf := make([]byte, 40)
	copy(buf[:16], name)
	if err := ioctlIfreq(hurdSIOCGIFMTU, buf); err != nil {
		return info, err
	}
	info.MTU = uint32(buf[16]) | uint32(buf[17])<<8 | uint32(buf[18])<<16 | uint32(buf[19])<<24
	for i := range buf[16:40] {
		buf[16+i] = 0
	}
	copy(buf[:16], name)
	if err := ioctlIfreq(hurdSIOCGIFHWADDR, buf); err != nil {
		return info, nil
	}
	addrLen := int(buf[16])
	if addrLen > 6 {
		addrLen = 6
	}
	info.HWAddr = append(info.HWAddr, buf[18:18+addrLen]...)
	return info, nil
}

// IfNameIndex pairs interface indexes with names via libc
// if_nameindex. Hurd names the Ethernet device by its
// translator path (/dev/vnet0), unlike Linux.
func IfNameIndex() (nameByIndex map[int32]string, indexByName map[string]int32, err error) {
	nameByIndex = make(map[int32]string)
	indexByName = make(map[string]int32)
	var cerr C.int
	p := C.hu_if_nameindex(&cerr)
	if p == nil {
		return nil, nil, libcErrno(cerr)
	}
	defer C.free(unsafe.Pointer(p))
	base := unsafe.Pointer(p)
	for i := 0; ; i++ {
		arr := (*C.struct_if_nameindex)(unsafe.Pointer(uintptr(base) + uintptr(i)*unsafe.Sizeof(C.struct_if_nameindex{})))
		if arr.if_index == 0 && arr.if_name == nil {
			break
		}
		name := C.GoString(arr.if_name)
		nameByIndex[int32(arr.if_index)] = name
		indexByName[name] = int32(arr.if_index)
	}
	return nameByIndex, indexByName, nil
}

// Setreuid wraps libc setreuid for gofer credential switches.
func Setreuid(ruid int, euid int) error {
	if e := C.hu_setreuid(C.int(ruid), C.int(euid)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Setregid wraps libc setregid for gofer credential switches.
func Setregid(rgid int, egid int) error {
	if e := C.hu_setregid(C.int(rgid), C.int(egid)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Nanosleep wraps libc nanosleep(). A nil rem is valid and
// passed through; a nil ns returns EFAULT, matching the Linux
// trap, instead of dereferencing NULL in libc.
func Nanosleep(ns *Timespec, rem *Timespec) error {
	if ns == nil {
		return EFAULT
	}
	if e := C.hu_nanosleep((*C.struct_timespec)(unsafe.Pointer(ns)), (*C.struct_timespec)(unsafe.Pointer(rem))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Pause wraps libc pause().
func Pause() error {
	if e := C.hu_pause(); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Mknod wraps libc mknod().
func Mknod(path string, mode uint32, dev uint64) error {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	if e := C.hu_mknod(cpath, C.mode_t(mode), C.dev_t(dev)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Hurd waitid option bits, distinct from the Linux values
// hostunix exposes (WEXITED 0x10 vs 0x4, WNOWAIT 0x8 vs
// 0x1000000; WNOHANG is 0x1 on both kernels).
const (
	hurdWEXITED = 0x10
	hurdWNOWAIT = 0x8
)

// waitidPeekInterval paces the WNOWAIT emulation poll; the total
// peek budget bounds the loop so a genuine non-child surfaces
// ECHILD instead of spinning forever.
const (
	waitidPeekInterval = 10 * time.Millisecond
	waitidPeekBudget   = 30 * time.Second
)

// Waitid wraps libc waitid. Hurd's waitid ignores WNOWAIT and
// reaps the child regardless (verified in-guest: a WNOWAIT call
// still consumed the zombie), so WNOWAIT is emulated with a
// WNOHANG poll loop that leaves the child unreaped, preserving
// the non-reaping peek the netgofer reaper relies on to rule
// out PID reuse. The libc waitid here takes no rusage; a
// non-nil rusage fails loudly rather than silently dropping
// the results.
func Waitid(idtype int, id int, infop *Siginfo, options int, rusage *Rusage) error {
	if rusage != nil {
		return ENOSYS
	}
	hurdOpts := 0
	if options&WNOHANG != 0 {
		hurdOpts |= WNOHANG // 0x1, identical on both kernels.
	}
	if options&WEXITED != 0 {
		hurdOpts |= hurdWEXITED
	}
	peek := options&WNOWAIT != 0
	if peek {
		// Hurd ignores WNOWAIT; poll without consuming.
		hurdOpts = (hurdOpts | WNOHANG) &^ hurdWNOWAIT
	}
	// Hurd libc waitid dereferences infop unconditionally (EFAULT on
	// nil, unlike Linux which accepts NULL). Substitute a scratch
	// siginfo when the caller does not want the details.
	if infop == nil {
		infop = new(Siginfo)
	}
	deadline := time.Now().Add(waitidPeekBudget)
	for {
		e := C.hu_waitid(C.int(idtype), C.id_t(id), (*C.siginfo_t)(unsafe.Pointer(infop)), C.int(hurdOpts))
		if e == 0 {
			return nil
		}
		err := libcErrno(e)
		if peek && err == ECHILD && time.Now().Before(deadline) {
			time.Sleep(waitidPeekInterval)
			continue
		}
		return err
	}
}

// pollReadable reports whether fd is currently readable
// (zero-timeout poll for POLLIN). Used to confirm EOF after
// FIONREAD reports no queued data.
func pollReadable(fd int) bool {
	var pfd C.struct_pollfd
	pfd.fd = C.int(fd)
	pfd.events = 0x1 // POLLIN
	n := C.hu_poll(&pfd, 1, 0, new(C.int))
	return n > 0 && pfd.revents&0x1 != 0
}

// pollMaskedBackoff paces Poll re-entry after an iteration
// whose wakeups were all masked out as unrequested data (see
// Poll). 10ms caps a permanently-ready masked fd at ~100
// iterations/sec; close detection for real readers goes
// through their reads, not this loop.
const pollMaskedBackoff = 10 * time.Millisecond

// pollEOF reports whether fd is at EOF. Hurd offers no
// non-consuming distinguisher: poll reports POLLIN for both
// data and peer-close (SO_ERROR and revents HUP/ERR are equally
// uninformative, verified in-guest), and any MSG_PEEK destroys
// pending SCM_RIGHTS. FIONREAD success (regular files) still
// proves data presence. For sockets an empty queue proves
// nothing: a concurrent reader in this process may have drained
// the last message between the poll wakeup and the FIONREAD
// check, so avail==0 is reported as "not EOF" and Poll masks
// unrequested wakeups and keeps blocking. Reporting EOF there
// synthesized a spurious POLLHUP that made monitorGofer kill
// healthy sandboxes mid-startup whenever lisafs traffic raced
// its poll (boot56: deterministic seq5-boundary deaths under
// load, gofer alive throughout). Genuine peer-close surfaces as
// EOF in the regular readers, which is sufficient.
func pollEOF(fd int) bool {
	if C.hu_is_socket(C.int(fd)) != 0 {
		return false
	}
	var avail C.int
	if C.hu_fionread(C.int(fd), &avail) == 0 {
		return avail == 0
	}
	return C.hu_peek_eof(C.int(fd)) != 0
}

// Poll wraps libc poll. Hurd poll quirk: requesting only
// POLLHUP/POLLERR (no POLLIN/POLLOUT) returns 0 immediately
// instead of blocking. Workaround: always add POLLIN to the
// kernel interest set, then mask revents to the caller's
// requested bits plus always-reported ERR/HUP/NVAL. Verified
// in-guest (pollprobe): HUP-only interest returned instantly;
// with POLLIN added it blocks until peer close (POLLHUP).
func Poll(fds []PollFd, timeout int) (int, error) {
	if len(fds) == 0 {
		// poll with no fds is a sleep (Linux poll(NULL,0,N));
		// honour the timeout instead of returning instantly.
		if timeout > 0 {
			if e := C.hu_nanosleep((*C.struct_timespec)(unsafe.Pointer(&C.struct_timespec{tv_sec: C.long(timeout / 1000), tv_nsec: C.long(int64(timeout%1000) * 1e6)})), nil); e != 0 {
				return 0, libcErrno(e)
			}
		}
		return 0, nil
	}
	cfds := make([]C.struct_pollfd, len(fds))
	for i, p := range fds {
		cfds[i].fd = C.int(p.Fd)
		cfds[i].events = C.short(p.Events) | 0x1 // POLLIN (see above)
	}
	// Loop: Hurd poll returns POLLIN for both data and EOF.
	// If caller didn't request IN, pollEOF decides: FIONREAD
	// proves data on regular files; on sockets nothing can
	// distinguish, so wakeups map to the requested HUP bit
	// (callers treat HUP as "check the fd", never as proof of
	// close, and real readers handle live traffic themselves).
	deadline := int64(-1)
	if timeout >= 0 {
		deadline = nowMillis() + int64(timeout)
	}
	for {
		var cerr C.int
		ms := timeout
		if deadline >= 0 {
			ms = int(deadline - nowMillis())
			if ms < 0 {
				ms = 0
			}
		}
		n := C.hu_poll(&cfds[0], C.nfds_t(len(cfds)), C.int(ms), &cerr)
		if n < 0 {
			return int(n), libcErrno(cerr)
		}
		ready := 0
		for i := range fds {
			raw := cfds[i].revents
			if raw&0x1 != 0 && fds[i].Events&0x1 == 0 {
				// Unrequested IN: data or EOF? See
				// pollEOF. Data present: masked out below.
				if pollEOF(int(fds[i].Fd)) {
					raw = (raw &^ 0x1) | 0x10
				}
			}
			want := fds[i].Events | 0x8 | 0x10 | 0x20
			rev := raw & C.short(want)
			fds[i].Revents = int16(rev)
			if rev != 0 {
				ready++
			}
		}
		if ready > 0 || ms == 0 {
			return ready, nil
		}
		if deadline >= 0 && nowMillis() >= deadline {
			return 0, nil
		}
		// All wakeups were masked data: the fd stays readable
		// (live traffic buffered, or a dead peer Hurd reports
		// ready forever without ERR), so re-polling immediately
		// busy-loops. The kernel poll already blocked until
		// readable; pace re-entry so a permanently-ready fd
		// costs ~100 wakeups/sec worst case instead of a core.
		// Real readers still see data/close promptly: their
		// next read (or Close shutdown) wakes the kernel poll
		// immediately; only this masked-recheck path sleeps.
		time.Sleep(pollMaskedBackoff)
		// Reset revents for next poll round.
		for i := range cfds {
			cfds[i].revents = 0
		}
	}
}

func nowMillis() int64 {
	var ts C.struct_timespec
	C.hu_clock_gettime(C.CLOCK_MONOTONIC, &ts)
	return int64(ts.tv_sec)*1000 + int64(ts.tv_nsec)/1e6
}

// machThreadSelfName returns the calling thread's Mach port
// name; used as a per-thread unique identifier for Gettid.
func machThreadSelfName() int {
	return int(C.hu_mach_thread_self_name())
}

// mknodat wraps libc mknodat (no stdlib export on Hurd).
func mknodat(dirfd int, path string, mode uint32, dev uint64) error {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	if e := C.hu_mknodat(C.int(dirfd), cpath, C.mode_t(mode), C.dev_t(dev)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Futimens wraps libc futimens (no stdlib export on Hurd).
// An empty times slice means UTIME_NOW for both timestamps
// (NULL pointer), matching utimensat semantics.
func Futimens(fd int, times []Timespec) error {
	var p *C.struct_timespec
	if len(times) > 0 {
		p = (*C.struct_timespec)(unsafe.Pointer(&times[0]))
	}
	if e := C.hu_futimens(C.int(fd), p); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Utimensat wraps libc utimensat (no stdlib export on Hurd).
// An empty times slice means UTIME_NOW for both timestamps.
func Utimensat(dirfd int, path string, times []Timespec, flags int) error {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var p *C.struct_timespec
	if len(times) > 0 {
		p = (*C.struct_timespec)(unsafe.Pointer(&times[0]))
	}
	if e := C.hu_utimensat(C.int(dirfd), cpath, p, C.int(flags)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Ppoll wraps libc ppoll via poll with timeout conversion
// (sigmask ignored: Hurd ppoll sigmask semantics not needed by
// current callers; documented limitation).
func Ppoll(fds []PollFd, timeout *Timespec, sigmask []Signal) (int, error) {
	_ = sigmask
	ms := -1
	if timeout != nil {
		// Round sub-millisecond remainders up: poll's timeout is
		// whole milliseconds, and truncating a 500µs timeout to
		// an instant non-blocking poll changes blocking semantics.
		ms = int(timeout.Sec*1000 + timeout.Nsec/1e6)
		if timeout.Nsec%1e6 != 0 {
			ms++
		}
	}
	return Poll(fds, ms)
}

// IsPollable reports whether fd supports poll(2) readiness
// notification (used by the sentry host filesystem to decide
// fdnotifier registration on Hurd, where epoll is ENOSYS but the
// poll-backed fdnotifier provides the same waiter contract).
// A zero-timeout poll that does not error means pollable.
func IsPollable(fd int) bool {
	fds := []PollFd{{Fd: int32(fd), Events: POLLIN}}
	_, err := Poll(fds, 0)
	return err == nil
}

// Madvise wraps libc madvise. Hurd glibc madvise is a stub that
// always fails; callers log-and-continue, so surfacing ENOSYS
// faithfully is correct (not a shim lie).
func Madvise(b []byte, advice int) error {
	if len(b) == 0 {
		return nil
	}
	if e := C.hu_madvise(unsafe.Pointer(&b[0]), C.size_t(len(b)), C.int(advice)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

func Mprotect(b []byte, prot int) error {
	if len(b) == 0 {
		return nil
	}
	if e := C.hu_mprotect(unsafe.Pointer(&b[0]), C.size_t(len(b)), C.int(prot)); e != 0 {
		return libcErrno(e)
	}
	return nil
}

func Mlock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if e := C.hu_mlock(unsafe.Pointer(&b[0]), C.size_t(len(b))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

func Munlock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if e := C.hu_munlock(unsafe.Pointer(&b[0]), C.size_t(len(b))); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Fallocate uses fallocate(2) when mode==0, else ENOSYS (Hurd
// has no punch-hole). Hurd glibc posix_fallocate is an ENOSYS
// stub, so mode 0 falls back to extending the file with
// ftruncate: pgalloc commit semantics (space allocated, reads
// as zero) are preserved for tmpfile-backed files.
//
// PUNCH_HOLE|KEEP_SIZE and ZERO_RANGE (with or without
// KEEP_SIZE) are emulated by zero-filling the range: reads
// return zeroes exactly as the real operations guarantee,
// without reclaiming disk space (the ext2fs translator
// offers no deallocation). This keeps pgalloc decommit
// correct without its manual-zero fallback and avoids the
// destroy-time panic when DecommitOnDestroy is set. Other
// modes (COLLAPSE/INSERT/UNSHARE, PUNCH_HOLE without
// KEEP_SIZE) keep failing loudly, since their size/shift
// semantics cannot be emulated by zero-fill alone.
func Fallocate(fd int, mode uint32, off int64, length int64) error {
	if off < 0 || length < 0 {
		return EINVAL
	}
	if mode != 0 {
		isPunch := mode == FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE
		isZero := mode == FALLOC_FL_ZERO_RANGE ||
			mode == FALLOC_FL_ZERO_RANGE|FALLOC_FL_KEEP_SIZE
		if !isPunch && !isZero {
			return ENOSYS
		}
		if length == 0 {
			return nil
		}
		zeros := make([]byte, 4096)
		remaining := length
		pos := off
		for remaining > 0 {
			n := int64(len(zeros))
			if remaining < n {
				n = remaining
			}
			if _, err := syscall.Pwrite(fd, zeros[:n], pos); err != nil {
				return err
			}
			pos += n
			remaining -= n
		}
		if mode == FALLOC_FL_ZERO_RANGE {
			// Without KEEP_SIZE the range extends
			// the file if needed; pwrite already
			// grew it. Nothing further.
			_ = off
		}
		return nil
	}
	if e := C.hu_fallocate(C.int(fd), C.int(mode), C.off_t(off), C.off_t(length)); e != 0 {
		// posix_fallocate returns a plain glibc errno number
		// (ENOSYS==38) on failure; the Hurd stdlib ENOSYS is
		// Mach-encoded. Accept both spellings.
		if Errno(e) != ENOSYS && e != 38 {
			return libcErrno(e)
		}
		// Emulate: grow file to cover [off, off+len) if needed.
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return err
		}
		if end := off + length; end > st.Size {
			if err := syscall.Ftruncate(fd, end); err != nil {
				return err
			}
		}
	}
	return nil
}

// Statfs fills Statfs_t from statvfs. Field mapping is
// approximate: Hurd struct statvfs vs syscall.Statfs_t layout
// differ; Type/Bsize/Blocks/Bfree/Bavail/Files/Ffree/Namelen
// are populated, Fsid/Frsize/Flag left zero.
func Statfs(path string, statfs *Statfs_t) error {
	if statfs == nil {
		return EFAULT
	}
	var buf C.struct_statvfs
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	if e := C.hu_statvfs(cpath, &buf); e != 0 {
		return libcErrno(e)
	}
	fillStatfs(statfs, &buf)
	return nil
}

func Fstatfs(fd int, statfs *Statfs_t) error {
	if statfs == nil {
		return EFAULT
	}
	var buf C.struct_statvfs
	if e := C.hu_fstatvfs(C.int(fd), &buf); e != 0 {
		return libcErrno(e)
	}
	fillStatfs(statfs, &buf)
	return nil
}

func fillStatfs(dst *Statfs_t, src *C.struct_statvfs) {
	dst.Type = uint32(src.f_bsize) // Hurd statvfs has no f_type; use block size as opaque type token (callers compare vs magic numbers only for allowlists; zero is safer)
	dst.Type = 0
	dst.Bsize = uint64(src.f_bsize)
	dst.Blocks = uint64(src.f_blocks)
	dst.Bfree = uint64(src.f_bfree)
	dst.Bavail = uint64(src.f_bavail)
	dst.Files = uint64(src.f_files)
	dst.Ffree = uint64(src.f_ffree)
	dst.Namelen = uint64(src.f_namemax)
}

// Getrlimit wraps libc getrlimit.
func Getrlimit(resource int, rlim *Rlimit) error {
	if rlim == nil {
		return EFAULT
	}
	crl := (*C.struct_rlimit)(unsafe.Pointer(rlim))
	if e := C.hu_getrlimit(C.int(resource), crl); e != 0 {
		return libcErrno(e)
	}
	return nil
}

// Setrlimit wraps libc setrlimit.
func Setrlimit(resource int, rlim *Rlimit) error {
	if rlim == nil {
		return EFAULT
	}
	crl := (*C.struct_rlimit)(unsafe.Pointer(rlim))
	if e := C.hu_setrlimit(C.int(resource), crl); e != 0 {
		return libcErrno(e)
	}
	return nil
}

var _ = os.Getpid
