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
	"sync"
	"syscall"
)

// Virtual O_PATH fds: Hurd has no O_PATH and no way to open a
// symlink itself (O_NOFOLLOW fails with ELOOP). For O_PATH opens
// of symlinks, Open/Openat return a placeholder fd (/dev/null)
// registered here with an lstat snapshot and the link target;
// Fstat/Fstatat/Statx/Readlinkat consult the registry so the
// symlink's own stat and target are reported. The snapshot is
// taken at open time and never refreshed; callers must not
// read/write through it (reads return /dev/null EOF).
//
// Identity is carried across Dup/Dup2/Dup3/F_DUPFD(_CLOEXEC)
// and dropped on Close. Limitation: an fd received via
// SCM_RIGHTS is a fresh /dev/null fd in the receiver without a
// snapshot, so it stats as a character device there.

// virtualFDInfo is the registry payload for one virtual fd.
type virtualFDInfo struct {
	stat   Stat_t
	target string
}

var virtualFDStats = struct {
	sync.Mutex
	m map[int]virtualFDInfo
}{m: make(map[int]virtualFDInfo)}

func lookupVirtualFD(fd int) (virtualFDInfo, bool) {
	virtualFDStats.Lock()
	defer virtualFDStats.Unlock()
	info, ok := virtualFDStats.m[fd]
	return info, ok
}

func registerVirtualFD(fd int, info virtualFDInfo) {
	virtualFDStats.Lock()
	defer virtualFDStats.Unlock()
	virtualFDStats.m[fd] = info
}

func unregisterVirtualFD(fd int) {
	virtualFDStats.Lock()
	defer virtualFDStats.Unlock()
	delete(virtualFDStats.m, fd)
}

// carryVirtualFD registers info (a snapshot of oldfd) for newfd
// if oldfd is virtual, and unregisters newfd otherwise (its
// previous identity, if any, is replaced by the dup).
func carryVirtualFD(oldfd, newfd int) {
	if info, ok := lookupVirtualFD(oldfd); ok {
		registerVirtualFD(newfd, info)
	} else {
		unregisterVirtualFD(newfd)
	}
}

// openVirtualSymlinkFD builds a virtual fd for the symlink
// identified by the lstat/readlink closures.
func openVirtualSymlinkFD(lstat func(*Stat_t) error, readlink func() (string, error)) (int, error) {
	var st Stat_t
	if err := lstat(&st); err != nil {
		return -1, err
	}
	target, err := readlink()
	if err != nil {
		return -1, err
	}
	fd, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
	if err != nil {
		return -1, err
	}
	registerVirtualFD(fd, virtualFDInfo{stat: st, target: target})
	return fd, nil
}

// openVirtualStatFD builds a virtual fd for a non-regular file
// Hurd cannot open() at all (bound Unix sockets): an O_PATH
// handle only needs stat identity, so register an lstat snapshot
// on a /dev/null placeholder. Same contract as symlinks above.
func openVirtualStatFD(lstat func(*Stat_t) error) (int, error) {
	var st Stat_t
	if err := lstat(&st); err != nil {
		return -1, err
	}
	fd, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
	if err != nil {
		return -1, err
	}
	registerVirtualFD(fd, virtualFDInfo{stat: st})
	return fd, nil
}

// IsVirtualFD reports whether fd is a virtual (placeholder) fd
// with no real host file behind it. Such fds must not be passed
// to host syscalls that need the real object (e.g. linkat(2) as a
// dirfd fails ENOTDIR/EOPNOTSUPP on /dev/null); callers fall back
// to path-based operations instead.
func IsVirtualFD(fd int) bool {
	_, ok := lookupVirtualFD(fd)
	return ok
}

// openWithoutNoFollow retries open without O_NOFOLLOW (dropping
// the symlink protection an O_PATH handle does not need).
// O_NONBLOCK is added for the attempt so opening a FIFO cannot
// block, then cleared so the fd's flags match the request.
//
// The retry is only attempted when isFIFO reports the target is a
// FIFO (the EACCES case on Hurd). Without that check, a path
// swapped to a symlink between the failed O_NOFOLLOW open and the
// retry would be silently followed, weakening the no-follow
// containment the caller asked for. isFIFO must lstat (not stat)
// the same path the retry will open.
func openWithoutNoFollow(open func(int) (int, error), flags int, isFIFO func() bool) (int, error) {
	if !isFIFO() {
		return -1, syscall.EACCES
	}
	fd, err := open((flags &^ syscall.O_NOFOLLOW) | syscall.O_NONBLOCK)
	if err != nil {
		return -1, err
	}
	if fl, ferr := syscall.Fcntl(fd, syscall.F_GETFL, 0); ferr == nil {
		if _, ferr := syscall.Fcntl(fd, syscall.F_SETFL, fl&^syscall.O_NONBLOCK); ferr != nil {
			syscall.Close(fd)
			return -1, ferr
		}
	}
	return fd, nil
}
