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

package fsutil

import (
	"errors"
	"path/filepath"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/syserr"
)

// UnixDirentMaxSize mirrors the Linux value; Hurd dirent parsing
// is not implemented (see ParseDirents).
var UnixDirentMaxSize = 280

// Utimensat on Hurd: stdlib UtimesNano is path-relative only
// (AT_FDCWD). dirFd-relative + empty-name (fd itself) forms fail
// loudly rather than silently applying to the wrong file.
// Callers passing AT_FDCWD-relative paths work.
func Utimensat(dirFd int, name string, times [2]hostunix.Timespec, flags int) error {
	if dirFd != hostunix.AT_FDCWD {
		// fd-relative utimensat has no stdlib export on Hurd.
		// Common gofer pattern is (hostFD, "", ...) = futimens(fd);
		// that form is also unsupported here in Phase 1.
		return syserr.ErrInvalidSyscall.ToError()
	}
	if name == "" {
		return syserr.ErrInvalidSyscall.ToError()
	}
	if err := hostunix.UtimesNano(filepath.Join(name), times[:]); err != nil {
		return syserr.FromHost(hostunix.Errno(errnoOf(err))).ToError()
	}
	return nil
}

func errnoOf(err error) hostunix.Errno {
	if e, ok := err.(hostunix.Errno); ok {
		return e
	}
	return hostunix.EIO
}

// RenameAt2 on Hurd: renameat2 flags (RENAME_NOREPLACE etc.) have
// no Hurd substrate. flags==0 maps to hostunix.Renameat-equivalent
// via renameat (stdlib has no exported Renameat; use Rename with
// /proc/self/fd joining only when dirs are AT_FDCWD).
func RenameAt2(oldDirFD int, oldName string, newDirFD int, newName string, flags uint32) error {
	if flags != 0 {
		return syserr.ErrInvalidSyscall.ToError()
	}
	if oldDirFD != hostunix.AT_FDCWD || newDirFD != hostunix.AT_FDCWD {
		return syserr.ErrInvalidSyscall.ToError()
	}
	if err := hostunix.Rename(oldName, newName); err != nil {
		return syserr.FromHost(hostunix.Errno(errnoOf(err))).ToError()
	}
	return nil
}

// ParseDirents is unsupported on Hurd in Phase 1: Hurd
// getdirentries records differ from Linux getdents64 records,
// and stdlib exposes no raw dirent struct. ForEachDirent fails
// first via Getdents ENOSYS, so this is unreachable in practice.
func ParseDirents(buf []byte, handleDirent DirentHandler) {
	panic("fsutil.ParseDirents not implemented on Hurd")
}

var _ = errors.New
