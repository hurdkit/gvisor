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
	"bytes"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/syserr"
)

// UnixDirentMaxSize mirrors the Linux value. Hurd records are
// smaller (12-byte header vs 19), so the Linux bound is safe.
var UnixDirentMaxSize = 280

// Utimensat on Hurd forwards to libc utimensat/futimens via
// hostunix. The (dirFd, "") form operates on dirFd itself.
func Utimensat(dirFd int, name string, times [2]hostunix.Timespec, flags int) error {
	var err error
	if name == "" && flags&hostunix.AT_SYMLINK_NOFOLLOW == 0 {
		err = hostunix.Futimens(dirFd, times[:])
	} else {
		err = hostunix.Utimensat(dirFd, name, times[:], flags)
	}
	if err != nil {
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

// RenameAt2 on Hurd: renameat2 flags (RENAME_NOREPLACE etc.)
// have no Hurd substrate; flags==0 maps to renameat(2).
func RenameAt2(oldDirFD int, oldName string, newDirFD int, newName string, flags uint32) error {
	if flags != 0 {
		return syserr.ErrInvalidSyscall.ToError()
	}
	if err := hostunix.Renameat(oldDirFD, oldName, newDirFD, newName); err != nil {
		return syserr.FromHost(hostunix.Errno(errnoOf(err))).ToError()
	}
	return nil
}

// hurdDirent mirrors Hurd struct dirent (bits/dirent.h) as
// written by the getdirentries emulation: ino (8 bytes),
// reclen (u16 @8), type (u8 @10), namlen (u8 @11), name @12.
type hurdDirent struct {
	Ino    uint64
	Reclen uint16
	Type   uint8
	Namlen uint8
	Name   [1]byte
}

// ParseDirents parses raw Hurd dirent records (see
// hostunix.Getdents). The off value delivered to the handler
// is the record's byte offset accumulated within this buffer;
// Hurd records carry no file offset, and gofer clients treat
// off as an opaque cookie (only rewind-to-zero is acted on).
func ParseDirents(buf []byte, handleDirent DirentHandler) {
	var off int64
	for len(buf) > 0 {
		// A short tail (<12-byte header) cannot hold a record;
		// reading the header first would panic past the slice.
		if len(buf) < 12 {
			break
		}
		dirent := *(*hurdDirent)(unsafe.Pointer(&buf[0]))
		reclen := int(dirent.Reclen)
		if reclen <= 0 || reclen > len(buf) {
			break
		}
		// Name begins right after the 12-byte fixed header;
		// unsafe.Sizeof(hurdDirent{}) includes alignment padding
		// after Name[1]byte and must not be used here.
		nameBuf := buf[12:reclen]
		if n := bytes.IndexByte(nameBuf, 0); n >= 0 {
			nameBuf = nameBuf[:n]
		}
		name := string(nameBuf)
		currentOff := off
		off += int64(reclen)
		buf = buf[reclen:]
		// Skip `.` and `..` entries, as on Linux.
		if name == "." || name == ".." {
			continue
		}
		handleDirent(dirent.Ino, currentOff, dirent.Type, name, dirent.Reclen)
	}
}
