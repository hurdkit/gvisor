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

package hostfd

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

const (
	sizeofIovec  = unsafe.Sizeof(hostunix.Iovec{})
	sizeofMsghdr = unsafe.Sizeof(hostunix.Msghdr{})
)

func preadOnce(fd int32, addr uintptr, length uintptr, offset int64) (uintptr, hostunix.Errno) {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(length))
	var n int
	var err error
	if offset == -1 {
		n, err = hostunix.Read(int(fd), b)
	} else {
		n, err = hostunix.Pread(int(fd), b, offset)
	}
	if err != nil {
		return uintptr(n), errnoOf(err)
	}
	return uintptr(n), 0
}

func pwriteOnce(fd int32, addr uintptr, length uintptr, offset int64) (uintptr, hostunix.Errno) {
	b := unsafe.Slice((*byte)(unsafe.Pointer(addr)), int(length))
	var n int
	var err error
	if offset == -1 {
		n, err = hostunix.Write(int(fd), b)
	} else {
		n, err = hostunix.Pwrite(int(fd), b, offset)
	}
	if err != nil {
		return uintptr(n), errnoOf(err)
	}
	return uintptr(n), 0
}

func iovecsReadv(fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	return iovecsLoop(true, fd, iovs, offset, flags)
}

func iovecsWritev(fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	return iovecsLoop(false, fd, iovs, offset, flags)
}

// iovecsLoop on Hurd: singular pread/pwrite per iovec (no preadv2
// trap). Flags (RWF_*) unsupported -> ENOSYS if set. With
// offset == -1 (sequential I/O, e.g. host FIFOs reached through
// the host filesystem) use plain read/write: Hurd pread with
// offset -1 fails EINVAL where Linux treats it as current
// position, which broke every multi-block guest read/write on
// host FIFOs.
func iovecsLoop(isRead bool, fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	if flags != 0 {
		return 0, hostunix.ENOSYS
	}
	var total uintptr
	for start := 0; start < len(iovs); start += MaxReadWriteIov {
		size := len(iovs) - start
		if size > MaxReadWriteIov {
			size = MaxReadWriteIov
		}
		curOff := offset
		if offset >= 0 {
			curOff = offset + int64(total)
		}
		cur := uintptr(0)
		var lastErr error
		for _, v := range iovs[start : start+size] {
			b := unsafe.Slice(v.Base, int(v.Len))
			var n int
			if isRead {
				if curOff == -1 {
					n, lastErr = hostunix.Read(int(fd), b)
				} else {
					n, lastErr = hostunix.Pread(int(fd), b, curOff)
				}
			} else {
				if curOff == -1 {
					n, lastErr = hostunix.Write(int(fd), b)
				} else {
					n, lastErr = hostunix.Pwrite(int(fd), b, curOff)
				}
			}
			// n is -1 on error; advancing the offset by it
			// would rewind the file position below bytes
			// already transferred.
			if curOff >= 0 && n > 0 {
				curOff += int64(n)
			}
			if n > 0 {
				cur += uintptr(n)
			}
			if lastErr != nil || n < len(b) {
				break
			}
		}
		total += cur
		if lastErr != nil {
			// POSIX short-transfer rule, matching the Linux
			// twin's batch semantics: bytes already copied in
			// this call win over a later error (e.g. EAGAIN on
			// a full pipe after partial writes). Only a
			// zero-progress call reports the error. n is -1
			// on error, so it must never be added above.
			if total > 0 {
				return total, 0
			}
			return total, errnoOf(lastErr)
		}
		if size == len(iovs)-start {
			break
		}
	}
	return total, 0
}

func errnoOf(err error) hostunix.Errno {
	if e, ok := err.(hostunix.Errno); ok {
		return e
	}
	return hostunix.EIO
}
