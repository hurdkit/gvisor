// Copyright 2020 The gVisor Authors.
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

//go:build linux

package hostfd

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

const (
	sizeofIovec  = unsafe.Sizeof(hostunix.Iovec{})
	sizeofMsghdr = unsafe.Sizeof(hostunix.Msghdr{})
)

func iovecsReadWrite(sysno uintptr, fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	var total uintptr
	for start := 0; start < len(iovs); start += MaxReadWriteIov {
		last := true
		size := len(iovs) - start
		if size > MaxReadWriteIov {
			last = false
			size = MaxReadWriteIov
		}
		curOff := offset
		if offset >= 0 {
			curOff = offset + int64(total)
		}
		cur, _, e := hostunix.Syscall6(sysno, uintptr(fd), uintptr((unsafe.Pointer)(&iovs[start])), uintptr(size), uintptr(curOff), 0 /* pos_h */, uintptr(flags))
		if e != 0 {
			return total, e
		}
		if cur > 0 {
			total += cur
		}
		if last {
			break
		}
		// If this was a short read/write, then break.
		var curTotal uint64
		for _, iov := range iovs[start : start+size] {
			curTotal += iov.Len
		}
		if uint64(cur) < curTotal {
			break
		}
	}
	return total, 0
}

func preadOnce(fd int32, addr uintptr, length uintptr, offset int64) (uintptr, hostunix.Errno) {
	if offset == -1 {
		n, _, e := hostunix.Syscall(hostunix.SYS_READ, uintptr(fd), addr, length)
		return n, e
	}
	n, _, e := hostunix.Syscall6(hostunix.SYS_PREAD, uintptr(fd), addr, length, uintptr(offset), 0, 0)
	return n, e
}

func pwriteOnce(fd int32, addr uintptr, length uintptr, offset int64) (uintptr, hostunix.Errno) {
	if offset == -1 {
		n, _, e := hostunix.Syscall(hostunix.SYS_WRITE, uintptr(fd), addr, length)
		return n, e
	}
	n, _, e := hostunix.Syscall6(hostunix.SYS_PWRITE, uintptr(fd), addr, length, uintptr(offset), 0, 0)
	return n, e
}

func iovecsReadv(fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	return iovecsReadWrite(hostunix.SYS_PREADV2, fd, iovs, offset, flags)
}

func iovecsWritev(fd int32, iovs []hostunix.Iovec, offset int64, flags uint32) (uintptr, hostunix.Errno) {
	return iovecsReadWrite(hostunix.SYS_PWRITEV2, fd, iovs, offset, flags)
}
