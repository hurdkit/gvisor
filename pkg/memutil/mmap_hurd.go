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

package memutil

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// MapFile returns a memory mapping as per mmap(2), Hurd flavour.
// The stdlib Mmap always hints addr 0, so MAP_FIXED requests with
// a nonzero addr fail loudly rather than silently landing
// elsewhere — callers that probe fixed addresses (hostmm) must
// be audited before Phase 3. Non-fixed mappings work normally.
func MapFile(addr, size, prot, flags, fd, offset uintptr) (uintptr, error) {
	if addr != 0 {
		return 0, hostunix.ENOSYS
	}
	b, err := hostunix.MmapN(int(fd), int64(offset), int(size), int(prot), int(flags))
	if err != nil {
		// hostunix wraps stdlib Mmap signature mismatches; surface raw.
		return 0, err
	}
	return uintptr(unsafe.Pointer(&b[0])), nil
}

func ptrOf(b []byte) unsafe.Pointer { return unsafe.Pointer(&b[0]) }
