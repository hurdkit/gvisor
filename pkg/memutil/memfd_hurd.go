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
	"gvisor.dev/gvisor/pkg/hostunix"
)

// CreateMemFD delegates to hostunix.MemfdCreate (tmpfile-backed).
// MFD_CLOEXEC is honoured there; MFD_ALLOW_SEALING is accepted
// but F_ADD_SEALS itself is unsupported on Hurd (ENOSYS) —
// callers that seal (flipcall packet windows, spec copies) must
// tolerate that (flipcall does; specutils.CopySpec logs via
// FcntlInt error path — see hostunix.Hurd notes).
func CreateMemFD(name string, flags int) (int, error) {
	return hostunix.MemfdCreate(name, flags)
}
