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

package flipcall

// applyPacketWindowSeals is a no-op on Hurd: the backing store is
// a tmpfile (no memfd sealing), so neither party can be prevented
// from truncating. A malicious/buggy peer truncating causes
// SIGBUS on access exactly as on Linux pre-seal; acceptable for
// Phase 1 (same-process/trusted peer only in practice).
func applyPacketWindowSeals(fd int) error { return nil }
