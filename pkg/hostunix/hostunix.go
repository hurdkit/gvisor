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

// Package hostunix provides the subset of golang.org/x/sys/unix that
// gVisor's host-side (non-guest) code uses, backed by the standard
// library syscall package where available.
//
// On Linux this package re-exports x/sys/unix symbols so host code
// has a single seam. On Hurd, x/sys/unix has no hurd/amd64 surface
// (no zsyscall/ztypes), so implementations here delegate to the
// Hurd stdlib syscall wrappers (libc-backed) and fail loudly for
// operations with no Hurd substrate. Guest-side code (pkg/abi/linux,
// pkg/sentry/syscalls) must NOT use this package: it speaks the
// Linux ABI, not the host ABI.
package hostunix
