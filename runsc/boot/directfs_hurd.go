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

package boot

// directFSReopenAvailable reports whether the sentry can reopen host FDs
// by number through /proc/self/fd, which directfs handle opens
// (pkg/sentry/fsimpl/gofer reopenFD) require. GNU/Hurd has no
// /proc/self/fd, so directfs mounts cannot open handles and must use
// the lisafs RPC path instead, even when --directfs is requested. This
// mirrors runsc/config defaultDirectFS=false on Hurd and makes explicit
// --directfs=true degrade to lisafs rather than failing handle opens
// with ENOENT.
func directFSReopenAvailable() bool { return false }
