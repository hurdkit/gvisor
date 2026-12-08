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

package fs

// donateHostFDs controls whether the gofer donates dup'd host FDs
// to the sentry for direct read/write. On GNU/Hurd, FDs passed
// over the lisafs socket via SCM_RIGHTS arrive without usable
// write capability (verified: guest writes to newly created
// files fail EBADF through the donated FD while RPC writes
// through the gofer's own FD work; same corruption family as
// the stdio donation chain). Disabling donation forces the
// sentry onto the RPC read/write path, which is correct at the
// cost of per-operation RPCs.
const donateHostFDs = false
