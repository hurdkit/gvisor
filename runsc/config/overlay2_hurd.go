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

package config

// defaultOverlay2 keeps the self-backed rootfs overlay on Hurd.
//
// The overlay upper is a sandbox tmpfs backed by a filestore
// file in the rootfs; guest writes work in-session. Persistence
// of guest writes to the host rootfs directory (needed by
// podman commit/build, which diff the host dir) additionally
// requires extracting the upper via `runsc tar rootfs-upper`,
// or fixing direct-gofer creation (lisafs OpenCreate currently
// fails/hangs on Hurd root dirs -- verified in-guest). Until
// then, Hurd keeps upstream's self default so containers run
// correctly even though committed layers miss guest writes.
func defaultOverlay2() *Overlay2 {
	return &Overlay2{rootMount: true, subMounts: false, medium: SelfOverlay}
}
