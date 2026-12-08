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

// defaultOverlay2 disables the rootfs overlay by default on Hurd.
//
// With donation disabled (lisafs_donate_hurd.go), direct gofer
// writes through the RPC path persist to the host rootfs dir --
// verified in-guest (manual runsc lifecycle + podman detached
// write land in the container layer dir). The self-backed
// overlay upper is sandbox-private tmpfs: guest writes work
// in-session but never reach the host dir, which breaks podman
// commit/build (layer diffed from host dir). Direct writes
// match vfs container semantics, so Hurd defaults to no overlay.
// Users may opt in explicitly with --overlay2.
func defaultOverlay2() *Overlay2 {
	return &Overlay2{}
}
