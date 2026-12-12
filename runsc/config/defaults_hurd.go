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

// defaultDirectFS is the default value of the --directfs flag. Directfs
// requires reopening host FDs through /proc/self/fd, which GNU/Hurd does
// not provide, so the gofer (lisafs) file access path is the default.
const defaultDirectFS = false

// defaultIgnoreCgroups is the default value of the --ignore-cgroups flag.
// GNU/Hurd has no cgroups, so cgroup setup is ignored by default.
const defaultIgnoreCgroups = true

// directFSUnsupported described why directfs is unavailable, if it is.
const directFSUnsupported = "directfs requires /proc/self/fd host FD reopening, which is not available on GNU/Hurd; use --directfs=false"

// defaultNetworkType is the default value of the --network flag. Sandbox
// networking requires netlink host setup, which GNU/Hurd lacks; the
// default is loopback-only networking inside the sandbox.
func defaultNetwork() NetworkType { return NetworkNone }

// networkHostUnsupported describes why host networking is unavailable,
// if it is. Empty on Hurd: hostinet sockets run over host fds
// directly (no netlink, namespace, or capability substrate needed);
// interface enumeration still fails loudly in the hostinet netlink
// twin, and the default remains loopback-only.
const networkHostUnsupported = ""

// defaultPlatform is the default value of the --platform flag. Machtrap is
// the only real sandbox platform on GNU/Hurd (systrap/kvm/ptrace are
// Linux-only), and OCI runtimes such as Podman invoke bare `runsc` without
// --platform, so the Hurd default must select it for any container to run.
const defaultPlatform = "machtrap"

// unsupportedFlagValue reports whether setting flag name to val is
// unsupported on this OS. Unsupported bundle values are skipped with
// a warning instead of failing config validation.
func unsupportedFlagValue(name, val string) bool {
	switch name {
	case "directfs":
		return val == "true"
	}
	return false
}
