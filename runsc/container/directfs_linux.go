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

//go:build linux

package container

import (
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/specutils"
)

// directfsNeedsUserNS reports whether directfs requires placing the
// sandbox in a new user namespace (Linux: yes, for UID/GID mapping
// isolation; the sandbox then accesses host files as the mapped IDs).
func directfsNeedsUserNS(conf *config.Config, spec *specs.Spec) bool {
	if conf.Network == config.NetworkHost {
		return false
	}
	if _, ok := specutils.GetNS(specs.UserNamespace, spec); ok {
		return false
	}
	return true
}
