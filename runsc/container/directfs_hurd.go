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

package container

import (
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/runsc/config"
)

// directfsNeedsUserNS reports false on Hurd: there are no user
// namespaces (identity is auth-server based) and no /proc/self/
// uid_map. The sandbox runs in its own Mach task; host filesystem
// access is mediated by the gofer/Sentry, not by UID remapping.
func directfsNeedsUserNS(conf *config.Config, spec *specs.Spec) bool {
	return false
}
