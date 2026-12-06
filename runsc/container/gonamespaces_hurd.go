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

import specs "github.com/opencontainers/runtime-spec/specs-go"

// goferNamespaces returns no namespaces on Hurd: Linux namespaces do
// not exist there (identity/mount views are auth-server based). The
// gofer runs in the host namespace directly; filesystem confinement
// is provided by the Sentry/gofer protocol, not by mount isolation.
func goferNamespaces() []specs.LinuxNamespace {
	return nil
}

// goferNetNSRequested is false on Hurd: no network namespaces exist.
func goferNetNSRequested() bool { return false }
