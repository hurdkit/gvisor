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

import specs "github.com/opencontainers/runtime-spec/specs-go"

// goferNamespaces returns the fresh namespaces the gofer is started
// in. Network namespace is appended separately by the caller.
func goferNamespaces() []specs.LinuxNamespace {
	return []specs.LinuxNamespace{
		{Type: specs.CgroupNamespace},
		{Type: specs.IPCNamespace},
		{Type: specs.MountNamespace},
		{Type: specs.PIDNamespace},
		{Type: specs.UTSNamespace},
	}
}

// goferNetNS returns the network-namespace request for the gofer, or
// nil to run it in the host namespace. Linux behavior preserved.
func goferNetNSRequested() bool { return true }
