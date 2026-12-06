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

package specutils

import (
	"errors"
	"os/exec"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// Hurd twins for namespace.go: Linux namespaces do not exist on
// Hurd (identity is auth-server based). All operations fail
// loudly; callers in container setup surface the error. GetNS
// (pure spec lookup) is preserved.

var errNSUnsupported = errors.New("namespaces not supported on Hurd")

func nsCloneFlag(nst specs.LinuxNamespaceType) uintptr { return 0 }

func nsPath(nst specs.LinuxNamespaceType) string { return "" }

func GetNS(nst specs.LinuxNamespaceType, s *specs.Spec) (specs.LinuxNamespace, bool) {
	if s.Linux == nil {
		return specs.LinuxNamespace{}, false
	}
	for _, ns := range s.Linux.Namespaces {
		if ns.Type == nst {
			return ns, true
		}
	}
	return specs.LinuxNamespace{}, false
}

func setNS(fd, nsType uintptr) error { return errNSUnsupported }

func ApplyNS(ns specs.LinuxNamespace) (func() error, error) {
	return nil, errNSUnsupported
}

func StartInNS(cmd *exec.Cmd, nss []specs.LinuxNamespace) error {
	if len(nss) == 0 {
		return cmd.Start()
	}
	return errNSUnsupported
}

func startInNS(cmd *exec.Cmd, nss []specs.LinuxNamespace) ([]func() error, error) {
	if len(nss) == 0 {
		return nil, cmd.Start()
	}
	return nil, errNSUnsupported
}

func SetUIDGIDMappings(cmd *exec.Cmd, s *specs.Spec) {
	// No-op: user namespaces do not exist on Hurd.
}

func HasCapabilities(cs ...capability.Cap) bool {
	// No capability system on Hurd; report none.
	return false
}

func SetgroupsAllowed() bool { return false }

func MaybeRunAsRoot() error {
	// No user namespaces / capabilities on Hurd; cannot re-exec
	// as root. Fail loudly (caller surfaces it).
	return errNSUnsupported
}

// UnmountNullNetNS is a no-op on Hurd (no mount namespaces).
func UnmountNullNetNS(sharedRootDir string) {}

// KnownNamespaces returns all namespace type names (spec surface;
// none are creatable on Hurd).
func KnownNamespaces() []string {
	return []string{
		string(specs.CgroupNamespace),
		string(specs.IPCNamespace),
		string(specs.MountNamespace),
		string(specs.NetworkNamespace),
		string(specs.PIDNamespace),
		string(specs.UserNamespace),
		string(specs.UTSNamespace),
	}
}
