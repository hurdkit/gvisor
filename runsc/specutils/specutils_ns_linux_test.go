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

package specutils

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// runInUserNetNS re-executes the test binary in a new user+network
// namespace and reports whether the parent should return. It returns
// false (without failing) when namespaces are unavailable so the
// caller skips via the Hurd guard or proceeds as root.
func runInUserNetNS(t *testing.T) bool {
	t.Helper()
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestApplyNSRestoresThreadNamespace$", "-test.v")
	for _, env := range os.Environ() {
		if strings.HasPrefix(env, "TEST_PREMATURE_EXIT_FILE=") ||
			strings.HasPrefix(env, "XML_OUTPUT_FILE=") ||
			strings.HasPrefix(env, "GUNIT_OUTPUT=") {
			continue
		}
		cmd.Env = append(cmd.Env, env)
	}
	cmd.SysProcAttr = &hostunix.SysProcAttr{
		Cloneflags: hostunix.CLONE_NEWUSER | hostunix.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, hostunix.EPERM) || errors.Is(err, hostunix.EACCES) || errors.Is(err, hostunix.ENOSYS) {
			t.Skipf("user namespace unsupported: %v", err)
		}
		t.Fatalf("subtest in userns failed (%v):\n%s", err, out)
	}
	return true
}
