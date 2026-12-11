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

package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// ownNetNS is whether this process has a network namespace of its own.
// See `TestMain` and `runInOwnNetNS`.
var ownNetNS bool

// ownNetNSEnv is set when `runInOwnNetNS` has re-exec'd.
const ownNetNSEnv = "RUNSC_CMD_TEST_OWN_NETNS"

// runInOwnNetNS re-executes the test binary in a dedicated netns to avoid
// flakiness when starting subcontainers from the test process which may or
// may not inherit the calling thread's netns, depending on which host thread
// actually ends up doing the syscall.
func runInOwnNetNS() bool {
	if os.Getenv(ownNetNSEnv) == "1" {
		return true
	}
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
	cmd.SysProcAttr = &hostunix.SysProcAttr{
		Cloneflags: hostunix.CLONE_NEWNET,
		Pdeathsig:  hostunix.SIGKILL,
	}
	cmd.Env = append(os.Environ(), ownNetNSEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if code := exit.ExitCode(); code >= 0 {
			os.Exit(code)
		}
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot re-execute test in a new netns: %v\n", err)
		return false
	}
	os.Exit(0)
	panic("unreachable")
}
