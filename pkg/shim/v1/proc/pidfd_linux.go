// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package proc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/containerd/log"
	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/shim/v1/runsccmd"
	"gvisor.dev/gvisor/runsc/gvisorbinaries"
)

func (p *Init) pinSandboxPidfd(ctx context.Context) {
	fd, err := unix.PidfdOpen(p.pid, 0)
	if err != nil {
		log.G(ctx).WithError(err).Warnf("Cannot pin sandbox process %d; timed-out sandbox termination will fail closed", p.pid)
		return
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.pid))
	args := strings.Split(string(cmdline), "\x00")
	matchingBundle := false
	for _, arg := range args {
		if bundle, ok := strings.CutPrefix(arg, "--bundle="); ok {
			expected, expectedErr := os.Stat(p.Bundle)
			actual, actualErr := os.Stat(bundle)
			matchingBundle = expectedErr == nil && actualErr == nil && os.SameFile(expected, actual)
			break
		}
	}
	matchingExe := p.sandboxExecutableMatches()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, pollErr := unix.Poll(poll, 0)
	if err != nil || pollErr != nil || n != 0 || filepath.Base(args[0]) != "runsc-sandbox" || !matchingBundle || !matchingExe {
		_ = unix.Close(fd)
		log.G(ctx).Warnf("Cannot verify sandbox process %d for container %q; timed-out sandbox termination will fail closed", p.pid, p.id)
		return
	}
	p.sandboxPidfdMu.Lock()
	p.sandboxPidfd = fd
	p.sandboxPidfdMu.Unlock()
}

func (p *Init) sandboxExited() bool {
	poll := []unix.PollFd{{Fd: int32(p.sandboxPidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(poll, 0)
	return err == nil && n != 0
}

func (p *Init) sendSandboxKill() error {
	return unix.PidfdSendSignal(p.sandboxPidfd, unix.SIGKILL, nil, 0)
}

func (p *Init) sandboxExecutableMatches() bool {
	command := p.runtime.Command
	if command == "" {
		command = runsccmd.DefaultCommand
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return false
	}
	actual, err := os.Stat(fmt.Sprintf("/proc/%d/exe", p.pid))
	if err != nil {
		return false
	}
	matches := func(path string) bool {
		expected, err := os.Stat(path)
		return err == nil && os.SameFile(expected, actual)
	}
	if matches(path) {
		return true
	}
	// runsc resolves sidecars relative to its actual executable, not argv[0].
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	dir, err := gvisorbinaries.DirForExecutable(path)
	return err == nil && (matches(filepath.Join(dir, gvisorbinaries.GvisorSentry.Name)) || matches(filepath.Join(dir, gvisorbinaries.GvisorSentryPluginStack.Name)))
}
