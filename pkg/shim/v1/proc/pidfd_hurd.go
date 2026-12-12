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

//go:build hurd

package proc

import (
	"context"

	"golang.org/x/sys/unix"
)

// Hurd has no pidfd and no /proc/<pid>/exe to verify the
// sandbox identity against. Pinning is a no-op (fd stays
// -1), which makes timed-out termination fail closed
// exactly as a Linux pin failure does; the outer kill
// path by pid remains responsible. sandboxExited is
// unreachable with fd -1 (guarded by callers).

func (p *Init) pinSandboxPidfd(ctx context.Context) {}

func (p *Init) sandboxExecutableMatches() bool { return false }

func (p *Init) sandboxExited() bool { return false }

func (p *Init) sendSandboxKill() error {
	return unix.Kill(p.pid, unix.SIGKILL)
}
