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
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	runc "github.com/containerd/go-runc"
	"github.com/containerd/log"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// execExitPollInterval bounds how quickly a Hurd exec exit
// is noticed. The exec'd process is not the shim's child
// on Hurd (no child subreaper), so the reaper never emits
// its exit; polling liveness is the only observation
// available, mirroring the kill(pid, 0) check in Status.
const execExitPollInterval = 100 * time.Millisecond

// exitStatusPath is where the detached runsc exec child publishes
// its raw wait status (see runsc/cmd exec --exit-status-file). The
// detached parent derives it from the pid file (<exec-id>.pid), so
// the name here must match: <exec-id>.pid.exit in the exec work dir.
func (e *execProcess) exitStatusPath() string {
	return filepath.Join(e.path, fmt.Sprintf("%s.pid.exit", e.id))
}

// readExitStatus recovers the guest exit code published by the
// detached exec child. The child writes the file before exiting,
// so by the time liveness polling observes ESRCH the content is
// complete. A missing or malformed file (child killed before
// publishing) falls back to 0; lifecycle gating only needs the
// exit transition, the code is informational. Signaled processes
// report 128+signal, matching the reaper's exitStatus conversion.
func (e *execProcess) readExitStatus() int {
	path := e.exitStatusPath()
	defer os.Remove(path)
	b, err := os.ReadFile(path)
	if err != nil {
		log.L.WithError(err).Debugf("reading exec exit status for %s", e.id)
		return 0
	}
	// Best-effort retry: the child publishes before exit, but a
	// truncated read is possible if polling races the write flush.
	for i := 0; i < 5; i++ {
		v, perr := strconv.Atoi(strings.TrimSpace(string(b)))
		if perr == nil {
			ws := hostunix.WaitStatus(v)
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
		time.Sleep(20 * time.Millisecond)
		b, err = os.ReadFile(path)
		if err != nil {
			return 0
		}
	}
	log.L.Debugf("parsing exec exit status for %s: %q", e.id, string(b))
	return 0
}

// watchExit polls the exec process's liveness and reports
// its exit on ExitCh. The exec process is not the shim's child
// on Hurd, so wait4 is unavailable; the exit code is recovered
// from the status file the detached exec child publishes before
// exiting (see readExitStatus).
func (e *execProcess) watchExit(eventCh chan runc.Exit) {
	defer e.parent.Monitor.Unsubscribe(eventCh)
	// Drain the subscription so reaper notifications for
	// other children never stall retrying this subscriber.
	go func() {
		for range eventCh {
		}
	}()
	for {
		err := unix.Kill(e.pid, 0)
		if err == unix.ESRCH {
			break
		}
		if err != nil {
			log.L.WithError(err).Debugf("checking exec process %d liveness", e.pid)
		}
		time.Sleep(execExitPollInterval)
	}
	ExitCh <- Exit{
		Timestamp: time.Now(),
		ID:        e.id,
		Status:    e.readExitStatus(),
	}
}
