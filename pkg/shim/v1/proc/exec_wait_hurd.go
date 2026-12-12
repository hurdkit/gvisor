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
	"time"

	runc "github.com/containerd/go-runc"
	"github.com/containerd/log"
	"golang.org/x/sys/unix"
)

// execExitPollInterval bounds how quickly a Hurd exec exit
// is noticed. The exec'd process is not the shim's child
// on Hurd (no child subreaper), so the reaper never emits
// its exit; polling liveness is the only observation
// available, mirroring the kill(pid, 0) check in Status.
const execExitPollInterval = 100 * time.Millisecond

// watchExit polls the exec process's liveness and reports
// its exit on ExitCh. The exit status cannot be recovered
// without a waitable child (kill(pid, 0) carries no status),
// so 0 is reported; the transition out of the running state
// is what lifecycle gating (Delete) consumes.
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
		Status:    0,
	}
}
