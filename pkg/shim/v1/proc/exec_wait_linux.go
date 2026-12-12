// Copyright 2018 The containerd Authors.
// Copyright 2018 The gVisor Authors.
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
	runc "github.com/containerd/go-runc"
)

// watchExit forwards the exec process's reaper exit event
// to ExitCh. The shim runs as a child subreaper on Linux,
// so the exec'd process is reparented to the shim and the
// reaper observes its exit.
func (e *execProcess) watchExit(eventCh chan runc.Exit) {
	defer e.parent.Monitor.Unsubscribe(eventCh)
	for event := range eventCh {
		if event.Pid == e.pid {
			ExitCh <- Exit{
				Timestamp: event.Timestamp,
				ID:        e.id,
				Status:    event.Status,
			}
			break
		}
	}
}
