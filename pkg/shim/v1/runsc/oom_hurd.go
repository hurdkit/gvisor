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

package runsc

import (
	"context"

	cgroupsv2 "github.com/containerd/cgroups/v3/cgroup2"
	"github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/pkg/shim"
)

// Hurd inert OOM pollers: no cgroup hierarchy exists, so
// neither the v2 inotify watcher nor the v1 epoll watcher
// can run. Both constructors return a poller that never
// reports OOM (callers' container-exit paths already
// tolerate "not killed").

type hurdOOMPoller struct{}

func (hurdOOMPoller) Close() error           { return nil }
func (hurdOOMPoller) add(string, any) error  { return nil }
func (hurdOOMPoller) run(context.Context)    {}
func (hurdOOMPoller) isOOM(string) oomStatus { return oomNotKilled }

func newOOMv2Poller(shim.Publisher) (oomPoller, error) { return hurdOOMPoller{}, nil }

func newOOMEpoller(events.Publisher) (oomPoller, error) { return hurdOOMPoller{}, nil }

// cgroupV2 mirrors the Linux bundle type for the shared
// service code; on Hurd it is never populated (Mode() is
// never Unified), but the type must exist.
type cgroupV2 struct {
	mgr       *cgroupsv2.Manager
	path      string
	podParent bool
}
