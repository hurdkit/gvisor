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

package runsc

import (
	cgroups "github.com/containerd/cgroups/v3"
	cgroup1 "github.com/containerd/cgroups/v3/cgroup1"
	cgroupsv2 "github.com/containerd/cgroups/v3/cgroup2"
)

// loadContainerCgroup resolves the sandbox's cgroup for OOM
// notification. The result is opaque to the caller and is
// handed to the OOM poller.
func loadContainerCgroup(bundle string, pid int) (any, error) {
	var cg any
	var err error
	if cgroups.Mode() == cgroups.Unified {
		var cgPath string
		cgPath, err = cgroupsv2.PidGroupPath(pid)
		if err == nil {
			var mgr *cgroupsv2.Manager
			mgr, err = cgroupsv2.Load(cgPath)
			if err == nil {
				cg = &cgroupV2{mgr: mgr, path: cgPath, podParent: hasPodCgroupParent(bundle, cgPath)}
			}
		}
	} else {
		cg, err = cgroup1.Load(cgroup1.PidPath(pid))
	}
	return cg, err
}
