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

package aio

import (
	"gvisor.dev/gvisor/pkg/hostunix"
)

// LinuxQueue on Hurd: Linux native AIO (io_setup/io_submit) has
// no Hurd substrate. NewLinuxQueue fails with ENOSYS; callers
// (stateio.FDWriter) already fall back to GoQueue on error.
// See stuff/runsc_plan.md §4.1 (pkg/aio).
type LinuxQueue struct{}

func NewLinuxQueue(cap int) (*LinuxQueue, error) {
	return nil, hostunix.ENOSYS
}

func (q *LinuxQueue) Destroy() {}

func (q *LinuxQueue) Cap() int { return 0 }

func (q *LinuxQueue) Add(r Request) { panic("aio.LinuxQueue.Add on Hurd") }

func (q *LinuxQueue) Wait(cs []Completion, minCompletions int) ([]Completion, error) {
	return cs, hostunix.ENOSYS
}
