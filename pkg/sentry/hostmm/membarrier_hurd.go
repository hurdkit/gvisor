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

package hostmm

import "errors"

// HostMemBarrier on Hurd: no membarrier syscall. Probes report
// unsupported; callers already handle absence (platform falls
// back to non-barrier synchronisation). See plan §4.2.
type HostMemBarrier struct {
	global           bool
	privateExpedited bool
}

func (h HostMemBarrier) HaveGlobalMemoryBarrier() bool  { return h.global }
func (h HostMemBarrier) HaveProcessMemoryBarrier() bool { return h.privateExpedited }

func (h HostMemBarrier) GlobalMemoryBarrier() error {
	return errors.New("membarrier not supported on Hurd")
}

func (h HostMemBarrier) ProcessMemoryBarrier() error {
	return errors.New("membarrier not supported on Hurd")
}

// Probe returns an unsupported barrier channel (closed with zero value).
func Probe(probePrivateExpedited bool) <-chan HostMemBarrier {
	ch := make(chan HostMemBarrier, 1)
	ch <- HostMemBarrier{}
	close(ch)
	return ch
}
