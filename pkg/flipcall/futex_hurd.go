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

package flipcall

import (
	"fmt"
	"runtime"

	"gvisor.dev/gvisor/pkg/abi/linux"
)

// futex* on Hurd: no FUTEX_WAIT/WAKE substrate (E12), and the peer
// may be in another process, so a process-local condvar cannot
// work. Emulate with bounded spinning on the shared connState word
// plus Gosched/yield: correct (state is the source of truth, the
// loop re-checks it exactly like futexWaitUntilActive), slower
// under contention. See stuff/runsc_plan.md §4.1 (pkg/flipcall).

func (ep *Endpoint) futexSetPeerActive() error {
	if ep.connState().CompareAndSwap(ep.activeState, ep.inactiveState) {
		return nil
	}
	switch cs := ep.connState().Load(); cs {
	case csShutdown:
		return ShutdownError{}
	default:
		return fmt.Errorf("unexpected connection state before FUTEX_WAKE: %v", cs)
	}
}

func (ep *Endpoint) futexWakePeer() error {
	if err := ep.futexWakeConnState(1); err != nil {
		return fmt.Errorf("failed to FUTEX_WAKE peer Endpoint: %v", err)
	}
	return nil
}

func (ep *Endpoint) futexWaitUntilActive() error {
	for {
		switch cs := ep.connState().Load(); cs {
		case ep.activeState:
			return nil
		case ep.inactiveState:
			if ep.isShutdownLocally() {
				return ShutdownError{}
			}
			if err := ep.futexWaitConnState(ep.inactiveState); err != nil {
				return fmt.Errorf("failed to FUTEX_WAIT for peer Endpoint: %v", err)
			}
			continue
		case csShutdown:
			return ShutdownError{}
		default:
			return fmt.Errorf("unexpected connection state before FUTEX_WAIT: %v", cs)
		}
	}
}

func (ep *Endpoint) futexWakeConnState(_ int32) error {
	// Wake is implicit: the peer spins on connState. Nothing to do.
	_ = linux.FUTEX_WAKE
	return nil
}

func (ep *Endpoint) futexWaitConnState(curState uint32) error {
	// Spin until the state leaves curState (peer flipped it), or
	// shutdown. A few initial spins cover the tight flip race
	// without a yield; after that yield every iteration so an
	// in-process peer can run promptly (single-CPU guests
	// starve otherwise — verified in-guest).
	for i := 0; ; i++ {
		if ep.connState().Load() != curState || ep.isShutdownLocally() {
			return nil
		}
		if i >= 8 {
			runtime.Gosched()
		}
	}
}

func yieldThread() {
	// No sched_yield trap export on Hurd; Gosched is the yield.
	runtime.Gosched()
}
