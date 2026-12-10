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
	"gvisor.dev/gvisor/pkg/hostunix"
)

// futex* on Hurd: no FUTEX_WAIT/WAKE substrate (E12), and the peer
// may be in another process, so a process-local condvar cannot
// work. The shared connState word in the packet window remains the
// source of truth, exactly as with Linux futexes: a waiter blocks
// only after observing curState, and always re-checks the word
// after waking, so lost or spurious wakes are both safe.
//
// Blocking is provided by a cross-process wake pair installed with
// SetWakePair: one end of a duplex socketpair per Endpoint. Waking
// writes a single byte to the peer end (nonblocking; a full buffer
// means the peer is already awake or about to poll successfully,
// so EAGAIN is success). Waiting polls the local end in short
// slices, which bounds shutdown latency (a local shutdown is
// noticed via the shutdown flag re-check within one slice) and
// keeps the loop correct even if a wake byte is coalesced or
// dropped. Mach semaphores were considered and rejected: the Hurd
// guest headers expose no semaphore API at all (verified in-guest
// with gcc; mach/semaphore.h is absent), while socketpair wakeups
// were verified to block and deliver across threads. Polling the
// packet-window memfd itself does not work: regular files always
// poll readable (verified in-guest).
//
// When no wake pair is installed (unit tests, in-process peers),
// the wait falls back to Gosched spinning, which is correct
// in-process because the peer goroutine can be scheduled on a
// yield. Cross-process spin-only use on a single CPU starves the
// peer process; production lisafs channels always install a pair.

const (
	// futexSpinSlices bounds the tight/Gosched prefix before the
	// first poll: the common flipcall round trip completes within
	// it without entering the kernel, while a genuinely blocked
	// wait reaches poll (releasing the CPU to the peer process)
	// after at most a few hundred yields.
	futexSpinSlices = 256
	// futexPollSliceMs is the poll timeout per wait iteration. It
	// bounds the delay before a locally-initiated shutdown is
	// noticed even if its wake byte races the poll entry.
	futexPollSliceMs = 1
	// futexDrainMax bounds wake-byte draining per wakeup so a
	// flooding peer cannot pin the waiter in recv.
	futexDrainMax = 4096
	// futexWakeByte is the single wakeup byte. Package-level so the
	// write never allocates.
	futexWakeByte = 1
)

var futexWakeBuf = [1]byte{futexWakeByte}

// wakePairInit puts the wake pair into nonblocking mode so neither
// the wake write nor the drain read can block the caller.
func (ep *Endpoint) wakePairInit() {
	if ep.wakeR >= 0 && ep.wakeR != ep.wakeW {
		_ = hostunix.SetNonblock(ep.wakeR, true)
	}
	if ep.wakeW >= 0 {
		_ = hostunix.SetNonblock(ep.wakeW, true)
	}
}

// closeWakePair closes the wake pair owned by ep. wakeR and wakeW
// are usually the same FD (one duplex socket end); close once.
func (ep *Endpoint) closeWakePair() {
	if ep.wakeW >= 0 && ep.wakeW != ep.wakeR {
		_ = hostunix.Close(ep.wakeW)
	}
	if ep.wakeR >= 0 {
		_ = hostunix.Close(ep.wakeR)
	}
	ep.wakeR = -1
	ep.wakeW = -1
}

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

// futexWakeConnState wakes a waiter blocked in futexWaitConnState.
// With a wake pair this writes one byte toward the peer end. The
// same code serves local shutdown (ctrlShutdown): the byte goes to
// the peer (harmlessly queuing for it to drain), while the local
// waiter observes the shutdown flag within one poll slice. The
// numThreads argument is ignored: flipcall has a single waiter per
// Endpoint by protocol, and one byte is enough to wake its poll.
// Without a pair there is nothing to write; the waiter's Gosched
// loop observes connState.
func (ep *Endpoint) futexWakeConnState(_ int32) error {
	if ep.wakeW < 0 {
		return nil
	}
	// One byte suffices: the waiter drains and re-checks connState.
	// EAGAIN (buffer full) means a wakeup is already pending.
	// EPIPE means the peer end is gone, which is exactly the
	// shutdown case this wake serves; swallow it so teardown does
	// not fail spuriously (the waiter's poll sees ERR/NVAL).
	_, err := hostunix.Write(ep.wakeW, futexWakeBuf[:])
	if err != nil && err != hostunix.EAGAIN && err != hostunix.EWOULDBLOCK && err != hostunix.EPIPE {
		return err
	}
	return nil
}

func (ep *Endpoint) futexWaitConnState(curState uint32) error {
	// Tight spins cover the common case where the peer flips the
	// state almost immediately (same-process or fast cross-process
	// round trip) without a yield or a syscall.
	for i := 0; i < 8; i++ {
		if ep.connState().Load() != curState || ep.isShutdownLocally() {
			return nil
		}
	}
	// Yields let an in-process peer run and cover cross-process
	// peers on multi-CPU hosts. A cross-process peer on a
	// single-CPU guest cannot run during pure Gosched spinning in
	// this process, so after a bounded prefix we block in poll,
	// which releases the CPU entirely.
	for i := 8; i < futexSpinSlices; i++ {
		if ep.connState().Load() != curState || ep.isShutdownLocally() {
			return nil
		}
		runtime.Gosched()
	}
	if ep.wakeR < 0 {
		// No wake pair (tests): keep yielding. Correct in-process;
		// shutdown still breaks the loop via isShutdownLocally.
		for {
			if ep.connState().Load() != curState || ep.isShutdownLocally() {
				return nil
			}
			runtime.Gosched()
		}
	}
	// Block in short poll slices on the wake socket. Each slice
	// either times out (re-check state, covering racing wakes and
	// local shutdown) or reports readable (drain wake bytes, then
	// re-check). Only POLLERR/POLLNVAL are terminal: Hurd poll
	// synthesizes POLLHUP spuriously on live sockets under load
	// (see lisafs watchdog_hurd.go), so HUP alone must never kill
	// a healthy wait; a peer that truly vanishes without Shutdown
	// surfaces as ERR/NVAL or as EOF reads below. EOF (zero-length
	// read after draining) on a socket whose peer is gone also
	// reports ShutdownError when the state never flipped, but a
	// momentarily empty nonblocking read (EWOULDBLOCK) does not.
	// Transient poll errors (EINTR) retry; other errors fail with
	// ShutdownError: a broken wake fd leaves no correct way to
	// block, and surfacing failure beats deadlocking.
	var drain [64]byte
	var fds [1]hostunix.PollFd
	fds[0] = hostunix.PollFd{Fd: int32(ep.wakeR), Events: hostunix.POLLIN}
	for {
		if ep.connState().Load() != curState || ep.isShutdownLocally() {
			return nil
		}
		fds[0].Revents = 0
		n, err := hostunix.Poll(fds[:], futexPollSliceMs)
		if err != nil {
			if err == hostunix.EINTR {
				continue
			}
			return ShutdownError{}
		}
		if n <= 0 {
			continue
		}
		rev := fds[0].Revents
		if rev&(hostunix.POLLERR|hostunix.POLLNVAL) != 0 {
			if ep.connState().Load() != curState || ep.isShutdownLocally() {
				return nil
			}
			return ShutdownError{}
		}
		if rev&hostunix.POLLIN != 0 {
			sawEOF := false
			for drained := 0; drained < futexDrainMax; {
				m, rerr := hostunix.Read(ep.wakeR, drain[:])
				if m == 0 && rerr == nil {
					sawEOF = true
					break
				}
				if m <= 0 || rerr != nil {
					break
				}
				drained += m
			}
			if sawEOF && ep.connState().Load() == curState && !ep.isShutdownLocally() {
				return ShutdownError{}
			}
		}
	}
}

func yieldThread() {
	// No sched_yield trap export on Hurd; Gosched is the yield.
	// Local shutdown wakeups are delivered by futexWakeConnState
	// from ctrlShutdown itself before each yield, so nothing more
	// is needed here.
	runtime.Gosched()
}

var _ = linux.FUTEX_WAKE
