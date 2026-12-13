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

// Package fdnotifier for Hurd: same waiter.Queue API as the Linux
// epoll implementation, backed by a poll(2) loop. Hurd has no
// epoll (GOHURD E6), so readiness is level-triggered poll instead
// of edge-triggered epoll. waiter consumers re-check fd state
// after Notify, so level triggering is safe (may busy-spin if a
// waiter fails to drain, exactly as with a level-triggered epoll;
// fdnotifier_linux tests cover the contract). Modelled on the Go
// runtime's Hurd netpoller (netpoll_hurd.go). See
// stuff/runsc_plan.md §4.1 (pkg/fdnotifier).
package fdnotifier

/*
#define _GNU_SOURCE 1
#include <poll.h>
#include <errno.h>
static int fdnotifier_poll(struct pollfd *fds, nfds_t nfds, int timeout_ms, int *err_out) {
	int r = poll(fds, nfds, timeout_ms);
	if (r < 0) *err_out = errno;
	return r;
}
*/
import "C"

import (
	"fmt"
	"syscall"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

type fdInfo struct {
	queue *waiter.Queue
}

type notifier struct {
	pauseMu sync.Mutex
	mu      sync.Mutex
	// +checklocks:mu
	fdMap map[int32]*fdInfo
	// wakeups are re-polled every loop iteration; no separate wake fd
	// is needed because Add/Remove take mu and the loop holds a
	// snapshot rebuilt under mu each round (poll timeout bounds
	// the latency of observing membership changes to one round).
}

func (n *notifier) waitFD(_ int32, _ *fdInfo, _ waiter.EventMask) error { return nil }

func (n *notifier) addFD(fd int32, queue *waiter.Queue) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fdMap == nil {
		n.fdMap = make(map[int32]*fdInfo)
		go n.waitAndNotify()
	}
	if _, ok := n.fdMap[fd]; ok {
		panic(fmt.Sprintf("File descriptor %v added twice", fd))
	}
	n.fdMap[fd] = &fdInfo{queue: queue}
	return nil
}

func (n *notifier) updateFD(_ int32) error { return nil }

func (n *notifier) removeFD(fd int32) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.fdMap, fd)
}

func (n *notifier) hasFD(fd int32) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	_, ok := n.fdMap[fd]
	return ok
}

func (n *notifier) waitAndNotify() error {
	// Consecutive spurious-readiness rounds (poll returned
	// readiness no waiter wants, e.g. Hurd FIFO POLLOUT): back
	// off exponentially so an idle sandbox does not burn a
	// fixed ~100 poll rounds/s per fdnotifier indefinitely
	// (measured ~19 ticks/s per idle sandbox process plus
	// pflocal IPC load, boot111). Reset on any real notify.
	spuriousBackoffMs := 10
	for {
		// Snapshot membership under mu.
		n.mu.Lock()
		type ent struct {
			fd    int32
			mask  waiter.EventMask
			queue *waiter.Queue
		}
		ents := make([]ent, 0, len(n.fdMap))
		for fd, fi := range n.fdMap {
			ents = append(ents, ent{fd, fi.queue.Events(), fi.queue})
		}
		n.mu.Unlock()

		if len(ents) == 0 {
			// Sleep briefly to avoid a hot spin with no watchers.
			sleep10ms()
			continue
		}

		cfds := make([]C.struct_pollfd, len(ents))
		for i, e := range ents {
			cfds[i].fd = C.int(e.fd)
			// Always observe POLLERR/POLLHUP (see
			// NonBlockingPoll): Hurd poll does not report them
			// unless requested, but Linux poll always does.
			// Hurd poll also gates POLLERR behind a POLLIN or
			// POLLOUT request: a refused connect polled with
			// ERR|HUP only never reports, while including
			// POLLOUT surfaces POLLERR (verified in-guest).
			// Queue.Notify masks to each entry's mask, so the
			// extra interest bits cause no spurious wakeups.
			cfds[i].events = C.short(e.mask.ToLinux() | 0x1f) // POLLIN|POLLOUT|POLLERR|POLLHUP
		}
		var cerr C.int
		// Poll timeout bounds how quickly membership changes
		// (AddFD/RemoveFD) are observed. 100ms keeps that
		// latency imperceptible for stdio while cutting idle
		// wakeups 10x vs the previous 10ms: with no registration
		// changes an idle loop previously rebuilt its snapshot
		// and re-polled ~100 times/s forever (boot111).
		r := C.fdnotifier_poll(&cfds[0], C.nfds_t(len(cfds)), 100, &cerr)
		if r < 0 {
			if syscall.Errno(cerr) == syscall.EINTR {
				continue
			}
			return hostunix.Errno(syscall.Errno(int(cerr)))
		}
		if r == 0 {
			continue
		}
		n.pauseMu.Lock()
		notified := false
		for i, e := range ents {
			rev := uint32(cfds[i].revents)
			if rev != 0 {
				// Gate strictly by the queue's registered
				// interest: the expanded 0x1f interest above
				// makes Hurd poll report POLLOUT instantly and
				// perpetually on an empty FIFO read end
				// (verified in-guest: 127k iterations/s with a
				// 10ms timeout, vs POLLIN-only blocking
				// correctly), and POLLHUP spuriously on live
				// sockets. Without this gate the loop below
				// hot-spins Notify/Goyield on that spurious
				// readiness, burning a core for as long as any
				// such fd is registered. ERR/HUP are not added
				// unconditionally: waiters that need them
				// (e.g. blocking connect) register them in
				// their mask, and Queue.Notify masks to entry
				// masks regardless.
				masked := waiter.EventMaskFromLinux(rev) & e.mask
				if masked == 0 {
					continue
				}
				// Still registered with same queue?
				n.mu.Lock()
				cur, ok := n.fdMap[e.fd]
				same := ok && cur.queue == e.queue
				n.mu.Unlock()
				if same {
					e.queue.Notify(masked)
					notified = true
				}
			}
		}
		n.pauseMu.Unlock()
		if notified {
			spuriousBackoffMs = 10
			sync.Goyield()
		} else {
			// Poll reported readiness that no waiter wants (the
			// spurious POLLOUT case above): poll will return
			// instantly again, so back off instead of
			// hot-spinning. Exponential to a 100ms cap: real
			// events still wake via the next poll within one
			// backoff interval, and a permanently spurious fd
			// costs ~10 rounds/s instead of ~100.
			sleepMs(spuriousBackoffMs)
			if spuriousBackoffMs < 100 {
				spuriousBackoffMs *= 2
			}
		}
	}
}

var _ = unsafe.Pointer(nil)

var shared notifier

// AddFD adds an FD to the list of observed FDs.
//
// +checklocksexclude:queue.mu
func AddFD(fd int32, queue *waiter.Queue) error { return shared.addFD(fd, queue) }

// UpdateFD updates the set of events the fd needs to be notified on.
func UpdateFD(fd int32) error { return shared.updateFD(fd) }

// RemoveFD removes an FD from the list of observed FDs.
func RemoveFD(fd int32) { shared.removeFD(fd) }

// HasFD returns true if the FD is in the list of observed FDs.
func HasFD(fd int32) bool { return shared.hasFD(fd) }

// Pause suspends notifications until Resume is called.
func Pause() { shared.pauseMu.Lock() }

// Resume ends the effect of a previous call to Pause.
func Resume() { shared.pauseMu.Unlock() }

func sleep10ms() { sleepMs(10) }

// sleepMs sleeps via an empty-set poll timeout: no exported
// Nanosleep exists in the Hurd Go stdlib. The set must be empty
// (nfds=0): Hurd poll with only fd=-1 entries returns instantly
// instead of sleeping (verified in-guest: poll(fd=-1,100ms)
// returns in <1ms while poll(NULL,0,100ms) sleeps the full
// interval), which previously turned the spurious-readiness
// backoff into a hot spin.
func sleepMs(ms int) {
	var cerr C.int
	C.fdnotifier_poll(nil, 0, C.int(ms), &cerr)
}

// NonBlockingPoll polls fd in non-blocking fashion (timeout 0).
// Hurd twin of poll_unsafe.go's ppoll version; uses the same
// cgo poll helper as waitAndNotify.
func NonBlockingPoll(fd int32, mask waiter.EventMask) waiter.EventMask {
	var one C.struct_pollfd
	one.fd = C.int(fd)
	// Linux poll reports POLLERR/POLLHUP regardless of the
	// requested events, and ppoll returns them in revents even
	// when the caller asked only for writability. Hurd poll
	// only reports error/hup bits that were requested, and
	// only surfaces POLLERR when POLLIN or POLLOUT is also
	// requested (verified in-guest: ERR|HUP alone never
	// reports a refused connect, ERR|HUP|OUT does). Expand
	// the interest set accordingly: a refused non-blocking
	// connect completes with POLLERR and no POLLOUT, and
	// waiters that asked only for POLLOUT (or only for
	// POLLERR) must still observe completion. Callers gate
	// on the returned mask intersection, so extra interest
	// bits do not cause spurious readiness.
	one.events = C.short(mask.ToLinux() | 0x1f) // POLLIN|POLLOUT|POLLERR|POLLHUP
	var cerr C.int
	n := C.fdnotifier_poll(&one, 1, 0, &cerr)
	if n < 0 {
		// Conservative: say ready (matches Linux behaviour on error).
		return mask
	}
	if n == 0 {
		return 0
	}
	// Expanded interest bits (POLLIN|POLLOUT) must not leak
	// into the result: an empty pipe is writable, and a
	// POLLIN-only caller would otherwise see spurious
	// readiness. Linux ppoll revents can still contain
	// ERR/HUP/NVAL beyond the request, so keep those.
	got := waiter.EventMaskFromLinux(uint32(one.revents))
	return got & (mask | waiter.EventErr | waiter.EventHUp)
}
