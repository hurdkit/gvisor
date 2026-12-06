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
			cfds[i].events = C.short(e.mask.ToLinux())
		}
		var cerr C.int
		// Short timeout so membership changes are picked up promptly.
		r := C.fdnotifier_poll(&cfds[0], C.nfds_t(len(cfds)), 10, &cerr)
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
				// Still registered with same queue?
				n.mu.Lock()
				cur, ok := n.fdMap[e.fd]
				same := ok && cur.queue == e.queue
				n.mu.Unlock()
				if same {
					e.queue.Notify(waiter.EventMaskFromLinux(rev))
					notified = true
				}
			}
		}
		n.pauseMu.Unlock()
		if notified {
			sync.Goyield()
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

func sleep10ms() {
	// No exported Nanosleep on Hurd stdlib; poll with timeout 0 on
	// an empty set acts as a sleep. Use poll(-1 fd) via C helper path:
	// simplest portable sleep is runtime-aware busy wait avoided by
	// a zero-fd poll with timeout.
	var one C.struct_pollfd
	one.fd = -1
	var cerr C.int
	C.fdnotifier_poll(&one, 1, 10, &cerr)
}

// NonBlockingPoll polls fd in non-blocking fashion (timeout 0).
// Hurd twin of poll_unsafe.go's ppoll version; uses the same
// cgo poll helper as waitAndNotify.
func NonBlockingPoll(fd int32, mask waiter.EventMask) waiter.EventMask {
	var one C.struct_pollfd
	one.fd = C.int(fd)
	one.events = C.short(mask.ToLinux())
	var cerr C.int
	n := C.fdnotifier_poll(&one, 1, 0, &cerr)
	if n < 0 {
		// Conservative: say ready (matches Linux behaviour on error).
		return mask
	}
	if n == 0 {
		return 0
	}
	return waiter.EventMaskFromLinux(uint32(one.revents))
}
