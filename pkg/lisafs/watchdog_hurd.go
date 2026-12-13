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

package lisafs

import (
	"time"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// sockClosed reports whether the main socket is truly closed
// after a watchdog wakeup. Once Close() has begun (closing
// flag set) any wakeup ends the watchdog: the socket was shut
// down by us, and Hurd poll may report nothing distinguishable
// (no POLLERR), so waiting for an error bit would hang Close
// forever (observed in-guest: task goroutine parked in
// Client.Close's watchdogWg.Wait during sandbox teardown).
// Hurd poll cannot distinguish the
// cases: it reports POLLIN for both data and peer-close, and
// POLLHUP spuriously on live sockets under load (verified
// in-guest: revents=0x10 during healthy setupFS traffic);
// MSG_PEEK destroys pending SCM_RIGHTS; and a consuming recv
// probe would steal a protocol byte (and its FDs) from
// whichever reader the scheduler runs next, corrupting the
// stream. There is no safe out-of-band close test, so trust
// only hard errors: POLLERR means broken. Routine wakeups are
// live traffic; genuine peer-close surfaces as EOF in the
// regular readers, which fail their RPCs and drive client
// teardown without the watchdog's help. The watchdog then
// only fires on ERR or on poll failure, exactly as on Linux
// for HUP.
func (c *Client) sockClosed(ev hostunix.PollFd) bool {
	if c.closing.Load() {
		return true
	}
	return ev.Revents&hostunix.POLLERR != 0
}

// watchdogLiveSleep paces watchdog re-polling after a live-traffic
// wakeup. Hurd poll reports POLLHUP on live lisafs sockets, and
// hostunix.Poll always passes HUP through its mask, so Ppoll
// returns instantly on every round; without a pause the watchdog
// re-polls at syscall rate for the sandbox lifetime (measured
// boot112: one watchdog goroutine per gofer mount, ~0.1 core per
// idle sandbox plus pflocal IPC). The hostunix masked-wakeup
// backoff does not apply here because the spurious HUP makes the
// wakeup "ready", not masked. Genuine close still surfaces via
// POLLERR or reader EOF within one interval.
func (c *Client) watchdogLiveSleep() {
	time.Sleep(100 * time.Millisecond)
}
