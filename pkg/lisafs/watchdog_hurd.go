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
	"gvisor.dev/gvisor/pkg/hostunix"
)

// sockClosed reports whether the main socket is truly closed
// after a watchdog wakeup. Hurd poll cannot distinguish the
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
	return ev.Revents&hostunix.POLLERR != 0
}
