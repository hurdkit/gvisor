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

package stateipc

import (
	"gvisor.dev/gvisor/pkg/hostunix"
)

// sockDisconnected reports whether the urpc socket is truly
// disconnected after a watchdog wakeup. Hurd poll reports POLLIN
// for both data and peer-close, POLLHUP spuriously on live
// sockets, and the hostunix Poll wrapper masks socket EOF to
// data, so revents alone cannot distinguish close from traffic.
// A zero-length MSG_PEEK distinguishes them (verified in-guest:
// live data peeks without consuming, live idle fails EAGAIN,
// peer shutdown peeks EOF): n==0 with no error is EOF. The peek
// is safe here, unlike on lisafs sockets: the urpc stream is
// only read by the RPC client goroutine blocked waiting for a
// response, and at watchdog wakeup time no SCM_RIGHTS message
// is in flight for this connection (Open completed before the
// shutdown the watchdog detects; ongoing RPCs surface their own
// EOF errors). FIONREAD is checked first so buffered live data
// short-circuits without peeking: unread bytes prove the peer
// was alive when they were sent, and the real reader will
// surface EOF after draining them.
func (c *AsyncFileClient) sockDisconnected(ev hostunix.PollFd) bool {
	if ev.Revents&hostunix.POLLERR != 0 {
		return true
	}
	// Hurd poll may not report a graceful peer shutdown at all
	// (verified in-guest: Ppoll rounds return n=0/rev=0 forever
	// after Shutdown, while peek reports EOF), so this runs on
	// every watchdog round including timeout expiry, not only
	// on wakeup. Cost is one FIONREAD (and, when idle, one peek)
	// per 100ms round.
	if avail, err := hostunix.IoctlFionread(int(ev.Fd)); err == nil && avail > 0 {
		return false
	}
	var buf [1]byte
	n, _, err := hostunix.Recvfrom(int(ev.Fd), buf[:], hostunix.MSG_PEEK|hostunix.MSG_DONTWAIT)
	return err == nil && n == 0
}
