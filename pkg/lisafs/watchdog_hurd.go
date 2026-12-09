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
// after a watchdog wakeup. Hurd poll reports POLLIN for both
// data and peer-close and never reports HUP, and MSG_PEEK
// destroys pending SCM_RIGHTS, so poll alone cannot tell live
// traffic from close. Confirm with a real nonblocking recv
// under sockMu (which serializes all socket reads): EOF or a
// hard error means closed; EAGAIN means live with nothing
// queued. If data arrives, stash the byte and any FDs in the
// sockComm pushback so the next readFrom replays them first;
// the probe is then transparent to the protocol.
func (c *Client) sockClosed(ev hostunix.PollFd) bool {
	if ev.Revents&hostunix.POLLERR != 0 {
		return true
	}
	c.sockMu.Lock()
	defer c.sockMu.Unlock()
	s := c.sockComm
	fd := s.FD()
	if fd < 0 {
		return true
	}
	// Already-buffered probe data proves liveness without
	// touching the socket.
	if len(s.pushback) > 0 {
		return false
	}
	ctrl := make([]byte, hostunix.CmsgSpace(64*4))
	r := s.sock.Reader(false)
	r.ControlMessage = ctrl
	r.EnableFDs(64)
	var buf [1]byte
	n, err := r.ReadVec([][]byte{buf[:]})
	if err != nil {
		if en, ok := err.(hostunix.Errno); ok && (en == hostunix.EAGAIN || en == hostunix.EWOULDBLOCK) {
			return false
		}
		// EOF and hard errors both mean the transport is gone.
		return true
	}
	if n == 0 {
		return true
	}
	fds, ferr := r.ExtractFDs()
	if ferr != nil {
		// Keep the byte; FDs (if any) were consumed by the
		// failed parse, but a parse failure here means the
		// stream is unusable anyway. Treat as live so normal
		// error paths report it.
		s.pushback = append(s.pushback, buf[:n]...)
		return false
	}
	s.pushback = append(s.pushback, buf[:n]...)
	s.pushFDs = append(s.pushFDs, fds...)
	return false
}
