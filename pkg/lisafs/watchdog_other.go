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

//go:build !hurd

package lisafs

import (
	"gvisor.dev/gvisor/pkg/hostunix"
)

// sockClosed trusts the poll wakeup: Linux poll/policy reliably
// distinguishes HUP/RDHUP from data, and the Hurd recv-probe
// would needlessly consume protocol bytes. Any wakeup the
// watchdog loop sees is a genuine close.
func (c *Client) sockClosed(ev hostunix.PollFd) bool {
	return true
}

// watchdogLiveSleep is a no-op off Hurd: Linux poll blocks until a
// real HUP/RDHUP, so the watchdog never re-polls live sockets.
func (c *Client) watchdogLiveSleep() {}
