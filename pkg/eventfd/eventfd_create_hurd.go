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

package eventfd

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// createEventfd emulates eventfd(2) with a nonblocking pipe:
// fd is the read end (polled/read), wfd the write end. Read
// returns the oldest queued counter rather than the summed
// total; signal-only consumers (Notify/Wait) are unaffected.
// See stuff/runsc_plan.md §4.2 (pkg/eventfd).
func createEventfd() (Eventfd, error) {
	var fds [2]int
	if err := hostunix.Pipe2(fds[:], hostunix.O_NONBLOCK|hostunix.O_CLOEXEC); err != nil {
		return Eventfd{}, fmt.Errorf("failed to create eventfd pipe: %v", err)
	}
	return Eventfd{fd: fds[0], wfd: fds[1]}, nil
}

// canWrite reports whether Write is meaningful: Hurd pipe needs
// its write end; Wrap()ed read ends cannot be written to.
func (ev Eventfd) canWrite() bool { return ev.wfd != 0 }
