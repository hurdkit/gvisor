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

package time

import (
	"gvisor.dev/gvisor/pkg/hostunix"
)

// vdsoClockGettime on Hurd: no VDSO; plain libc clock_gettime
// via hostunix. Returns 0 on success or negative errno
// (Linux vdso contract; invalid ids fail like Linux).
func vdsoClockGettime(clockid ClockID, ts *hostunix.Timespec) int {
	if err := hostunix.ClockGettime(int(clockid), ts); err != nil {
		if e, ok := err.(hostunix.Errno); ok {
			// Host errno values are Mach codes on Hurd; the
			// vDSO contract requires the Linux errno number.
			if linux, tok := hostunix.ErrnoToLinuxNumber(e); tok {
				return -int(linux)
			}
			return -int(e)
		}
		return -linuxEINVAL
	}
	return 0
}

// linuxEINVAL is the Linux EINVAL number (22), for the vDSO
// error contract. hostunix.EINVAL is Mach-coded on Hurd.
const linuxEINVAL = 22
