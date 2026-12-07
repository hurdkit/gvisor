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

package hostunix

import "sync"

// errnoLinuxNumbers maps host errno values to Linux errno numbers
// for hosts whose errno numbering differs from Linux (GNU/Hurd
// uses Mach error codes, e.g. EPIPE is 0x40000020 rather than 32,
// and BSD-numbered values such as EAGAIN=35 rather than the Linux
// 11). Entries are registered by pkg/syserr, which owns the
// authoritative host-to-Linux translation table, at init time.
//
// Code that converts between guest-facing (Linux) errno numbers
// and host errno values must go through this registry instead of
// assuming the two numberings coincide, which they only do on
// Linux hosts.
var (
	errnoLinuxNumbersMu sync.RWMutex
	errnoLinuxNumbers   = make(map[Errno]Errno)
)

// RegisterErrnoLinuxNumber records that host errno value host
// corresponds to Linux errno number linux. It must only be called
// during init, before any conversion takes place.
func RegisterErrnoLinuxNumber(host, linux Errno) {
	errnoLinuxNumbersMu.Lock()
	defer errnoLinuxNumbersMu.Unlock()
	if prev, ok := errnoLinuxNumbers[host]; ok && prev != linux {
		panic("hostunix: conflicting errno translations registered")
	}
	errnoLinuxNumbers[host] = linux
}

// ErrnoToLinuxNumber converts a host errno value to the Linux
// errno number with the same meaning. It returns false if no
// translation is registered for err; on hosts where host and
// Linux numbering coincide, registered translations are the
// identity and callers may treat false as identity.
func ErrnoToLinuxNumber(err Errno) (Errno, bool) {
	errnoLinuxNumbersMu.RLock()
	defer errnoLinuxNumbersMu.RUnlock()
	linux, ok := errnoLinuxNumbers[err]
	return linux, ok
}
