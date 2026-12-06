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

package fsutil

import (
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/syserr"
)

// StatAt is a wrapper around fstatat(2) with AT_SYMLINK_NOFOLLOW.
func StatAt(dirFd int, name string) (hostunix.Stat_t, error) {
	var stat hostunix.Stat_t
	if err := hostunix.Fstatat(dirFd, name, &stat, hostunix.AT_SYMLINK_NOFOLLOW); err != nil {
		return hostunix.Stat_t{}, syserr.FromHost(hostunix.Errno(errnoOf(err))).ToError()
	}
	return stat, nil
}
