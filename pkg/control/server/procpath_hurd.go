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

package server

import "path/filepath"

// procSelfFDPath on Hurd: no /proc/self/fd shortening. Join dir's
// path is unavailable (only dirFD known), so return the base name
// relative path — CreateSocket's length check below still applies
// and fails loudly for over-long names. See plan §4.2.
func procSelfFDPath(dirFD int, name string) string {
	_ = dirFD
	return filepath.Base(name)
}
