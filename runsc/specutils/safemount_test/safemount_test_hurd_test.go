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

package safemount_test

import "testing"

// TestSafeMount is unreachable on Hurd: mount namespaces and
// mount(2) have no Hurd substrate (hostunix.Mount/Unmount are
// ENOSYS stubs), and Hurd SysProcAttr has no clone/mapping fields
// to create the privileged runner child with.
func TestSafeMount(t *testing.T) {
	t.Skip("SafeMount requires mount namespaces, unavailable on GNU/Hurd")
}
