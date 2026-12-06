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

package boot

import "strings"

// isSeccompUnsupported reports true on Hurd: the seccomp substrate
// does not exist, so SetFilter always fails with the unsupported
// error from pkg/seccomp. Matching on the message avoids exporting
// that sentinel across packages.
func isSeccompUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), "seccomp: not supported on Hurd")
}
