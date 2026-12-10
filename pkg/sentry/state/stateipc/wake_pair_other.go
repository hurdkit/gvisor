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

package stateipc

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/flipcall"
)

// wakePairFDCount is zero off Hurd: Linux flipcall uses real
// futexes and Open responses carry no wake FDs.
const wakePairFDCount = 0

// newWakePair is unused off Hurd (Linux needs no wake pair).
func newWakePair() (int, int, error) {
	return -1, -1, fmt.Errorf("wake pairs are Hurd-only")
}

// installWakePair is a no-op off Hurd; it always reports success
// so the shared call sites need no build-tagged branch.
func installWakePair(ep *flipcall.Endpoint, fd int, otherFDs ...int) bool { return true }
