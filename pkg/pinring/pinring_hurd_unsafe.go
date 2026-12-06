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

package pinring

import (
	"errors"
	"os"
)

// NewDisabledIOURing on Hurd: no io_uring. PinRing degrades to
// holding fds normally (see pinring.go Add/Finalize no-ring path:
// Exists() false when FD<3, Add no-ops). Returning an error here
// exercises the caller's fallback. See plan §4.2 (pkg/pinring).
func NewDisabledIOURing() (*os.File, error) {
	return nil, errors.New("io_uring pin ring not supported on Hurd")
}

func registerFiles(ring int, fds []int32) error {
	return errors.New("io_uring pin ring not supported on Hurd")
}
