// Copyright 2021 The gVisor Authors.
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

package eventfd

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

func (ev Eventfd) mmioPtr() unsafe.Pointer {
	return unsafe.Pointer(ev.mmioAddr)
}

// nonBlockingWrite writes the given buffer to a file descriptor. It fails if
// partial data is written.
func nonBlockingWrite(fd int, buf []byte) (int, error) {
	n, err := hostunix.Write(fd, buf)
	if err != nil {
		return n, err
	}
	return n, nil
}
