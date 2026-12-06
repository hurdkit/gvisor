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

package tun

import (
	"errors"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// Open is unsupported on Hurd: there is no /dev/net/tun and no
// tun-like translator was found (spike U6). Returns ENXIO
// (0x40000000|6-class on Hurd). The rest of this package
// (Device over an already-open fd) is OS-agnostic.
func Open(name string) (int, error) {
	return -1, errors.New("tun: no /dev/net/tun on Hurd")
}

// OpenTAP is unsupported on Hurd (see Open).
func OpenTAP(name string) (int, error) {
	return -1, errors.New("tap: no /dev/net/tun on Hurd")
}

var _ = hostunix.ENXIO
