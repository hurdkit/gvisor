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

// Package stopfd for Hurd: pipe-backed stop signal (no eventfd).
// EFD is the pollable read end; Stop writes one byte to WFD.
package stopfd

import (
	"context"
	"fmt"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// StopFD signals dispatcher stop via a nonblocking pipe.
//
// +stateify savable
type StopFD struct {
	// EFD is the pollable read end, or -1 once closed. Not saved.
	EFD int `state:"nosave"`
	// WFD is the write end. Not saved (same rationale as EFD).
	WFD int `state:"nosave"`
}

func (sf *StopFD) afterLoad(context.Context) {
	sf.EFD = -1
	sf.WFD = -1
}

// New returns a new, initialized StopFD.
func New() (StopFD, error) {
	var fds [2]int
	if err := hostunix.Pipe2(fds[:], hostunix.O_NONBLOCK|hostunix.O_CLOEXEC); err != nil {
		return StopFD{EFD: -1, WFD: -1}, fmt.Errorf("failed to create stop pipe: %w", err)
	}
	return StopFD{EFD: fds[0], WFD: fds[1]}, nil
}

// Stop writes to the pipe and notifies the dispatcher. Nonblocking.
func (sf *StopFD) Stop() {
	if sf.EFD < 0 {
		return
	}
	increment := []byte{1}
	if n, err := hostunix.Write(sf.WFD, increment); n != len(increment) || err != nil {
		panic(fmt.Sprintf("write(WFD) = (%d, %s), want (%d, nil)", n, err, len(increment)))
	}
}

// Close releases the pipe. Idempotent.
func (sf *StopFD) Close() {
	if sf.EFD < 0 {
		return
	}
	hostunix.Close(sf.EFD)
	if sf.WFD >= 0 {
		hostunix.Close(sf.WFD)
	}
	sf.EFD = -1
	sf.WFD = -1
}
