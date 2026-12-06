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

// Package xdp on Hurd: stub. AF_XDP/eBPF have no Hurd substrate.
package xdp

import (
	"errors"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Options mirrors endpoint.go.
type Options struct {
	FD                int
	ClosedFunc        func(tcpip.Error)
	Address           tcpip.LinkAddress
	SaveRestore       bool
	TXChecksumOffload bool
	RXChecksumOffload bool
	InterfaceIndex    int
	Bind              bool
	GRO               bool
	QueueID           uint32
}

// New always fails on Hurd.
func New(opts *Options) (stack.LinkEndpoint, error) {
	return nil, errors.New("XDP link endpoint not supported on Hurd (no AF_XDP/eBPF)")
}
