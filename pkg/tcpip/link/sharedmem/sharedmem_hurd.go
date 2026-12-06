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

// Package sharedmem on Hurd: stub. The Linux implementation maps
// shared rings over memfd+eventfd; on Hurd the memfd is a tmpfile
// and eventfd is a pipe, which could be wired up in Phase 2, but
// no Hurd consumer needs a sharedmem link endpoint yet (fdbased
// is stubbed, boot networking is stubbed). QueueConfig/Options
// surface is preserved so callers compile; New fails loudly.
package sharedmem

import (
	"errors"
	"fmt"

	"gvisor.dev/gvisor/pkg/eventfd"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// QueueConfig holds the fds describing one queue direction.
//
// +stateify savable
type QueueConfig struct {
	DataFD       int
	EventFD      eventfd.Eventfd
	TxPipeFD     int
	RxPipeFD     int
	SharedDataFD int
}

// FDs returns the QueueConfig fds as a slice (order matches QueueConfigFromFDs).
func (q *QueueConfig) FDs() []int {
	return []int{q.DataFD, q.EventFD.FD(), q.TxPipeFD, q.RxPipeFD, q.SharedDataFD}
}

// QueueConfigFromFDs constructs a QueueConfig from fds in FDs() order.
func QueueConfigFromFDs(fds []int) (QueueConfig, error) {
	if len(fds) != 5 {
		return QueueConfig{}, fmt.Errorf("insufficient number of fds: len(fds): %d, want: 5", len(fds))
	}
	return QueueConfig{
		DataFD:       fds[0],
		EventFD:      eventfd.Wrap(fds[1]),
		TxPipeFD:     fds[2],
		RxPipeFD:     fds[3],
		SharedDataFD: fds[4],
	}, nil
}

// Options specify the sharedmem endpoint configuration.
//
// +stateify savable
type Options struct {
	MTU                     uint32
	BufferSize              uint32
	LinkAddress             tcpip.LinkAddress
	TX                      QueueConfig
	RX                      QueueConfig
	PeerFD                  int
	OnClosed                func(err tcpip.Error)
	TXChecksumOffload       bool
	RXChecksumOffload       bool
	VirtioNetHeaderRequired bool
	GSOMaxSize              uint32
}

// New always fails on Hurd (see package comment).
func New(opts Options) (stack.LinkEndpoint, error) {
	return nil, errors.New("sharedmem link endpoint not supported on Hurd")
}
