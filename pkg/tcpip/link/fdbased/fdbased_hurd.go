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

// Package fdbased on Hurd: stub. The Linux implementation drives
// AF_PACKET sockets with TPacket rings; Hurd pfinet is IP-only
// (no AF_PACKET, spike-tested in-guest), so there is no fd-based
// L2 endpoint to offer. runsc/boot reference points (IsSocketFD
// etc.) return "not a socket/packet" so boot takes its non-packet
// paths; a Hurd-native IP fd endpoint is Phase-2 work (§4.1).
package fdbased

import (
	"errors"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Options mirrors the Linux options surface used by callers.
type Options struct {
	FDs                   []int
	MTU                   uint32
	EthernetHeader        bool
	ClosedFunc            func(tcpip.Error)
	Address               tcpip.LinkAddress
	SaveRestore           bool
	GSOMaxSize            uint32
	GVisorGSOEnabled      bool
	PacketDispatchMode    PacketDispatchMode
	TXChecksumOffload     bool
	RXChecksumOffload     bool
	MaxSyscallHeaderBytes int
	InterfaceIndex        int
	GRO                   bool
	ProcessorsPerChannel  int
	IsPacketSocket        []bool
	PreConfigured         bool
}

// PacketDispatchMode mirrors endpoint.go.
type PacketDispatchMode int

const (
	Readv PacketDispatchMode = iota
	RecvMMsg
	PacketMMap
)

func (p PacketDispatchMode) String() string {
	switch p {
	case Readv:
		return "Readv"
	case RecvMMsg:
		return "RecvMMsg"
	case PacketMMap:
		return "PacketMMap"
	default:
		return "Unknown"
	}
}

// New always fails on Hurd.
func New(opts *Options) (stack.LinkEndpoint, error) {
	return nil, errors.New("fdbased link endpoint not supported on Hurd (no AF_PACKET)")
}

// IsSocketFD reports whether the fd is a socket. Hurd: use
// getsockopt SO_TYPE via stdlib in boot helpers instead; here we
// conservatively say false so packet-specific setup is skipped.
func IsSocketFD(fd int) (bool, error) { return false, nil }

// IsPacketSocket reports whether the fd is a packet socket.
func IsPacketSocket(fd int, isSocket bool) (bool, error) { return false, nil }

// CreatePacketFanoutGroup is unsupported on Hurd.
func CreatePacketFanoutGroup(fd int) (int32, error) {
	return 0, errors.New("packet fanout not supported on Hurd")
}

// JoinPacketFanoutGroup is unsupported on Hurd.
func JoinPacketFanoutGroup(fd int, gid int32) error {
	return errors.New("packet fanout not supported on Hurd")
}

// MaxMsgsPerRecv mirrors the Linux dispatch batch size so seccomp
// filter config code referencing it still compiles (filters are
// stubbed on Hurd regardless).
const MaxMsgsPerRecv = 16

// InjectableEndpoint mirrors the Linux type surface for callers
// (muxed tests) that reference it. Hurd has no fd-based L2
// endpoint (no AF_PACKET), so construction always fails.
type InjectableEndpoint struct{}

// NewInjectable is unsupported on Hurd (no AF_PACKET).
func NewInjectable(fd int, mtu uint32, capabilities stack.LinkEndpointCapabilities) (*InjectableEndpoint, error) {
	return nil, errors.New("fdbased injectable endpoint not supported on Hurd (no AF_PACKET)")
}

// The methods below mirror the Linux InjectableEndpoint surface so
// the type satisfies stack.InjectableLinkEndpoint. Construction
// always fails on Hurd (see NewInjectable), so none can run.

func (e *InjectableEndpoint) MTU() uint32                           { return 0 }
func (e *InjectableEndpoint) SetMTU(mtu uint32)                     {}
func (e *InjectableEndpoint) MaxHeaderLength() uint16               { return 0 }
func (e *InjectableEndpoint) LinkAddress() tcpip.LinkAddress        { return "" }
func (e *InjectableEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {}
func (e *InjectableEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}
func (e *InjectableEndpoint) Attach(dispatcher stack.NetworkDispatcher) {}
func (e *InjectableEndpoint) IsAttached() bool                          { return false }
func (e *InjectableEndpoint) Wait()                                     {}
func (e *InjectableEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}
func (e *InjectableEndpoint) AddHeader(pkt *stack.PacketBuffer)        {}
func (e *InjectableEndpoint) ParseHeader(pkt *stack.PacketBuffer) bool { return false }
func (e *InjectableEndpoint) Close()                                   {}
func (e *InjectableEndpoint) SetOnCloseAction(f func())                {}
func (e *InjectableEndpoint) WritePackets(pl stack.PacketBufferList) (int, tcpip.Error) {
	return 0, &tcpip.ErrClosedForSend{}
}
func (e *InjectableEndpoint) InjectInbound(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
}
func (e *InjectableEndpoint) InjectOutbound(dest tcpip.Address, packet *buffer.View) tcpip.Error {
	return &tcpip.ErrClosedForSend{}
}
