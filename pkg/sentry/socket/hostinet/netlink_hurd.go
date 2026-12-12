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

package hostinet

import (
	"errors"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
)

// Hurd twins for netlink.go: Hurd has no netlink RIB, so route
// configuration/mutation fails loudly. Enumeration (interfaces
// and addresses) is implemented over libc getifaddrs instead:
// pfinet populates it with Hurd-layout sockaddrs (sin_len
// first byte, family second; verified in-guest). Hostinet
// sockets themselves (socket.go over host fds) work for
// already-imported fds regardless.

var errNetlinkUnsupported = errors.New("netlink not supported on Hurd")

// hurdFamily decodes a Hurd-layout sockaddr family byte
// (second byte) to the Linux guest family number, or -1 for
// families with no guest equivalent.
func hurdFamily(b []byte) int {
	if len(b) < 2 {
		return -1
	}
	switch int(b[1]) {
	case hostunix.AF_INET:
		return linux.AF_INET
	case hostunix.AF_INET6:
		return linux.AF_INET6
	default:
		return -1
	}
}

// prefixLenFromNetmask counts set bits in a netmask's address
// bytes (Hurd layout: family at [1], address at [4:8] for
// IPv4 and [8:24] for IPv6).
func prefixLenFromNetmask(family int, mask []byte) uint8 {
	var addr []byte
	switch family {
	case linux.AF_INET:
		if len(mask) >= 8 {
			addr = mask[4:8]
		}
	case linux.AF_INET6:
		if len(mask) >= 24 {
			addr = mask[8:24]
		}
	}
	var n uint8
	for _, c := range addr {
		for c != 0 {
			n++
			c &= c - 1
		}
	}
	return n
}

// sockaddrAddr extracts host-order address bytes from a
// Hurd-layout sockaddr (IPv4 [4:8], IPv6 [8:24]).
func sockaddrAddr(family int, b []byte) []byte {
	switch family {
	case linux.AF_INET:
		if len(b) >= 8 {
			out := make([]byte, 4)
			copy(out, b[4:8])
			return out
		}
	case linux.AF_INET6:
		if len(b) >= 24 {
			out := make([]byte, 16)
			copy(out, b[8:24])
			return out
		}
	}
	return nil
}

func getInterfaces() (map[int32]inet.Interface, error) {
	byName, _, err := hostunix.IfNameIndex()
	if err != nil {
		return nil, err
	}
	addrs, err := hostunix.Getifaddrs()
	if err != nil {
		return nil, err
	}
	idxByName := make(map[string]int32, len(byName))
	for idx, name := range byName {
		idxByName[name] = idx
	}
	ifs := make(map[int32]inet.Interface, len(byName))
	for idx, name := range byName {
		iface := inet.Interface{
			Name:       name,
			DeviceType: linux.ARPHRD_ETHER,
		}
		// MTU and hardware address have no getifaddrs
		// substrate; query them via the libc ioctls
		// (iioctl RPCs). Failure degrades to zero
		// MTU/no address rather than failing the
		// whole enumeration, matching the tolerant
		// Configure posture for hostnet.
		if info, ierr := hostunix.GetInterfaceInfo(name); ierr == nil {
			iface.MTU = info.MTU
			iface.Addr = info.HWAddr
		}
		ifs[idx] = iface
	}
	for _, ent := range addrs {
		idx, ok := idxByName[ent.Name]
		if !ok {
			continue
		}
		iface := ifs[idx]
		// Flags come from the first entry for the interface;
		// all entries for one interface share ifa_flags.
		iface.Flags |= translateFlags(ent.Flags)
		ifs[idx] = iface
	}
	// Loopback is ARPHRD_LOOPBACK.
	for idx, iface := range ifs {
		if iface.Name == "lo" {
			iface.DeviceType = linux.ARPHRD_LOOPBACK
			ifs[idx] = iface
		}
	}
	return ifs, nil
}

// translateFlags maps Hurd ifa_flags (IFF_* bits, largely
// BSD-compatible) to Linux IFF_* bits. Hurd glibc defines
// IFF_UP=1, IFF_BROADCAST=2, IFF_LOOPBACK=8, IFF_POINTOPOINT=16,
// IFF_RUNNING=64, IFF_NOARP=128, IFF_PROMISC=256, IFF_ALLMULTI
// and IFF_MULTICAST in the 0x1000 range (verified in-guest:
// lo=0x49, vnet0=0x1043). Linux values: UP=1, BROADCAST=2,
// LOOPBACK=8, POINTOPOINT=0x10, RUNNING=0x40, NOARP=0x80,
// PROMISC=0x100, ALLMULTI=0x200, MULTICAST=0x1000.
func translateFlags(hurd uint32) uint32 {
	const (
		hBcast = 0x2
		hLoop  = 0x8
		hPtPt  = 0x10
		hRun   = 0x40
		hNoARP = 0x80
		hProm  = 0x100
		hAllm  = 0x200
		hMcast = 0x1000
	)
	var out uint32
	// IFF_UP (1) coincides on both.
	out |= hurd & 1
	if hurd&hBcast != 0 {
		out |= linux.IFF_BROADCAST
	}
	if hurd&hLoop != 0 {
		out |= linux.IFF_LOOPBACK
	}
	if hurd&hPtPt != 0 {
		out |= linux.IFF_POINTOPOINT
	}
	if hurd&hRun != 0 {
		out |= linux.IFF_RUNNING
	}
	if hurd&hNoARP != 0 {
		out |= linux.IFF_NOARP
	}
	if hurd&hProm != 0 {
		out |= linux.IFF_PROMISC
	}
	if hurd&hAllm != 0 {
		out |= linux.IFF_ALLMULTI
	}
	if hurd&hMcast != 0 {
		out |= linux.IFF_MULTICAST
	}
	return out
}

func getInterfaceAddrs() (map[int32][]inet.InterfaceAddr, error) {
	byName, indexByName, err := hostunix.IfNameIndex()
	if err != nil {
		return nil, err
	}
	_ = byName
	addrs, err := hostunix.Getifaddrs()
	if err != nil {
		return nil, err
	}
	out := make(map[int32][]inet.InterfaceAddr)
	for _, ent := range addrs {
		idx, ok := indexByName[ent.Name]
		if !ok {
			continue
		}
		fam := hurdFamily(ent.Addr)
		if fam < 0 {
			continue
		}
		ia := inet.InterfaceAddr{
			Family:    uint8(fam),
			PrefixLen: prefixLenFromNetmask(fam, ent.Netmask),
			Addr:      sockaddrAddr(fam, ent.Addr),
		}
		if ia.Addr == nil {
			continue
		}
		out[idx] = append(out[idx], ia)
	}
	return out, nil
}

func getRoutes() ([]inet.Route, error) {
	// Synthesize routes: one connected route per interface
	// address (network address + prefixlen, scope link),
	// plus one default route per gateway from the pfinet
	// fs-options (--gateway=/--gateway6=, the only routing
	// substrate Hurd exposes; the pfinet getroutes RPC
	// carries no gateway). Host sockets still route via
	// pfinet regardless.
	_, indexByName, err := hostunix.IfNameIndex()
	if err != nil {
		return nil, err
	}
	addrs, err := hostunix.Getifaddrs()
	if err != nil {
		return nil, err
	}
	var routes []inet.Route
	for _, ent := range addrs {
		idx, ok := indexByName[ent.Name]
		if !ok {
			continue
		}
		fam := hurdFamily(ent.Addr)
		if fam < 0 {
			continue
		}
		dst := sockaddrAddr(fam, ent.Addr)
		if dst == nil {
			continue
		}
		plen := prefixLenFromNetmask(fam, ent.Netmask)
		// Mask host bits to get the network address.
		for i := range dst {
			bits := int(plen) - i*8
			switch {
			case bits >= 8:
			case bits <= 0:
				dst[i] = 0
			default:
				dst[i] &= byte(0xff << (8 - bits))
			}
		}
		routes = append(routes, inet.Route{
			Family:          uint8(fam),
			DstLen:          plen,
			Table:           linux.RT_TABLE_MAIN,
			Protocol:        linux.RTPROT_STATIC,
			Scope:           linux.RT_SCOPE_LINK,
			Type:            linux.RTN_UNICAST,
			DstAddr:         dst,
			OutputInterface: idx,
		})
	}
	gateways, err := hostunix.GetGateways()
	if err != nil {
		return nil, err
	}
	for _, gw := range gateways {
		idx, ok := indexByName[gw.Name]
		if !ok {
			continue
		}
		fam := linux.AF_INET
		if len(gw.Addr) == 16 {
			fam = linux.AF_INET6
		} else if len(gw.Addr) != 4 {
			continue
		}
		routes = append(routes, inet.Route{
			Family:          uint8(fam),
			DstLen:          0,
			Table:           linux.RT_TABLE_MAIN,
			Protocol:        linux.RTPROT_STATIC,
			Scope:           linux.RT_SCOPE_UNIVERSE,
			Type:            linux.RTN_UNICAST,
			DstAddr:         make([]byte, len(gw.Addr)),
			GatewayAddr:     gw.Addr,
			OutputInterface: idx,
		})
	}
	return routes, nil
}

func extractRoutes(routeMsgs []hostunix.NetlinkMessage) ([]inet.Route, error) {
	return nil, errNetlinkUnsupported
}

func doNetlinkRouteRequest(msgs []marshal.Marshallable) error {
	return errNetlinkUnsupported
}

func removeInterface(idx int32) error { return errNetlinkUnsupported }

func doNetlinkInterfaceRequest(typ, flags uint16, idx uint32, addr inet.InterfaceAddr) error {
	return errNetlinkUnsupported
}

func addInterfaceAddr(idx int32, addr inet.InterfaceAddr) error {
	return errNetlinkUnsupported
}

func removeInterfaceAddr(idx int32, addr inet.InterfaceAddr) error {
	return errNetlinkUnsupported
}

func doRouteRequest(typ uint16, msg *nlmsg.Message) error {
	return errNetlinkUnsupported
}
