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

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/sentry/inet"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
)

// Hurd twins for netlink.go: Hurd has no netlink RIB. All host
// interface enumeration/configuration fails loudly. Hostinet
// sockets themselves (socket.go over host fds) still work for
// already-imported fds; interface discovery does not.

var errNetlinkUnsupported = errors.New("netlink not supported on Hurd")

func getInterfaces() (map[int32]inet.Interface, error) {
	return nil, errNetlinkUnsupported
}

func getInterfaceAddrs() (map[int32][]inet.InterfaceAddr, error) {
	return nil, errNetlinkUnsupported
}

func getRoutes() ([]inet.Route, error) {
	return nil, errNetlinkUnsupported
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
