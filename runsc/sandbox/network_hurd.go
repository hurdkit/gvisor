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

package sandbox

import (
	"errors"
	"gvisor.dev/gvisor/pkg/hostunix"
	"net"
	"os"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/urpc"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

// Hurd twins for network.go (tagged linux): host networking setup
// is netlink-based on Linux; Hurd has no netlink. All entry points
// fail loudly. Sandbox creation already fails earlier at the
// hurd-stub platform, so these are unreachable in Phase 1 but
// keep the package surface complete. See plan §4.2.

var errNetworkUnsupported = errors.New("host networking setup not supported on Hurd")

func (s *Sandbox) setupNetwork(conn *urpc.Client, pid int, spec *specs.Spec, conf *config.Config, disableIPv6 bool, isRestore bool) error {
	switch conf.Network {
	case config.NetworkNone:
		// Loopback-only sandbox networking needs no host netlink:
		// identical to the Linux path.
		return createDefaultLoopbackInterface(conf, conn, isRestore)
	case config.NetworkHost:
		// Nothing to do (host networking is the only stack).
		return nil
	default:
		return errNetworkUnsupported
	}
}

func hasFDBasedLink(args *sentryapi.CreateLinksAndRoutesArgs, name string) bool { return false }

func primaryInterface(args *sentryapi.CreateLinksAndRoutesArgs) (string, error) {
	return "", errNetworkUnsupported
}

func setUDSBufSizes(fd int) {}

func dialExternalUDS(path string) (*os.File, error) {
	fd, err := hostunix.Socket(hostunix.AF_UNIX, hostunix.SOCK_SEQPACKET|hostunix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := hostunix.Connect(fd, &hostunix.SockaddrUnix{Name: path}); err != nil {
		hostunix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func configureProxyLink(link *sentryapi.FDBasedLink) {}

func createDefaultLoopbackInterface(conf *config.Config, conn *urpc.Client, isRestore bool) error {
	link := sentryapi.DefaultLoopbackLink
	link.GVisorGRO = conf.GVisorGRO
	if err := conn.Call(sentryapi.ContMgrSetNetworkArgs, &sentryapi.CreateLinksAndRoutesArgs{
		LoopbackLinks: []sentryapi.LoopbackLink{link},
		IsRestore:     isRestore,
		LogPackets:    conf.LogPackets,
	}, nil); err != nil {
		return err
	}
	return nil
}

func joinNetNS(nsPath string) (func(), error) { return nil, errNetworkUnsupported }

func isRootNetNS() (bool, error) { return false, errNetworkUnsupported }

func addrBitLength(ip net.IP) int {
	if ip.To4() != nil {
		return 8 * net.IPv4len
	}
	return 8 * net.IPv6len
}

func rdmaNetdevs() (map[string]bool, error) { return nil, nil }

func removeLinkAddresses(linkName string, addresses []sentryapi.IPWithPrefix) error {
	return errNetworkUnsupported
}

func collectLinksAndRoutes(conf *config.Config, disableIPv6, excludeRDMADevices bool) (sentryapi.CreateLinksAndRoutesArgs, error) {
	return sentryapi.CreateLinksAndRoutesArgs{}, errNetworkUnsupported
}

func createInterfacesAndRoutesFromNS(conn *urpc.Client, nsPath string, conf *config.Config, disableIPv6, excludeRDMADevices, isRestore bool, udsFile *os.File) (int, error) {
	return 0, errNetworkUnsupported
}

func (s *Sandbox) startProxy(conf *config.Config, spec *specs.Spec, udsHost *os.File, pid int, mtu int) error {
	return errNetworkUnsupported
}

func initPluginStack(conn *urpc.Client, pid int, conf *config.Config) error {
	return errNetworkUnsupported
}

func isAddressOnInterface(ifaceName string, addr *net.IPNet) (bool, error) {
	return false, errNetworkUnsupported
}

type socketEntry struct {
	deviceFile *os.File
	gsoMaxSize uint32
}

func loopbackLink(conf *config.Config, iface net.Interface, addrs []net.Addr, disableIPv6 bool) (sentryapi.LoopbackLink, error) {
	return sentryapi.LoopbackLink{}, errNetworkUnsupported
}

func routesForIface(iface net.Interface, disableIPv6 bool) ([]sentryapi.Route, *sentryapi.Route, *sentryapi.Route, error) {
	return nil, nil, nil, errNetworkUnsupported
}

func removeAddress(source any, ipAndMask string) error {
	return errNetworkUnsupported
}

func pcapAndNAT(args *sentryapi.CreateLinksAndRoutesArgs, conf *config.Config) error {
	return errNetworkUnsupported
}

func checkNftables() (*os.File, error) { return nil, errNetworkUnsupported }
