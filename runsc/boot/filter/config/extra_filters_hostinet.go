// Copyright 2023 The gVisor Authors.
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

package config

import (
	"slices"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/pkg/sentry/socket/hostinet"
)

// hostInetFilters contains syscalls that are needed by sentry/socket/hostinet.
func hostInetFilters(allowRawSockets bool) seccomp.SyscallRules {
	rules := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
		hostunix.SYS_ACCEPT4: seccomp.PerArg{
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.AnyValue{},
			seccomp.EqualTo(hostunix.SOCK_NONBLOCK | hostunix.SOCK_CLOEXEC),
		},
		hostunix.SYS_BIND:        seccomp.MatchAll{},
		hostunix.SYS_CONNECT:     seccomp.MatchAll{},
		hostunix.SYS_GETPEERNAME: seccomp.MatchAll{},
		hostunix.SYS_GETSOCKNAME: seccomp.MatchAll{},
		hostunix.SYS_IOCTL: seccomp.Or{
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFCONF),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCETHTOOL),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFFLAGS),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFHWADDR),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFINDEX),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFMTU),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFNAME),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFNETMASK),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.SIOCGIFTXQLEN),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.TIOCOUTQ),
			},
			seccomp.PerArg{
				seccomp.NonNegativeFD{},
				seccomp.EqualTo(hostunix.TIOCINQ),
			},
		},
		hostunix.SYS_LISTEN:   seccomp.MatchAll{},
		hostunix.SYS_READV:    seccomp.MatchAll{},
		hostunix.SYS_RECVFROM: seccomp.MatchAll{},
		hostunix.SYS_RECVMSG:  seccomp.MatchAll{},
		hostunix.SYS_SENDMSG:  seccomp.MatchAll{},
		hostunix.SYS_SENDTO:   seccomp.MatchAll{},
		hostunix.SYS_SHUTDOWN: seccomp.Or{
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(hostunix.SHUT_RD),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(hostunix.SHUT_WR),
			},
			seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(hostunix.SHUT_RDWR),
			},
		},
		hostunix.SYS_WRITEV: seccomp.MatchAll{},
	})

	// Need NETLINK_ROUTE and stream sockets to query host interfaces and
	// routes.
	socketRules := seccomp.Or{
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_NETLINK),
			seccomp.EqualTo(hostunix.SOCK_RAW | hostunix.SOCK_CLOEXEC),
			seccomp.EqualTo(hostunix.NETLINK_ROUTE),
		},
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_INET),
			seccomp.EqualTo(hostunix.SOCK_STREAM),
			seccomp.EqualTo(0),
		},
		seccomp.PerArg{
			seccomp.EqualTo(hostunix.AF_INET6),
			seccomp.EqualTo(hostunix.SOCK_STREAM),
			seccomp.EqualTo(0),
		},
	}

	// Generate rules for socket creation based on hostinet's supported
	// socket types.
	stypes := hostinet.AllowedSocketTypes
	if allowRawSockets {
		stypes = slices.Concat(hostinet.AllowedSocketTypes, hostinet.AllowedRawSocketTypes)
	}
	for _, sock := range stypes {
		rule := seccomp.PerArg{
			seccomp.EqualTo(sock.Family),
			// We always set SOCK_NONBLOCK and SOCK_CLOEXEC.
			seccomp.EqualTo(sock.Type | linux.SOCK_NONBLOCK | linux.SOCK_CLOEXEC),
			// Match specific protocol by default.
			seccomp.EqualTo(sock.Protocol),
		}
		if sock.Protocol == hostinet.AllowAllProtocols {
			// Change protocol filter to MatchAny.
			rule[2] = seccomp.AnyValue{}
		}
		socketRules = append(socketRules, rule)
	}
	rules.Set(hostunix.SYS_SOCKET, socketRules)

	// Generate rules for socket options based on hostinet's supported
	// socket options.
	for _, opt := range hostinet.SockOpts {
		if opt.AllowGet {
			rules.Add(hostunix.SYS_GETSOCKOPT, seccomp.PerArg{
				seccomp.AnyValue{},
				seccomp.EqualTo(opt.Level),
				seccomp.EqualTo(opt.Name),
			})
		}
		if opt.AllowSet {
			if opt.Size > 0 {
				rules.Add(hostunix.SYS_SETSOCKOPT, seccomp.PerArg{
					seccomp.AnyValue{},
					seccomp.EqualTo(opt.Level),
					seccomp.EqualTo(opt.Name),
					seccomp.AnyValue{},
					seccomp.EqualTo(opt.Size),
				})
			} else {
				rules.Add(hostunix.SYS_SETSOCKOPT, seccomp.PerArg{
					seccomp.AnyValue{},
					seccomp.EqualTo(opt.Level),
					seccomp.EqualTo(opt.Name),
				})
			}
		}
	}

	return rules
}
