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

package sighandling

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// hostSignalForLinux converts a Linux signal number to the host
// signal with the same meaning on GNU/Hurd. Hurd signal numbering
// matches Linux only for the first six signals; beyond that the
// BSD-derived Hurd assignments diverge (SIGBUS is 10, SIGURG is
// 16, and so on). Linux signals with no Hurd equivalent report
// false. Values are the Hurd Go toolchain's syscall.Signal numbers.
func hostSignalForLinux(sig linux.Signal) (hostunix.Signal, bool) {
	switch sig {
	case linux.SIGHUP:
		return hostunix.SIGHUP, true
	case linux.SIGINT:
		return hostunix.SIGINT, true
	case linux.SIGQUIT:
		return hostunix.SIGQUIT, true
	case linux.SIGILL:
		return hostunix.SIGILL, true
	case linux.SIGTRAP:
		return hostunix.SIGTRAP, true
	case linux.SIGABRT:
		return hostunix.SIGABRT, true
	case linux.SIGBUS:
		return hostunix.SIGBUS, true
	case linux.SIGFPE:
		return hostunix.SIGFPE, true
	case linux.SIGKILL:
		return hostunix.SIGKILL, true
	case linux.SIGUSR1:
		return hostunix.SIGUSR1, true
	case linux.SIGSEGV:
		return hostunix.SIGSEGV, true
	case linux.SIGUSR2:
		return hostunix.SIGUSR2, true
	case linux.SIGPIPE:
		return hostunix.SIGPIPE, true
	case linux.SIGALRM:
		return hostunix.SIGALRM, true
	case linux.SIGTERM:
		return hostunix.SIGTERM, true
	case linux.SIGCHLD:
		return hostunix.SIGCHLD, true
	case linux.SIGCONT:
		return hostunix.SIGCONT, true
	case linux.SIGSTOP:
		return hostunix.SIGSTOP, true
	case linux.SIGTSTP:
		return hostunix.SIGTSTP, true
	case linux.SIGTTIN:
		return hostunix.SIGTTIN, true
	case linux.SIGTTOU:
		return hostunix.SIGTTOU, true
	case linux.SIGURG:
		return hostunix.SIGURG, true
	case linux.SIGXCPU:
		return hostunix.SIGXCPU, true
	case linux.SIGXFSZ:
		return hostunix.SIGXFSZ, true
	case linux.SIGVTALRM:
		return hostunix.SIGVTALRM, true
	case linux.SIGPROF:
		return hostunix.SIGPROF, true
	case linux.SIGWINCH:
		return hostunix.SIGWINCH, true
	case linux.SIGIO:
		return hostunix.SIGIO, true
	case linux.SIGSYS:
		return hostunix.SIGSYS, true
	default:
		// SIGSTKFLT, SIGPWR and realtime signals have no Hurd
		// host equivalent to forward.
		return 0, false
	}
}
