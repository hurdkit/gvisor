// Copyright 2024 The gVisor Authors.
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

//go:build hurd && amd64
// +build hurd,amd64

package sigframe

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

// CallWithSignalFrame on Hurd has no substrate: there is no
// rt_sigprocmask trap and no sigreturn to resume from a
// fabricated frame. The only caller is the KVM platform's
// bluepill path, which never links on Hurd. Fail loudly with
// ENOSYS, mirroring hostsyscall_hurd.go.
func CallWithSignalFrame(signalStack *linux.SignalStack, handlerAddr uintptr, sigmask *linux.SignalSet, rax uint64) hostunix.Errno {
	return hostunix.ENOSYS
}

// Sigreturn restores the thread state from the signal frame.
func Sigreturn(sigframeAddr *arch.UContext64) {
	panic("sigframe.Sigreturn unsupported on Hurd")
}

func retjmp() {
	panic("sigframe.retjmp unsupported on Hurd")
}
