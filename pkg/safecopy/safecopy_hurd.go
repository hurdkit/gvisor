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

package safecopy

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sighandling"
)

// On Hurd, Mach turns general-protection faults into
// EXC_BAD_INSTRUCTION, which glibc delivers as SIGILL. Two
// safecopy-relevant operations fault with #GP rather than #PF:
// XRSTOR with an invalid MXCSR/x87 state (CheckXstate, which a
// guest can trigger by crafting FPU state) and accesses through
// non-canonical addresses. Intercept SIGILL as well so such
// faults inside the protected ranges return errors instead of
// killing the process; faults outside the ranges chain to the
// previously installed handler (the Go runtime's).
func init() {
	if err := sighandling.ReplaceSignalHandler(hostunix.SIGILL, addrOfSignalHandler(), &savedSigIllHandler); err != nil {
		panic(fmt.Sprintf("Unable to set handler for SIGILL: %v", err))
	}
}
