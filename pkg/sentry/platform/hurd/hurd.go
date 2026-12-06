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

// Package hurd provides the Hurd stub platform (see
// stuff/runsc_plan.md §5A). No existing gVisor platform can run a
// Linux-ABI sandboxee on Hurd (no KVM device in a Hurd guest, no
// Linux ptrace/seccomp), so this platform exists to let runsc
// compile, link, and answer platforms/--help on Hurd while making
// sandbox creation fail loudly. A real platform ("machtrap",
// Mach exception ports) is gated on spike U3 in the plan.
package hurd

import (
	"context"
	"errors"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// ErrStub is returned by every operation that would start a sandbox.
var ErrStub = errors.New("hurd-stub platform: cannot run sandboxes on Hurd yet (see pkg/sentry/platform/hurd)")

type constructor struct{}

// New always fails: there is no execution substrate for a Linux
// sandboxee on Hurd in Phase 1.
func (*constructor) New(platform.Options) (platform.Platform, error) {
	return nil, ErrStub
}

func (*constructor) PrecompiledSeccompInfo() []platform.SeccompInfo {
	return nil
}

func init() {
	platform.Register("hurd-stub", &constructor{})
}

// stubPlatform satisfies platform.Platform so the type is complete;
// construction is impossible (New above), so methods are unreachable
// in practice. They return ErrStub rather than panicking so any
// future wiring mistake surfaces as a clean error.
type stubPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
}

func (stubPlatform) SupportsAddressSpaceIO() bool      { return false }
func (stubPlatform) HaveGlobalMemoryBarrier() bool     { return false }
func (stubPlatform) MapUnit() uint64                   { return 0 }
func (stubPlatform) MinUserAddress() hostarch.Addr     { return 0 }
func (stubPlatform) MaxUserAddress() hostarch.Addr     { return 0 }
func (stubPlatform) NumCPUs() int                      { return 1 }
func (stubPlatform) PreemptCPU(int32) error            { return ErrStub }
func (stubPlatform) PreemptAllCPUs() error             { return ErrStub }
func (stubPlatform) GlobalMemoryBarrier() error        { return ErrStub }
func (stubPlatform) SeccompInfo() platform.SeccompInfo { return nil }
func (stubPlatform) ConcurrencyCount() int             { return 1 }

func (stubPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return nil, ErrStub
}

func (stubPlatform) NewContext(context.Context) platform.Context { return nil }
