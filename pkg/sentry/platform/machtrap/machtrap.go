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

// Package machtrap is the GNU/Hurd platform: guest threads run
// as Mach threads in a per-address-space Mach task, and Linux
// syscalls trap to the Sentry via the task's Mach exception
// port (the `syscall` instruction is invalid in user mode on
// GNU Mach and raises EXC_BAD_INSTRUCTION). Spike U3/U3b in
// stuff/runsc_plan.md proved the mechanism; see
// stuff/machtrap_design.md for the full design.
//
// This file is the platform skeleton (W3): construction
// allocates the exception receive port and validates Mach
// availability; address spaces are not yet implemented (W4).
package machtrap

import (
	"errors"
	"runtime"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// ErrNotImplemented is returned by operations that are part of
// the platform design but not yet implemented.
var ErrNotImplemented = errors.New("machtrap platform: not yet implemented (see pkg/sentry/platform/machtrap)")

// platformImpl implements platform.Platform.
type platformImpl struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers

	// excPort is the receive port for guest exception
	// messages, shared by all address spaces of this platform
	// instance. A single receiver goroutine (started in W4)
	// will service it.
	excPort hostunix.MachPort
}

type constructor struct{}

func (*constructor) New(platform.Options) (platform.Platform, error) {
	self := hostunix.MachTaskSelf()
	excPort, err := hostunix.MachPortAllocate(self, hostunix.MachPortRightReceive)
	if err != nil {
		return nil, err
	}
	if err := hostunix.MachPortInsertRight(self, excPort, excPort, hostunix.MachMsgTypeMakeSend); err != nil {
		_ = hostunix.MachPortDeallocate(self, excPort)
		return nil, err
	}
	return &platformImpl{excPort: excPort}, nil
}

func (*constructor) PrecompiledSeccompInfo() []platform.SeccompInfo {
	return nil
}

func init() {
	platform.Register("machtrap", &constructor{})
}

// SupportsAddressSpaceIO implements platform.Platform.
func (p *platformImpl) SupportsAddressSpaceIO() bool { return false }

// HaveGlobalMemoryBarrier implements platform.Platform.
func (p *platformImpl) HaveGlobalMemoryBarrier() bool { return false }

// MapUnit implements platform.Platform. The host kernel manages
// page tables; mapping cost is size-independent.
func (p *platformImpl) MapUnit() uint64 { return 0 }

// MinUserAddress implements platform.Platform.
func (p *platformImpl) MinUserAddress() hostarch.Addr {
	return hostarch.Addr(hostarch.PageSize)
}

// MaxUserAddress implements platform.Platform. Linux amd64
// user-mapped range ends at the 47-bit canonical boundary.
func (p *platformImpl) MaxUserAddress() hostarch.Addr {
	return hostarch.Addr(0x7ffffffff000)
}

// NewAddressSpace implements platform.Platform. Address-space
// creation (child task + ELF mapping) lands in W4.
func (p *platformImpl) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return nil, ErrNotImplemented
}

// NewContext implements platform.Platform. Contexts land with
// the syscall loop in W5; reaching here before then is a bug,
// so return a context whose Switch fails cleanly.
func (p *platformImpl) NewContext(ctx context.Context) platform.Context {
	return &notImplementedContext{ctx: ctx}
}

// PreemptCPU implements platform.Platform (unsupported).
func (p *platformImpl) PreemptCPU(int32) error { return ErrNotImplemented }

// PreemptAllCPUs implements platform.Platform (unsupported).
func (p *platformImpl) PreemptAllCPUs() error { return ErrNotImplemented }

// GlobalMemoryBarrier implements platform.Platform.
func (p *platformImpl) GlobalMemoryBarrier() error { return ErrNotImplemented }

// SeccompInfo implements platform.Platform.
func (p *platformImpl) SeccompInfo() platform.SeccompInfo { return nil }

// ConcurrencyCount implements platform.Platform. Exception
// handling is serialized on one receiver until B2; report the
// host CPU count so the scheduler does not overcommit beyond
// what the machine can run.
func (p *platformImpl) ConcurrencyCount() int { return runtime.NumCPU() }

// NumCPUs implements platform.Platform.
func (p *platformImpl) NumCPUs() int { return runtime.NumCPU() }

// notImplementedContext is a placeholder Context until the
// syscall loop (W5) provides a real one. Every operation
// fails cleanly so accidental use surfaces ErrNotImplemented
// rather than a nil-pointer panic.
type notImplementedContext struct {
	ctx context.Context
}

func (c *notImplementedContext) Switch(context.Context, platform.MemoryManager, *arch.Context64, int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	return nil, hostarch.AccessType{}, ErrNotImplemented
}

func (c *notImplementedContext) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return ErrNotImplemented
}

func (c *notImplementedContext) FullStateChanged() {}

func (c *notImplementedContext) Interrupt() {}

func (c *notImplementedContext) Preempt() {}

func (c *notImplementedContext) Release() {}

func (c *notImplementedContext) PrepareSleep()                {}
func (c *notImplementedContext) PrepareUninterruptibleSleep() {}
func (c *notImplementedContext) PrepareStop()                 {}
func (c *notImplementedContext) PrepareExecve()               {}
func (c *notImplementedContext) PrepareExit()                 {}

func (c *notImplementedContext) LastCPUNumber() int32 { return 0 }
