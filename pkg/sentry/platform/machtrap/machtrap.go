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

// Package machtrap is the GNU/Hurd platform: guest threads run as
// Mach threads in a per-address-space Mach task, and Linux syscalls
// trap to the Sentry via the task's Mach exception port (the
// `syscall` instruction is invalid in user mode on GNU Mach and
// raises EXC_BAD_INSTRUCTION). See stuff/machtrap_design.md.
//
// Execution model (mirrors ptrace): a Context owns at most one
// running Mach thread at a time. Switch() installs the caller's
// registers, resumes the thread, and blocks receiving the next
// exception for that thread on the platform exception port.
// Because exception messages for many threads can interleave on
// the shared port, Switch serializes exception handling with a
// platform-wide mutex: at most one guest thread runs at a time
// (ConcurrencyCount == 1). The thread is suspended before Switch
// returns, so no exceptions for other threads can be generated
// concurrently; messages are therefore never misattributed.
package machtrap

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/arch/fpu"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/interrupt"
)

// ErrNotImplemented is returned by operations that are part of the
// platform design but not yet implemented.
var ErrNotImplemented = errors.New("machtrap platform: not yet implemented (see pkg/sentry/platform/machtrap)")

// errDeadTask is returned when a Mach operation fails because the
// guest task/thread was terminated (KERN_INVALID_DESTINATION_PORT).
var errDeadTask = errors.New("machtrap: guest task/thread is dead")

// errNonCanonicalRip is returned by writeState when the guest RIP
// is not a canonical x86-64 user address. GNU Mach accepts such
// state in thread_set_state but panics the kernel (#GP on iret at
// CPL0) when the thread is resumed (probed on the guest), so the
// Sentry must never install it; Switch synthesizes the SIGSEGV
// Linux would deliver on the faulting fetch instead.
var errNonCanonicalRip = errors.New("machtrap: non-canonical guest RIP")

// errNonCanonicalRsp is returned by writeState when the guest RSP
// is not a canonical x86-64 user address. GNU Mach silently
// ignores a bad RSP on set_state (readback 0, probed) and the
// thread resumes with garbage stack, faulting unpredictably;
// Linux delivers SIGBUS when a non-canonical RSP is installed
// via ptrace and the traced child continues (SysretTest.BadRsp).
var errNonCanonicalRsp = errors.New("machtrap: non-canonical guest RSP")

// isCanonicalUserAddr reports whether addr is a canonical 47-bit
// sign-extended user address (guest uses 4-level paging; 32-bit
// compat is not supported by this platform).
func isCanonicalUserAddr(addr uint64) bool {
	return addr<<17>>17 == addr || addr>>47 == 0x1ffff
}

const (
	// i386_FSGS_BASE_STATE flavor and count. The kernel reports 4
	// words but only the first two are fs_base/gs_base (verified
	// by probe; set with count 2 works and round-trips).
	machFSGSBaseFlavor = 7
	// Kernel expects the full state size (4 words: fs, gs, and two
	// padding words); count=2 is EINVAL (verified by probe).
	machFSGSBaseCount = 4

	// i386_XFLOAT_STATE flavor (extended FP state).
	machXFloatFlavor = 8

	// Exception message IDs (MIG subsystem exc).
	excRequestID  = 2400
	excReplyID    = 2500
	excMessageLen = 112
	excReplyLen   = 48

	// RetCode values in the exception reply.
	retHandled = 0
	retFail    = 5 // KERN_FAILURE

	// mach_msg timeouts (milliseconds). machMsgTimeoutNone == 0 means
	// no timeout for send; receive uses a bounded poll so Interrupt()
	// stays responsive and guest quanta can be enforced.
	machRcvTimeoutMs = 5

	// switchQuantum bounds how long a guest thread may run without
	// trapping before Switch preempts it (ErrContextCPUPreempted).
	// Without it, a thread spinning in pure userspace (no syscalls)
	// monopolizes the serialized exception port forever, starving
	// every sibling task -- including ones whose timers must fire
	// for the spinner's own process-cputime clock to advance.
	switchQuantum = 10 * time.Millisecond
)

// platformImpl implements platform.Platform.
type platformImpl struct {
	// currentCtx is the context currently inside Switch (at most
	// one, due to excMu serialization), targeted by PreemptCPU /
	// PreemptAllCPUs. Set under excMu; read via atomic load.
	currentCtx atomic.Pointer[taskContext]

	// excPort is the receive port for guest exception messages,
	// shared by all address spaces of this platform instance.
	excPort hostunix.MachPort

	// excMu serializes Switch so only one guest thread runs at a
	// time (see package comment). Held for the whole Switch call.
	excMu sync.Mutex

	// userCS/userSS are the Mach kernel's own user selectors,
	// learned from a probe thread at construction. Linux guest
	// selectors (0x33/0x2b) must not be installed: executing with
	// a foreign CS faults on instruction fetch.
	userCS uint32
	userSS uint32

	// FP state flavor-8 support, probed lazily on first use (see
	// fpStateSupported). fpCount is the exact Mach state word count
	// when supported. fpProbing guards concurrent probes.
	fpProbed    atomic.Bool
	fpProbing   atomic.Bool
	fpSupported atomic.Bool
	fpCount     atomic.Uint32

	// FP seed scratch backing file (see seedFPState): one host
	// file io_map'ed shared into every guest task (stub page at
	// offset 0, buffer page at offset 4096). Lazily created
	// under excMu; kept open for the platform's lifetime.
	fpScratchFile *os.File
	fpScratchObj  hostunix.MachPort
	fpScratchErr  error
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
	p := &platformImpl{excPort: excPort}
	// Learn native user CS/SS from a probe thread in our own task.
	if probe, err := hostunix.MachThreadCreate(self); err == nil {
		var st hostunix.MachThreadState64
		count := uint32(hostunix.MachThreadState64Count)
		if err := hostunix.MachThreadGetState(probe, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&st), &count); err == nil {
			p.userCS, p.userSS = st.CS, st.SS
		}
		_ = hostunix.MachThreadTerminate(probe)
		_ = hostunix.MachPortDeallocate(self, probe)
	}
	if p.userCS == 0 {
		p.userCS, p.userSS = 0x1f, 0x17 // GNU Mach amd64 defaults (probed)
	}
	return p, nil
}

func (*constructor) PrecompiledSeccompInfo() []platform.SeccompInfo { return nil }

func init() {
	platform.Register("machtrap", &constructor{})
}

// SupportsAddressSpaceIO implements platform.Platform. AddressSpaceIO
// via vm_read/vm_write is possible in principle (vm_read works
// cross-task; vm_write does not, so CopyOut cannot be supported).
func (p *platformImpl) SupportsAddressSpaceIO() bool { return false }

// HaveGlobalMemoryBarrier implements platform.Platform.
func (p *platformImpl) HaveGlobalMemoryBarrier() bool { return false }

// MapUnit implements platform.Platform. The host kernel manages page
// tables via vm_map; cost is size-independent.
func (p *platformImpl) MapUnit() uint64 { return 0 }

// MinUserAddress implements platform.Platform.
func (p *platformImpl) MinUserAddress() hostarch.Addr {
	return hostarch.Addr(hostarch.PageSize)
}

// MaxUserAddress implements platform.Platform. Linux amd64 user range
// ends at the 47-bit canonical boundary.
func (p *platformImpl) MaxUserAddress() hostarch.Addr {
	return hostarch.Addr(0x7ffffffff000)
}

// NewAddressSpace implements platform.Platform. Creates a fresh Mach
// task (empty port namespace, no memory inherited) with the
// platform exception port installed.
func (p *platformImpl) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	task, err := hostunix.MachTaskCreate(false)
	if err != nil {
		return nil, err
	}
	as := &addressSpace{
		platform: p,
		task:     task,
	}
	if err := hostunix.MachTaskSetExceptionPort(task, p.excPort); err != nil {
		_ = hostunix.MachTaskTerminate(task)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), task)
		return nil, err
	}
	// Audit: enumerate special ports and log anything unexpected.
	// Fresh tasks are born with only self/bootstrap slots; the
	// exception slot is ours. See design doc section 4.
	for sel := 0; sel <= 10; sel++ {
		port, err := hostunix.MachTaskGetSpecialPort(task, sel)
		if err != nil || port == hostunix.MachPortNull {
			continue
		}
		if sel == hostunix.MachTaskExceptionPort && port == p.excPort {
			continue
		}
		log.Warningf("machtrap: fresh task special port %d = %d (expected empty)", sel, port)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), port)
	}
	return as, nil
}

// NewContext implements platform.Platform.
func (p *platformImpl) NewContext(ctx context.Context) platform.Context {
	c := &taskContext{platform: p}
	c.interrupt.Dst = c
	return c
}

// NotifyInterrupt implements interrupt.Receiver. Called via the
// forwarder when Interrupt() is invoked while Switch is running.
// The Switch receive loop polls the forwarder state each timeout
// slice, so this only needs to record that an interrupt is pending;
// the flag is checked by Switch directly. We use the forwarder's
// pending mechanism: Enable() returns false if an interrupt arrived.
func (c *taskContext) NotifyInterrupt() {
	c.interrupted.Store(true)
}

// DetectsCPUPreemption implements platform.Platform. Switch
// returns ErrContextCPUPreempted both on quantum expiry and on
// explicit PreemptCPU/PreemptAllCPUs requests, which is exactly
// the signal the kernel's rseq abort logic keys on.
func (p *platformImpl) DetectsCPUPreemption() bool { return true }

// HasCPUNumbers implements platform.Platform. Machtrap reports
// CPU numbers (all contexts report CPU 0 via LastCPUNumber; the
// guest VM is single-vCPU in practice, and serialized Switch
// makes per-CPU identity unobservable). Returning true enables
// rseq (RSeqAvailable requires DetectsCPUPreemption plus CPU
// numbers or host cores).
func (p *platformImpl) HasCPUNumbers() bool { return true }

// PreemptCPU implements platform.Platform. With serialized
// Switch there is at most one running context; preempt it.
func (p *platformImpl) PreemptCPU(cpu int32) error {
	if cpu < 0 || int(cpu) >= p.NumCPUs() {
		return fmt.Errorf("machtrap: PreemptCPU out of range cpu %d", cpu)
	}
	if c := p.currentCtx.Load(); c != nil {
		c.preempt()
	}
	return nil
}

// PreemptAllCPUs implements platform.Platform.
func (p *platformImpl) PreemptAllCPUs() error {
	if c := p.currentCtx.Load(); c != nil {
		c.preempt()
	}
	return nil
}

// GlobalMemoryBarrier implements platform.Platform.
func (p *platformImpl) GlobalMemoryBarrier() error { return ErrNotImplemented }

// SeccompInfo implements platform.Platform. Machtrap needs no
// seccomp (Hurd has none); guest confinement is by Mach port
// rights. A non-nil empty info is returned because
// filter.Options.ConfigKey dereferences it unconditionally.
func (p *platformImpl) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "machtrap"}
}

// ConcurrencyCount implements platform.Platform. Exception handling
// is serialized on the shared port with the task goroutine blocked
// in Switch; only one guest thread runs at a time.
func (p *platformImpl) ConcurrencyCount() int { return 1 }

// NumCPUs implements platform.Platform.
func (p *platformImpl) NumCPUs() int { return runtime.NumCPU() }

// ---------------------------------------------------------------------
// AddressSpace: one Mach task.
// ---------------------------------------------------------------------

type addressSpace struct {
	platform.NoAddressSpaceIO

	platform *platformImpl
	task     hostunix.MachPort

	// mu guards released.
	mu       sync.Mutex
	released bool

	// sitePatched caches rips classified as patched syscall
	// sites (0f0b at rip), learned by vm_read on trap. Only
	// patched sites are cached: their bytes were written by the
	// sentry's patcher, so in-place guest rewrites are not a
	// concern, while guest-owned raw-syscall sites (JIT buffers
	// that get rewritten and re-executed) keep the byte-read
	// ground truth. Invalidated for remapped ranges in MapFile
	// and Unmap. Guarded by siteMu (Switch holds excMu; MapFile
	// and Unmap do not).
	siteMu      sync.Mutex
	sitePatched map[uint64]bool

	// FP seed scratch pages in the Mach task (see seedFPState):
	// one RX page holding the FXRSTOR stub, one RW page holding
	// the FP image to install. Zero until allocated. Allocated
	// lazily under platform.excMu (Switch serialization); guest
	// code has no mapping for these VAs in the Sentry address
	// space, but it shares the Mach task, so stub bytes are
	// re-verified by readback before each use.
	fpStubAddr uint64
	fpBufAddr  uint64
}

// task returns the Mach task port, or errDeadTask if released.
func (as *addressSpace) taskPort() (hostunix.MachPort, error) {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.released {
		return hostunix.MachPortNull, errDeadTask
	}
	return as.task, nil
}

// MapFile implements platform.AddressSpace.MapFile. The memmap.File
// is pgalloc-backed: DataFD returns the tmpfile descriptor. We map
// it into the guest task via io_map + vm_map (the only reliable
// cross-task loading path on GNU Mach; vm_write always EINVALs).
//
// Mappings that mm does not intend the guest to write (executable
// and read-only pages, including private COW pages before COW is
// broken) use the read object with copy=TRUE. Probed on GNU Mach:
// writable-object mappings of read-only host files read back as
// zeros (the translator does not page file content into WT
// objects), and WT mappings are never executable (instruction
// fetch faults), while read-object COW mappings page in content
// correctly. Writes to private pages fault (write permission is
// absent), so the Sentry breaks COW at the mm layer into an
// anonymous pgalloc mapping.
//
// Writable mappings use the writable object shared, so guest
// writes persist to the backing tmpfile and remain visible
// through sentry-internal mappings, matching MAP_SHARED
// semantics mm expects. Writable anonymous pages (stack, COW
// copies) are zero-initialized or filled by the Sentry into the
// tmpfile, which WT objects do page in correctly. Write perms
// only reach here for genuinely shared-writable segments:
// mm clears Write for COW segments, and sys_mmap rejects
// MAP_SHARED|PROT_WRITE on non-writable files with EACCES, so a
// WT mapping over a read-only host fd cannot arise (verified by
// guest probe: shared-write content and write-through on O_RDWR
// files match Linux, EACCES preserved).
//
// Read-only mappings of pgalloc files (tmpfs and anonymous pages
// the Sentry filled) also use the writable shared object:
// RD-copy would snapshot page contents at first touch, so a
// MAP_SHARED readonly mapping would not observe later write()
// overwrites of the same file, diverging from Linux. The cost
// is that MAP_PRIVATE readonly pgalloc mappings likewise
// observe fd writes made after page-in (Linux private mappings
// do not for already-faulted pages; POSIX leaves this
// unspecified and no test relies on it). Read-only mappings of
// other files (gofer-hosted) keep RD-copy, since WT objects of
// read-only host files read zeros.
func (as *addressSpace) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	task, err := as.taskPort()
	if err != nil {
		return err
	}
	fd, err := f.DataFD(fr)
	if err != nil {
		log.Warningf("machtrap: MapFile DataFD failed addr=%#x: %v", addr, err)
		return err
	}
	filePort, err := hostunix.MachIOGetdport(fd)
	if err != nil {
		log.Warningf("machtrap: MapFile MachIOGetdport failed addr=%#x: %v", addr, err)
		return err
	}
	rdObj, wtObj, err := hostunix.MachIOmap(filePort)
	if err != nil {
		log.Warningf("machtrap: MapFile MachIOmap failed addr=%#x: %v", addr, err)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), filePort)
		return err
	}
	defer func() {
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), rdObj)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), wtObj)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), filePort)
	}()

	prot := vmProt(at)
	length := fr.Length()
	if length == 0 {
		return nil
	}
	// vm_map replaces existing mappings in the range when anywhere=false
	// and the range is occupied? On GNU Mach vm_map with fixed address
	// fails if occupied; deallocate first to get MAP_FIXED semantics.
	_ = hostunix.MachVMDeallocate(task, uint64(addr), length)

	obj := wtObj
	copyObj := false
	if !at.Write {
		if _, isPgalloc := f.(*pgalloc.MemoryFile); !isPgalloc {
			obj = rdObj
			copyObj = true
		}
	}
	mapped, err := hostunix.MachVMMap(task, uint64(addr), length, 0, false,
		obj, fr.Start, copyObj, prot, hostunix.VMProtAll, hostunix.VMInheritNone)
	if err != nil {
		// The range was deallocated above to force fixed-address
		// semantics; it is now a hole. The next fault in this
		// range retries MapFile and reinstalls, so this is
		// self-healing, but log loudly for diagnosis.
		log.Warningf("machtrap: vm_map at %#x len %#x failed after deallocate: %v", addr, length, err)
		return err
	}
	if mapped != uint64(addr) {
		return fmt.Errorf("machtrap: vm_map at %#x returned %#x", addr, mapped)
	}
	// Enforce exact permissions (max_prot is ALL above so the kernel
	// does not reject; current prot is what matters, but set_max=false
	// protect also raises/lowers cur_prot precisely).
	if err := hostunix.MachVMProtect(task, uint64(addr), length, prot); err != nil {
		log.Warningf("machtrap: MapFile vm_protect failed addr=%#x: %v", addr, err)
		return err
	}
	// New contents in this range: forget trap-site classifications
	// so rewritten or remapped pages are re-read from bytes.
	as.siteMu.Lock()
	for rip := range as.sitePatched {
		if uint64(addr) <= rip && rip < uint64(addr)+length {
			delete(as.sitePatched, rip)
		}
	}
	as.siteMu.Unlock()
	return nil
}

// Unmap implements platform.AddressSpace.Unmap.
func (as *addressSpace) Unmap(addr hostarch.Addr, length uint64) {
	task, err := as.taskPort()
	if err != nil {
		return
	}
	// Clip to the user address space: vm_deallocate with a length
	// extending past it would otherwise deallocate unrelated
	// mappings (or fail) on this kernel.
	if max := uint64(as.platform.MaxUserAddress()); uint64(addr) < max && length > max-uint64(addr) {
		length = max - uint64(addr)
	}
	if err := hostunix.MachVMDeallocate(task, uint64(addr), length); err != nil {
		log.Warningf("machtrap: vm_deallocate(%#x, %#x): %v", addr, length, err)
	}
	// Mappings are gone; forget their trap-site classifications.
	as.siteMu.Lock()
	for rip := range as.sitePatched {
		if uint64(addr) <= rip && rip < uint64(addr)+length {
			delete(as.sitePatched, rip)
		}
	}
	as.siteMu.Unlock()
}

// Release implements platform.AddressSpace.Release.
func (as *addressSpace) Release() {
	as.mu.Lock()
	if as.released {
		as.mu.Unlock()
		return
	}
	as.released = true
	task := as.task
	as.mu.Unlock()
	_ = hostunix.MachTaskTerminate(task)
	_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), task)
}

// RequiresSyscallPatching implements
// platform.SyscallPatchingAddressSpace. GNU Mach's syscall entry
// handles syscall number 0 (SYS_read) in-kernel, returning
// KERN_INVALID_ARGUMENT without trapping to the exception port, so
// the loader rewrites syscall instructions to UD2, which trap
// reliably for every site.
func (as *addressSpace) RequiresSyscallPatching() bool { return true }

// PreFork implements platform.AddressSpace.PreFork.
func (as *addressSpace) PreFork() {}

// PostFork implements platform.AddressSpace.PostFork.
func (as *addressSpace) PostFork() {}

// PrepareForPtrace implements platform.AddressSpace.PrepareForPtrace.
func (as *addressSpace) PrepareForPtrace(ctx context.Context, mm platform.MemoryManager) error {
	return nil
}

// UserModifiedGS implements platform.AddressSpace.UserModifiedGS.
func (as *addressSpace) UserModifiedGS(ctx context.Context, mm platform.MemoryManager) error {
	return nil
}

func vmProt(at hostarch.AccessType) int {
	prot := hostunix.VMProtNone
	if at.Read {
		prot |= hostunix.VMProtRead
	}
	if at.Write {
		prot |= hostunix.VMProtWrite
	}
	if at.Execute {
		prot |= hostunix.VMProtExecute
	}
	return prot
}

// ---------------------------------------------------------------------
// Context: one guest thread slot.
// ---------------------------------------------------------------------

type taskContext struct {
	platform.NoCPUNumbers

	platform    *platformImpl
	interrupt   interrupt.Forwarder
	interrupted atomic.Bool
	// preempted is set by platform PreemptCPU/PreemptAllCPUs to
	// make Switch return ErrContextCPUPreempted (rseq abort path).
	preempted atomic.Bool

	// thread is the Mach thread currently bound to this context
	// (0 == none). Guarded by platform.excMu during Switch; read by
	// Interrupt via atomic load only for presence checks.
	thread atomic.Value // hostunix.MachPort

	// threadAS is the address space thread belongs to. Set under
	// excMu by ensureThread; validated on every Switch so a stale
	// binding (e.g. an address-space switch that bypassed
	// PrepareExecve) recreates the thread in the right task
	// instead of writing state into a foreign task.
	threadAS atomic.Pointer[addressSpace]

	// savedRegs holds the last pulled full register state, used by
	// PullFullState to satisfy the post-Switch contract. Switch is
	// eager (fills ac on every return), so PullFullState is a no-op
	// after the first Switch; before any Switch it must still work
	// (kernel calls it before first run only when haveSyscallReturn,
	// which implies a Switch already happened).
	mu            sync.Mutex
	lastFaultAddr hostarch.Addr
	lastFaultIP   hostarch.Addr

	// Cached thread state for Switch fast paths. Guarded by
	// platform.excMu (Switch serialization); only touched from
	// writeState/readState. Each Mach thread-state RPC costs tens
	// of microseconds on GNU Mach, and the common syscall loop
	// re-enters Switch with state identical to the last readback
	// (preemption/interrupt returns) or with unchanged FS/GS bases
	// (TLS is set once at thread setup), so skipping redundant
	// set_state calls materially reduces per-syscall latency.
	// Entries are keyed by thread port: a recreated thread (new
	// port number can theoretically reuse a dead port's number,
	// but recreation also goes through bindThread after the old
	// thread's death; to be safe the cache is invalidated there)
	// never matches a stale entry.
	stateThread hostunix.MachPort
	stateValid  bool
	lastState   hostunix.MachThreadState64

	fsgsThread hostunix.MachPort
	fsgsValid  bool
	lastFSGS   [2]uint64

	// FP compare cache: the last FP image known resident in
	// fpCacheThread (set by readFPState/seedFPState). Lets
	// writeFPState skip the Mach read when the kernel has not
	// modified ac FP since. Guarded by platform.excMu.
	fpCache       []byte
	fpCacheThread hostunix.MachPort
	fpCacheValid  bool

	// fpDirty is set when the guest thread ran since the last
	// readFPState fill: its live FP registers may diverge from
	// ac/fpCache. Cleared when FP is refreshed into ac. The
	// syscall fast path skips the refresh only when !fpDirty.
	// Guarded by platform.excMu.
	fpDirty bool

	// fpAcAuthoritative is set by bindThread when a fresh Mach
	// thread is bound for this context: the ac FP image is then
	// the sentry-constructed one (loader defaults at execve, the
	// parent's cloned image at fork/clone via TaskImage.Fork) and
	// must be seeded into the virgin thread rather than refreshed
	// from it. Cleared when FP state is first established for the
	// thread (seeded in writeFPState or read into ac by
	// readFPState). Without it, forked children lose the parent's
	// FP state: bindThread invalidates fpCache, and the
	// cache-miss refresh branch in writeFPState treats the
	// cloned ac as stale. Guarded by platform.excMu.
	fpAcAuthoritative bool

	// Pending single-step syscall replay. When TF is set, the
	// syscall-step trap is synthesized at the syscall-entry
	// classification instead of executing the syscall: the
	// number is stashed here and drained at the top of the next
	// Switch, which returns the syscall without resuming the
	// guest thread. Guarded by platform.excMu.
	stepTrap    bool
	stepOrigRax uint64
	stepRip     uint64
	stepPatched bool
}

// threadPort returns the bound Mach thread, or MachPortNull.
func (c *taskContext) threadPort() hostunix.MachPort {
	if v := c.thread.Load(); v != nil {
		return v.(hostunix.MachPort)
	}
	return hostunix.MachPortNull
}

func (c *taskContext) bindThread(p hostunix.MachPort) {
	c.thread.Store(p)
	// Invalidate cached state: the port may be a fresh thread (or a
	// recycled port number) whose state differs from the cache.
	c.stateValid = false
	c.fsgsValid = false
	c.fpCacheValid = false
	c.fpDirty = false
	// A virgin Mach thread has kernel-default FP state, so the
	// ac image the kernel brings to the first Switch (loader
	// defaults or the cloned parent image) is authoritative and
	// must be seeded, not refreshed away (see fpAcAuthoritative).
	c.fpAcAuthoritative = true
}

// ensureThread returns the Mach thread for (as, ac), creating a
// suspended one on first use. Caller holds platform.excMu.
func (c *taskContext) ensureThread(as *addressSpace, ac *arch.Context64) (hostunix.MachPort, error) {
	if th := c.threadPort(); th != hostunix.MachPortNull {
		if c.threadAS.Load() == as {
			return th, nil
		}
		// Stale binding from another address space (PrepareExecve
		// normally releases it first; treat any survivor as a
		// programming error, release it, and recreate).
		log.Warningf("machtrap: discarding thread bound to foreign address space")
		_ = hostunix.MachThreadTerminate(th)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), th)
		c.thread.Store(hostunix.MachPortNull)
		c.threadAS.Store(nil)
	}
	th, err := hostunix.MachThreadCreate(as.task)
	if err != nil {
		return hostunix.MachPortNull, err
	}
	if err := hostunix.MachThreadSetExceptionPort(th, c.platform.excPort); err != nil {
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), th)
		return hostunix.MachPortNull, err
	}
	c.bindThread(th)
	c.threadAS.Store(as)
	return th, nil
}

// Switch implements platform.Context.Switch.
//
// Precondition (kernel task loop): ac holds the registers to resume
// with (except the very first entry, where ac is the execve image
// state set by the loader: rip=entry, rsp=stack).
//
// Flow: ensure thread exists; write ac regs (+fs/gs, +fp) to the
// Mach thread; resume; block on the exception port (polling for
// interrupts); on message: identify thread, read regs into ac,
// suspend thread, reply appropriately, and return:
//   - Linux syscall trap (BAD_INSTRUCTION with rax in [0, NR_max] and
//     rip==insn+2... we cannot cheaply verify insn bytes without
//     vm_read; rely on rax range + exception code): fill ac, set
//     Orig_rax, do NOT patch rax here (kernel sets return via
//     SetReturn before next Switch); reply handled; return nil.
//   - BAD_ACCESS: return ErrContextSignal SIGSEGV with access type
//     heuristic (Execute if fault==rip; Read otherwise; Write on
//     repeat fault — tracked per context via last fault addr/ip).
//     Reply handled only if... the kernel may handle the fault by
//     mapping pages and re-entering runApp -> Switch again, which
//     resumes at same rip. So reply handled (resume) would re-fault
//     immediately before kernel installs mapping? No: after Switch
//     returns ErrContextSignal, the thread is suspended (we suspend
//     before replying? see below). Kernel handles fault, then calls
//     Switch again which resumes. The exception reply must be sent
//     BEFORE suspend returns control... Mach semantics: replying
//     handled resumes the thread immediately. To keep the thread
//     stopped while the kernel handles the fault, we reply with
//     failure?? That kills the thread (no handler left).
//
// Critical Mach semantics: the kernel waits for our reply before
// resuming the faulting thread. If we reply "handled", the thread
// resumes at the (possibly patched) state. If we reply failure,
// the kernel escalates and the thread dies. There is no "park
// thread while handling" except: suspend the thread BEFORE replying
// handled — then reply handled resumes... resume counts: thread
// suspend count goes 1 (exception) -> suspend -> 2; reply handled
// decrements to 1 (still suspended). That works: fault delivery
// implicitly suspends; our explicit suspend adds a count; the reply
// drops one. The thread stays parked until Switch calls resume.
//
// So the universal pattern is: suspend thread, read state, reply
// handled, return to kernel. On next Switch entry we resume only
// if suspend count pairs correctly. Mach: each exception delivery
// suspends the thread (count++ implicitly? actually the thread is
// stopped awaiting reply). Empirically (U3b/probe5): after reply
// handled, execution continued without explicit resume (we never
// suspended). With an explicit suspend before reply, execution
// should stay stopped. We verify counts experimentally via the
// milestone test; the code below uses: suspend (count+1), reply
// handled (count-1), and on Switch entry resume (count-1) BEFORE
// blocking?? That would be wrong: entry resume must happen exactly
// once per entry to match the extra suspend from the previous exit.
// First entry: thread created suspended (count=1 from create).
// Entry resume -> 0 (running). Exit: suspend ->1, reply->0??
// Hmm reply decrements the *exception* suspension. Net model:
//
//	create: count=1 (suspended)
//	entry: resume -> 0 running
//	fault: kernel stops thread (count conceptually 1, awaiting reply)
//	exit: explicit suspend -> 2; reply handled -> 1 (still stopped)
//	next entry: resume -> 0 running. Consistent!
//
// For interrupt returns (no exception received), thread is still
// running when we return... Interrupt path: we cannot leave it
// running while kernel thinks context is not running. So on
// interrupt: suspend (running->stopped count 1... but no pending
// exception: count was 0 running, suspend ->1), then return
// ErrContextInterrupt WITHOUT replying (no message). Next entry:
// no resume needed?? count=1 stopped; entry resume ->0. But entry
// code always resumes once. For the exception-exit path we left
// count=1; for interrupt path count=1 too. Unified: every exit
// leaves count=1 (suspended); every entry resumes once. First
// entry: create count=1, entry resume ->0.
//
// Edge: signal return where kernel decides to deliver signal and
// modify ac (sigframe): next entry writes new regs then resumes —
// fine, count=1 as above.
//
// Risk: if the "reply handled decrements suspend count" model is
// wrong on GNU Mach, the thread either never resumes (hang) or
// resumes during kernel handling (spurious re-fault -> repeat
// fault heuristic marks Write and grows stack... bounded). The
// milestone test will reveal this immediately; adjust by dropping
// the explicit suspend if needed.
func (c *taskContext) Switch(ctx context.Context, mm platform.MemoryManager, ac *arch.Context64, cpu int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	p := c.platform
	p.excMu.Lock()
	defer p.excMu.Unlock()
	p.currentCtx.Store(c)
	defer p.currentCtx.CompareAndSwap(c, nil)

	as, ok := mm.AddressSpace().(*addressSpace)
	if !ok {
		return nil, hostarch.NoAccess, fmt.Errorf("machtrap: foreign address space %T", mm.AddressSpace())
	}

	// Drain a pending single-step syscall: the previous Switch
	// reported SIGTRAP for the `syscall` insn instead of executing
	// it (TF emulation). The guest thread never ran the syscall;
	// replay it now by returning the stashed number with rip past
	// the insn, exactly like a fresh syscall trap. The kernel may
	// have modified ac during signal delivery (handler frame);
	// restore the stashed number/rip so the syscall executes with
	// the arguments the guest set before the trap.
	if c.stepTrap {
		c.stepTrap = false
		ac.Regs.Orig_rax = c.stepOrigRax
		ac.Regs.Rax = c.stepOrigRax
		ac.Regs.Rip = c.stepRip
		return nil, hostarch.NoAccess, nil
	}

	th, err := c.ensureThread(as, ac)
	if err != nil {
		return nil, hostarch.NoAccess, err
	}

	// Write full state into the Mach thread.
	if err := c.writeState(th, ac); err != nil {
		if errors.Is(err, errNonCanonicalRsp) {
			// Non-canonical RSP: Linux delivers SIGBUS when
			// the traced child continues with a bad stack
			// pointer (SysretTest.BadRsp). Synthesize it
			// pre-resume with the RSP as the fault address.
			si := &linux.SignalInfo{}
			si.Signo = int32(linux.SIGBUS)
			si.Code = 2 // BUS_ADRERR
			si.SetAddr(uint64(ac.Regs.Rsp))
			return si, hostarch.NoAccess, platform.ErrContextSignal
		}
		if errors.Is(err, errNonCanonicalRip) {
			// Never resume the Mach thread with a non-canonical
			// RIP or FS/GS base (kernel panic, probed). Deliver
			// the SIGSEGV Linux raises on the faulting access;
			// the thread stays parked exactly as on a signal
			// return. Report the offending base as the fault
			// address so si_addr matches the #GP-ish fault.
			addr := uint64(ac.Regs.Rip)
			if !isCanonicalUserAddr(ac.Regs.Fs_base) {
				addr = ac.Regs.Fs_base
			} else if !isCanonicalUserAddr(ac.Regs.Gs_base) {
				addr = ac.Regs.Gs_base
			}
			si := &linux.SignalInfo{}
			si.Signo = int32(linux.SIGSEGV)
			si.Code = 2 // SEGV_ACCERR
			si.SetAddr(addr)
			return si, hostarch.NoAccess, platform.ErrContextSignal
		}
		return nil, hostarch.NoAccess, err
	}
	// Resume (pairs with create/exit suspensions; see comment above).
	resumeTime := time.Now()
	if err := hostunix.MachThreadResume(th); err != nil {
		if isDeadErr(err) {
			return nil, hostarch.NoAccess, errDeadTask
		}
		return nil, hostarch.NoAccess, err
	}
	// The resumed guest may execute FP instructions before its
	// next trap; ac/fpCache no longer mirror live thread FP.
	c.fpDirty = true

	// Block for the next exception on this thread, polling for interrupts.
	for {
		var msg []byte
		var thread hostunix.MachPort
		var excType, code int32
		var subcode int64
		var err error
		preSuspended := false
		interrupted := c.interrupted.Swap(false)
		// Explicit preemption (PreemptCPU/membarrier) shares the
		// quantum-expiry return path: park with ErrContextCPUPreempted
		// so the kernel aborts any rseq critical section.
		preempted := c.preempted.Swap(false)
		quantumExpired := !interrupted && (preempted || time.Since(resumeTime) > switchQuantum)
		if interrupted || quantumExpired {
			// Interrupt requested. Suspend first, then check the
			// port: a trap that raced with the interrupt may have
			// queued an exception message for th while we were
			// deciding to return. Returning ErrContextInterrupt
			// here would strand that message; the next Switch
			// would then consume it against unrelated kernel
			// state (e.g. a signal-delivery frame), corrupting
			// dispatch. After our suspend lands the guest cannot
			// generate new messages, so a zero-timeout poll after
			// it sees every message that can exist. If one is
			// queued, fall through and process it normally.
			c.suspendThread(th)
			preSuspended = true
			msg, thread, excType, code, subcode, err = p.recvException(0)
			if err != nil {
				if isTimeout(err) {
					if quantumExpired {
						// No trap raced us: report preemption
						// with the guest state read back. The
						// thread stays parked (suspend count 1)
						// exactly as on the interrupt path.
						if rerr := c.readState(th, ac, true); rerr != nil {
							return nil, hostarch.NoAccess, rerr
						}
						// Bare-TF step: the guest executed at
						// least one instruction this quantum
						// (TF could not be installed, so no #DB
						// arrived). Report the step trap;
						// Linux would deliver it after the
						// first insn, we deliver it after the
						// quantum, observable only as coarser
						// stepping granularity. No rip-change
						// check: a tight `jmp .` spin returns
						// to the same rip every quantum.
						if ac.SingleStep() {
							ac.Regs.Eflags &^= arch.X86TrapFlag
							si := &linux.SignalInfo{}
							si.Signo = int32(linux.SIGTRAP)
							si.Code = 2 // TRAP_TRACE
							si.SetAddr(uint64(ac.Regs.Rip))
							return si, hostarch.NoAccess, platform.ErrContextSignal
						}
						return nil, hostarch.NoAccess, platform.ErrContextCPUPreempted
					}
					si := &linux.SignalInfo{Signo: int32(platform.SignalInterrupt)}
					return si, hostarch.NoAccess, platform.ErrContextInterrupt
				}
				return nil, hostarch.NoAccess, err
			}
		} else {
			msg, thread, excType, code, subcode, err = p.recvException(machRcvTimeoutMs)
			if err != nil {
				if isTimeout(err) {
					continue
				}
				return nil, hostarch.NoAccess, err
			}
		}
		if thread != th {
			// Should not happen under excMu serialization (only th
			// is running). Park the foreign thread and fail this
			// exception so the kernel escalates (thread dies); log
			// loudly — this indicates a serialization bug.
			log.Warningf("machtrap: exception for thread %d while waiting on %d (exc=%d)", thread, th, excType)
			if fth := thread; fth != hostunix.MachPortNull {
				_ = hostunix.MachThreadSuspend(fth)
				_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), fth)
			}
			_ = p.sendReply(msg, retFail)
			continue
		}

		// Suspend first so the thread stays parked while the kernel
		// processes this outcome (see suspend-count model above).
		// Skipped when the interrupt path already suspended: the
		// suspend count must balance to exactly one park.
		if !preSuspended {
			c.suspendThread(th)
		}

		// Read full register state into ac. The flavor-8 FP
		// refresh (one Mach RPC, tens of microseconds) is deferred
		// until classification proves a non-syscall outcome: the
		// syscall dispatch below never reads FP from ac, writeFPState
		// compares against fpCache, and signal delivery re-enters
		// Switch which refreshes FP before any frame build that
		// reads it. Only BAD_INSTRUCTION can be a syscall trap;
		// every other exception kind takes the full FP read. The
		// skip also requires that the guest did not run since
		// the last FP fill (!fpDirty): resumed FP execution
		// diverges ac bytes from live thread state and the
		// kernel's lazy consumers (clone inheritance, signal
		// frames via PullFullState) read FP from ac.
		readFP := excType != hostunix.MachExcBadInstruction || c.fpDirty
		if err := c.readState(thread, ac, readFP); err != nil {
			_ = p.sendReply(msg, retFail)
			return nil, hostarch.NoAccess, err
		}

		switch excType {
		case hostunix.MachExcBadInstruction:
			// Classify by instruction bytes near rip (read
			// rip-5..rip+7 in the suspended guest task). Mach
			// delivers #UD, #GP and unmasked FP exceptions here
			// with codes that do not reliably distinguish them
			// (code=1 for #UD/#XM/syscall alike; code=13 observed
			// for #GP from hlt/in), so bytes are the primary signal:
			//   - 0f05 at rip-2: real syscall insn, rip advanced.
			//   - 0f0b at rip: loader-patched syscall site, rip at insn.
			//     (Genuine UD2 is byte-identical and is dispatched as a
			//     syscall for any rax: bounded divergence from Linux
			//     SIGILL, same class as the historical rax<512 case.)
			//   - SSE arithmetic (0F 5C..5F ending at rip): unmasked
			//     FP exception -> SIGFPE.
			//   - code==13: #GP (hlt, in/out) -> SIGSEGV.
			// Byte classification runs before the rax range check so
			// syscall(-1) and other out-of-range numbers at patched
			// sites dispatch to the kernel (ENOSYS) instead of dying
			// with SIGILL. When the byte read fails, fall back to
			// isSyscallTrap (previous behavior).
			var (
				b          []byte
				isSyscall  bool
				isPatched  bool
				isSSEArith bool
			)
			// Fast path: cached trap-site classification (see
			// addressSpace.sitePatched). Steady-state syscall loops
			// hit the same sites repeatedly; the cache spares a
			// vm_read+vm_deallocate pair per trap (measured
			// ~15us/call on the 1-CPU guest). Misses fall through
			// to byte classification: 4 bytes at rip-2..rip+2
			// (0f05 ending at rip for a real syscall insn, 0f0b
			// starting at rip for a patched site), widened only
			// for SSE classification off the syscall path.
			ripKey := uint64(ac.Regs.Rip)
			as.siteMu.Lock()
			isPatched = as.sitePatched[ripKey]
			as.siteMu.Unlock()
			if !isPatched {
				if task, terr := as.taskPort(); terr == nil {
					if bb, rerr := hostunix.MachVMRead(task, ripKey-2, 4); rerr == nil && len(bb) >= 4 {
						b = bb
						// bb[0]=rip-2, bb[1]=rip-1, bb[2]=rip, bb[3]=rip+1.
						isSyscall = bb[0] == 0x0f && bb[1] == 0x05
						isPatched = bb[2] == 0x0f && bb[3] == 0x0b
						if isPatched {
							as.siteMu.Lock()
							if as.sitePatched == nil {
								as.sitePatched = make(map[uint64]bool)
							}
							as.sitePatched[ripKey] = true
							as.siteMu.Unlock()
						}
					}
					if !isSyscall && !isPatched && b != nil {
						// Not a syscall: fall through to the wide
						// window for SSE classification (rare, and
						// only reached on the signal path).
						if bb, rerr := hostunix.MachVMRead(task, ripKey-5, 12); rerr == nil && len(bb) >= 12 {
							isSSEArith = isSSEArithmeticEnd(bb)
						}
					}
				}
			}
			if isSyscall || isPatched || (b == nil && isSyscallTrap(ac, code)) {
				// Single-step emulation: TF is stripped before
				// installing state (Mach #DB delivery panics
				// the kernel, probed), so the step trap for the
				// `syscall` instruction itself is synthesized
				// here: Linux reports SIGTRAP after the insn
				// completes, before the kernel executes the
				// syscall. Handing back ErrContextSignal with
				// rip past the insn and rax intact lets the
				// kernel deliver SIGTRAP; the syscall is then
				// re-entered on the next Switch because the
				// kernel restores rip-2/raw insn handling via
				// the signal frame path. To keep the syscall
				// from being lost, stash its number and
				// rewind rip to the insn start while reporting
				// rip past it in si_addr.
				if ac.SingleStep() {
					c.stepTrap = true
					c.stepOrigRax = ac.Regs.Rax
					c.stepPatched = isPatched
					if isPatched {
						// rip at insn; Linux si_addr is
						// the address after the insn.
						c.stepRip = uint64(ac.Regs.Rip) + 2
					} else {
						// Real syscall insn: rip already
						// past it.
						c.stepRip = uint64(ac.Regs.Rip)
					}
					ac.Regs.Orig_rax = ac.Regs.Rax
					_ = p.sendReply(msg, retHandled)
					si := &linux.SignalInfo{}
					si.Signo = int32(linux.SIGTRAP)
					si.Code = 2 // TRAP_TRACE
					si.SetAddr(c.stepRip)
					return si, hostarch.NoAccess, platform.ErrContextSignal
				}
				// A syscall trap proves the guest made progress
				// since any previous fault; forget the previous
				// fault so faultAccessType's repeat-fault write
				// heuristic cannot misfire on an unrelated later
				// fault at a reused address with the same rip
				// (e.g. the next test's memcmp at the same VA).
				c.mu.Lock()
				c.lastFaultAddr = 0
				c.lastFaultIP = 0
				c.mu.Unlock()
				// Orig_rax carries the number for SyscallNo().
				ac.Regs.Orig_rax = ac.Regs.Rax
				if isPatched {
					ac.Regs.Rip += 2
				}
				_ = p.sendReply(msg, retHandled)
				return nil, hostarch.NoAccess, nil
			}
			// Non-syscall BAD_INSTRUCTION: refresh FP into ac
			// before signaling; the kernel's signal path reads
			// FP from ac for the frame/sigreturn round trip.
			c.readFPState(thread, ac)
			_ = p.sendReply(msg, retHandled)
			si := &linux.SignalInfo{}
			si.SetAddr(uint64(ac.Regs.Rip))
			switch {
			case code == 13:
				// #GP: hlt, in/out and other privileged instructions
				// at CPL3 report SIGSEGV on Linux.
				si.Signo = int32(linux.SIGSEGV)
				si.Code = 2 // SEGV_ACCERR
			case isSSEArith:
				// Unmasked SSE arithmetic exception (#XM).
				si.Signo = int32(linux.SIGFPE)
				si.Code = 1 // FPE_FLTDIV (approximation)
			default:
				si.Signo = int32(linux.SIGILL)
				si.Code = 1 // ILL_ILLOPC
			}
			return si, hostarch.NoAccess, platform.ErrContextSignal

		case hostunix.MachExcBadAccess:
			_ = p.sendReply(msg, retHandled)
			faultAddr := hostarch.Addr(subcode)
			at := c.faultAccessType(faultAddr, hostarch.Addr(ac.Regs.Rip))
			si := &linux.SignalInfo{Signo: int32(linux.SIGSEGV)}
			si.Code = 1
			si.SetAddr(uint64(faultAddr))
			return si, at, platform.ErrContextSignal

		case hostunix.MachExcArithmetic:
			_ = p.sendReply(msg, retHandled)
			si := &linux.SignalInfo{Signo: int32(linux.SIGFPE)}
			si.Code = 1 // FPE_INTDIV
			si.SetAddr(uint64(ac.Regs.Rip))
			return si, hostarch.NoAccess, platform.ErrContextSignal

		case hostunix.MachExcBreakpoint:
			_ = p.sendReply(msg, retHandled)
			si := &linux.SignalInfo{Signo: int32(linux.SIGTRAP)}
			si.Code = 2 // TRAP_BRKPT
			si.SetAddr(uint64(ac.Regs.Rip))
			return si, hostarch.NoAccess, platform.ErrContextSignal

		default:
			// EXC_EMULATION/SOFTWARE/others: kill via SIGILL semantics.
			_ = p.sendReply(msg, retHandled)
			si := &linux.SignalInfo{Signo: int32(linux.SIGILL)}
			si.Code = 1
			si.SetAddr(uint64(ac.Regs.Rip))
			return si, hostarch.NoAccess, platform.ErrContextSignal
		}
	}
}

// faultAccessType mirrors ptrace's heuristic: execute iff fault==ip;
// write iff the same fault repeats immediately.
func (c *taskContext) faultAccessType(faultAddr, faultIP hostarch.Addr) hostarch.AccessType {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := hostarch.Read
	if faultAddr == faultIP {
		at.Execute = true
	}
	if c.lastFaultAddr == faultAddr && c.lastFaultIP == faultIP && c.lastFaultAddr != 0 {
		at.Write = true
	}
	c.lastFaultAddr = faultAddr
	c.lastFaultIP = faultIP
	return at
}

// suspendThread suspends th, tolerating dead-thread errors.
func (c *taskContext) suspendThread(th hostunix.MachPort) {
	if err := hostunix.MachThreadSuspend(th); err != nil && !isDeadErr(err) {
		log.Warningf("machtrap: thread_suspend(%d): %v", th, err)
	}
}

// isSyscallTrap decides whether a BAD_INSTRUCTION exception is a
// Linux syscall trap. GNU Mach reports the `syscall` instruction as
// EXC_BAD_INSTRUCTION code=1 with rip already advanced past the
// 2-byte insn and rax holding the (positive) Linux syscall number.
// Real bad instructions (ud2) also report code=1 but rip points AT
// the insn and rax is arbitrary guest state. We cannot distinguish
// by exception fields alone; rax range is the practical filter:
// Linux x86-64 syscall numbers are < 512 (and < 2^31). A ud2 with
// rax accidentally in range would be misreported as a syscall with
// a bogus number, which the Sentry answers ENOSYS and resumes past
// rip — diverging from Linux SIGILL, but only for crafted code.
// Acceptable for B1; B2/loader can refine with vm_read of insn bytes
// at rip-2 when needed.
// isSSEArithmeticEnd reports whether an SSE arithmetic
// instruction (0F 5C..5F: subps/addps/mulps/divps and their
// scalar/packed-double forms, with optional F2/F3/66 prefix or
// REX) ends at rip (bb[5] in a window starting at rip-5) or
// starts at rip. Mach reports rip after the faulting instruction
// for some #XM traps and at it for others, so check both.
// Layouts ending at rip:
//
//	0F 5x ModRM          (bb[2]=0F, bb[3]=5x)
//	prefix/REX 0F 5x ModRM (bb[1]=0F, bb[2]=5x)
//
// Layouts starting at rip:
//
//	0F 5x ModRM          (bb[5]=0F, bb[6]=5x)
//	prefix 0F 5x ModRM   (bb[6]=0F, bb[7]=5x)
//
// Such instructions only trap here when the corresponding FP
// exception is unmasked, hence SIGFPE.
func isSSEArithmeticEnd(bb []byte) bool {
	if len(bb) < 8 {
		return false
	}
	if bb[2] == 0x0f && bb[3] >= 0x5c && bb[3] <= 0x5f {
		return true
	}
	if bb[1] == 0x0f && bb[2] >= 0x5c && bb[2] <= 0x5f {
		return true
	}
	if bb[5] == 0x0f && bb[6] >= 0x5c && bb[6] <= 0x5f {
		return true
	}
	if bb[6] == 0x0f && bb[7] >= 0x5c && bb[7] <= 0x5f {
		return true
	}
	return false
}

func isSyscallTrap(ac *arch.Context64, code int32) bool {
	if code != 1 {
		return false
	}
	rax := ac.Regs.Rax
	return rax < 512
}

// PullFullState implements platform.Context.PullFullState. Switch
// eagerly fills ac on every return, so there is nothing lazy to pull.
func (c *taskContext) PullFullState(as platform.AddressSpace, ac *arch.Context64) error {
	return nil
}

// FullStateChanged implements platform.Context.FullStateChanged.
// No-op: Switch always writes the full ac state on entry.
func (c *taskContext) FullStateChanged() {}

// Interrupt implements platform.Context.Interrupt.
func (c *taskContext) Interrupt() {
	c.interrupted.Store(true)
	c.interrupt.NotifyInterrupt()
}

// Preempt implements platform.Context.Preempt.
func (c *taskContext) Preempt() { c.preempt() }

// preempt requests that Switch return ErrContextCPUPreempted at
// the next poll slice (rseq abort / membarrier semantics).
func (c *taskContext) preempt() {
	c.preempted.Store(true)
	c.interrupt.NotifyInterrupt()
}

// Release implements platform.Context.Release. Terminates the Mach
// thread if bound; the task itself is owned by the address space.
func (c *taskContext) Release() {
	if th := c.threadPort(); th != hostunix.MachPortNull {
		_ = hostunix.MachThreadTerminate(th)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), th)
		c.thread.Store(hostunix.MachPortNull)
		c.threadAS.Store(nil)
	}
}

// PrepareSleep implements platform.Context.PrepareSleep.
func (c *taskContext) PrepareSleep() {}

// PrepareUninterruptibleSleep implements platform.Context.PrepareUninterruptibleSleep.
func (c *taskContext) PrepareUninterruptibleSleep() {}

// PrepareStop implements platform.Context.PrepareStop.
func (c *taskContext) PrepareStop() {}

// PrepareExecve implements platform.Context.PrepareExecve. The
// kernel switches MM (new address space) for execve; the bound
// thread belongs to the old task. Release it so the next Switch in
// the new MM creates a fresh thread. (Context identity persists
// across execve in the task loop.)
func (c *taskContext) PrepareExecve() {
	c.mu.Lock()
	c.lastFaultAddr = 0
	c.lastFaultIP = 0
	c.mu.Unlock()
	if th := c.threadPort(); th != hostunix.MachPortNull {
		_ = hostunix.MachThreadTerminate(th)
		_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), th)
		c.thread.Store(hostunix.MachPortNull)
		c.threadAS.Store(nil)
	}
}

// PrepareExit implements platform.Context.PrepareExit.
func (c *taskContext) PrepareExit() {}

// LastCPUNumber implements platform.Context.LastCPUNumber.
func (c *taskContext) LastCPUNumber() int32 { return 0 }

// ---------------------------------------------------------------------
// Register translation between arch.Context64 and Mach thread state.
// ---------------------------------------------------------------------

// writeState writes ac (GPRs + FS/GS bases + FP) into the Mach thread.
func (c *taskContext) writeState(th hostunix.MachPort, ac *arch.Context64) error {
	if !isCanonicalUserAddr(uint64(ac.Regs.Rip)) {
		return errNonCanonicalRip
	}
	if !isCanonicalUserAddr(uint64(ac.Regs.Rsp)) {
		return errNonCanonicalRsp
	}
	// EFLAGS.TF must never reach the Mach thread: delivering a
	// single-step exception costs GNU Mach a double-fault panic
	// (probed on the guest), so the sentry emulates single-step
	// itself instead of installing TF. Strip TF from what we
	// install; the guest-visible TF bit lives in ac and is
	// re-asserted by the emulation path in Switch.
	st := machStateFromArch(ac)
	st.Rfl &^= arch.X86TrapFlag
	st.CS = c.platform.userCS
	st.SS = c.platform.userSS
	// Fast path: thread state already equals st (common on
	// preemption/interrupt re-entry, where ac is the unchanged
	// readback state). The thread has been parked since readback
	// and only Switch writes its state, so equality is stable.
	if c.stateValid && c.stateThread == th && c.lastState == st {
		// GPRs already in place; fall through to FS/GS check.
	} else if err := hostunix.MachThreadSetState(th, hostunix.I386ThreadStateFlavor,
		unsafe.Pointer(&st), hostunix.MachThreadState64Count); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	} else {
		c.stateThread = th
		c.stateValid = true
		c.lastState = st
	}
	// A non-canonical FS or GS base panics the Mach kernel on the
	// next segment-base load at resume (probed on the guest), so
	// reject it here exactly like non-canonical RIP: the guest
	// address is unusable, there is no safe base to install.
	if !isCanonicalUserAddr(ac.Regs.Fs_base) || !isCanonicalUserAddr(ac.Regs.Gs_base) {
		return errNonCanonicalRip
	}
	// FS/GS bases (flavor 7). SetTLS zeroes Fs selector in ac; Mach
	// only cares about bases. Skipped when unchanged since the last
	// write/readback for this thread: TLS bases are set once by
	// arch_prctl and sentry-mediated updates always flow through
	// ac before Switch, so equality here implies the thread
	// already carries these bases. (A guest WRFSBASE would change
	// only the thread; readState's get_state below still picks it
	// up into ac, keeping the two coherent.)
	fsgs := [2]uint64{ac.Regs.Fs_base, ac.Regs.Gs_base}
	if !(c.fsgsValid && c.fsgsThread == th && c.lastFSGS == fsgs) {
		var fsgs4 [4]uint64
		fsgs4[0] = fsgs[0]
		fsgs4[1] = fsgs[1]
		if err := hostunix.MachThreadSetState(th, machFSGSBaseFlavor,
			unsafe.Pointer(&fsgs4[0]), machFSGSBaseCount); err != nil {
			if isDeadErr(err) {
				return errDeadTask
			}
			return err
		}
		c.fsgsThread = th
		c.fsgsValid = true
		c.lastFSGS = fsgs
	}
	// FP state (flavor 8, XFP layout). Best-effort for B1: translate
	// the FXSAVE prefix; extended XSTATE components are carried in
	// the i386_xfp_save header/extended area by direct byte copy of
	// the overlapping prefix (see fpStateToMach).
	if err := c.writeFPState(th, ac); err != nil && !isDeadErr(err) {
		// Non-fatal for integer-only guests; log once per call site
		// would spam, so only debug-log.
		log.Debugf("machtrap: write FP state failed: %v", err)
	}
	return nil
}

// readState reads the Mach thread's full state into ac. When
// readFP is false the flavor-8 FP refresh is skipped: ac keeps
// its existing FP bytes (exact after a valid cache fill or a
// thread-parked interval) and fpCache stays valid. Callers pass
// readFP=false only for syscall traps, whose expedited dispatch
// never reads FP from ac; signal and ptrace paths pass the full
// read so ac mirrors live guest FP state before frame build.
func (c *taskContext) readState(th hostunix.MachPort, ac *arch.Context64, readFP bool) error {
	// TF is stripped before installing state (Mach #DB panics),
	// so the thread readback never carries it. Preserve the
	// guest-visible TF bit from ac across the readback; the
	// emulation in Switch consumes and clears it.
	keepTF := ac.SingleStep()
	var st hostunix.MachThreadState64
	count := uint32(hostunix.MachThreadState64Count)
	if err := hostunix.MachThreadGetState(th, hostunix.I386ThreadStateFlavor,
		unsafe.Pointer(&st), &count); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	}
	archFromMachState(&st, ac)
	if keepTF {
		ac.Regs.Eflags |= arch.X86TrapFlag
	}
	c.stateThread = th
	c.stateValid = true
	c.lastState = st

	var fsgs [4]uint64
	count = 4
	if err := hostunix.MachThreadGetState(th, machFSGSBaseFlavor,
		unsafe.Pointer(&fsgs[0]), &count); err == nil {
		ac.SetTLS(uintptr(fsgs[0]))
		ac.SetGS(uintptr(fsgs[1]))
		c.fsgsThread = th
		c.fsgsValid = true
		c.lastFSGS = [2]uint64{fsgs[0], fsgs[1]}
	} else if isDeadErr(err) {
		return errDeadTask
	}
	// FP: best-effort (see writeFPState), skipped on the
	// expedited syscall path (readFP=false).
	if readFP {
		c.readFPState(th, ac)
	}
	return nil
}

func machStateFromArch(ac *arch.Context64) hostunix.MachThreadState64 {
	r := &ac.Regs
	return hostunix.MachThreadState64{
		R8: r.R8, R9: r.R9, R10: r.R10, R11: r.R11,
		R12: r.R12, R13: r.R13, R14: r.R14, R15: r.R15,
		RDI: r.Rdi, RSI: r.Rsi, RBP: r.Rbp,
		RSP: r.Rsp, RBX: r.Rbx, RDX: r.Rdx, RCX: r.Rcx, RAX: r.Rax,
		RIP: r.Rip,
		CS:  uint32(r.Cs),
		Rfl: r.Eflags,
		// GNU Mach ignores Rsp on set; Ursp is authoritative.
		Ursp: r.Rsp,
		SS:   uint32(r.Ss),
	}
}

func archFromMachState(st *hostunix.MachThreadState64, ac *arch.Context64) {
	r := &ac.Regs
	r.R8, r.R9, r.R10, r.R11 = st.R8, st.R9, st.R10, st.R11
	r.R12, r.R13, r.R14, r.R15 = st.R12, st.R13, st.R14, st.R15
	r.Rdi, r.Rsi, r.Rbp = st.RDI, st.RSI, st.RBP
	r.Rbx, r.Rdx, r.Rcx, r.Rax = st.RBX, st.RDX, st.RCX, st.RAX
	r.Rip = st.RIP
	r.Cs = uint64(st.CS)
	r.Eflags = st.Rfl
	// Mach reports Rsp=0; user SP is in Ursp.
	r.Rsp = st.Ursp
	r.Ss = uint64(st.SS)
	// Linux syscall ABI: on return from `syscall`, rcx clobbered with
	// rip. Mach already advanced rip past the insn and (observed)
	// leaves rcx unchanged. The kernel task loop does not depend on
	// rcx at syscall entry, but guest libc after a raw syscall may
	// expect rcx=return-rip for its own bookkeeping? Linux guarantees
	// rcx=rip after syscall. Normalize: if this was a syscall trap the
	// caller (Switch) filled Orig_rax; set rcx=rip here only when the
	// preceding insn was syscall — we approximate by setting rcx=rip
	// whenever rax was a valid syscall number on entry. Cheap check:
	// caller sets Orig_rax right after readState; do it in Switch
	// instead. (Left as-is here.)
}

// ---------------------------------------------------------------------
// FP state translation (Mach i386_xfp_save <-> XSAVE bytes).
//
// Mach flavor 8 returns `i386_xfloat_state`: {fpkind, initialized,
// exc_status, fp_save_kind, hw_state[]} where hw_state is an
// `i386_xfp_save` (packed): the 512-byte legacy FXSAVE area (same
// layout as XSAVE's first 512 bytes: fcw/fsw/ftw/fop/fip/fdp/mxcsr/
// mxcsr_mask, then x87 regs, then 16 XMM regs, then padding), then
// the 64-byte XFP header {xfp_features, xcomp_bv, reserved[6]} at
// the offset where XSAVE keeps its own header {xstate_bv, xcomp_bv,
// reserved}, then the extended area in the standard non-compacted
// component layout starting at offset 576. gVisor's fpu.State is a
// raw non-compacted XSAVE buffer, so translation is essentially a
// byte copy of the overlapping regions, with zero-fill elsewhere
// so no host or stale guest state leaks across translations.
//
// Probed on the GNU Mach 1.8 kernel in the test guest: flavor 8
// thread_get_state on a suspended thread requires the exact kernel
// state size as the in-count (212 words = 16B header + 832B hw_state
// on the FX-8350 test host: 512 legacy + 64 header + 256B YMM), and
// returns an all-zero buffer even for threads that have executed
// SSE instructions (mxcsr reads back 0); thread_set_state accepts
// buffers but discards them. Flavor 2 (legacy FLOAT_STATE) behaves
// the same. In other words this kernel does not expose FP state
// through thread state at all. Guest FP state therefore lives in
// the Mach thread itself across suspend/resume, which is correct
// for the syscall loop: the thread is never overwritten with state
// from another context. The exceptions are exec (fresh thread gets
// kernel-default FP state, matching loader defaults), signal frame
// FP restoration, and ptrace FP access, which cannot be honored on
// such a kernel.
//
// We therefore probe kernel support lazily on first use (a get_state
// with the computed exact count on a suspended thread whose hw_state
// must contain a plausible fcw/mxcsr). If unsupported, FP get/set
// are no-ops. If supported, full translation below applies. The
// probe result is cached on the platform.
//
// If the XSAVE buffer uses compacted format (xcomp_bv bit 63 set),
// extended component offsets differ from Mach's non-compacted
// layout; in that case only the legacy area and header are
// translated and extended state is zeroed. gVisor's ptrace-derived
// buffers are non-compacted, so this is not expected in practice.
// ---------------------------------------------------------------------

const (
	// machXFloatHdrBytes is the size of the i386_xfloat_state header
	// (fpkind, initialized, exc_status, fp_save_kind) preceding
	// hw_state.
	machXFloatHdrBytes = 16
	// machXFPLegacyBytes is the FXSAVE-compatible legacy area size.
	machXFPLegacyBytes = 512
	// machXFPHeaderBytes is the size of the xstate header stored at
	// offset 512 in both XSAVE and i386_xfp_save layouts.
	machXFPHeaderBytes = 64
	// machXFPExtendedOff is the offset of extended components in
	// both layouts (legacy + header).
	machXFPExtendedOff = machXFPLegacyBytes + machXFPHeaderBytes
	// xcompCompactedBit is bit 63 of xcomp_bv: XSAVEOPT compacted
	// component layout.
	xcompCompactedBit = uint64(1) << 63
)

// fpExtendedDiverges reports whether src's extended XSAVE
// components (past the 512-byte legacy area) are nonzero or the
// header claims extended state, i.e. XRSTOR seeding is needed.
// A zeroed/default extended area needs only the FXRSTOR path.
func fpExtendedDiverges(src []byte) bool {
	if len(src) <= machXFPLegacyBytes {
		return false
	}
	// Header xstate_bv bits 2.. (AVX and wider) set?
	if len(src) >= machXFPLegacyBytes+8 {
		bv := uint64(src[machXFPLegacyBytes]) | uint64(src[machXFPLegacyBytes+1])<<8 |
			uint64(src[machXFPLegacyBytes+2])<<16 | uint64(src[machXFPLegacyBytes+3])<<24 |
			uint64(src[machXFPLegacyBytes+4])<<32 | uint64(src[machXFPLegacyBytes+5])<<40 |
			uint64(src[machXFPLegacyBytes+6])<<48 | uint64(src[machXFPLegacyBytes+7])<<56
		if bv&^uint64(0x3) != 0 {
			return true
		}
	}
	for _, b := range src[machXFPExtendedOff:] {
		if b != 0 {
			return true
		}
	}
	return false
}

// defaultFPImage is the canonical untouched-FPU state (hardware
// FXSAVE defaults captured from a fresh fpu.State), substituted
// when the Mach kernel reports an all-zero FP save area for a
// thread that has not executed FP instructions yet (probed:
// flavor-8 get returns zeros with fpkind=0 in that case). Guarded
// by platform init order: initialized lazily under excMu via
// defaultFP().
var defaultFP []byte

func defaultFPImage() []byte {
	if defaultFP == nil {
		st := fpu.NewState()
		defaultFP = append([]byte(nil), st.Slice()...)
	}
	return defaultFP
}

func fpAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// getMachFP reads the thread's flavor-8 FP state and returns the
// hw_state bytes (without the 16-byte xfloat header), normalized:
// an all-zero save area (FPU untouched) is reported as the default
// image. count is the kernel-reported state size in words.
func (p *platformImpl) getMachFP(th hostunix.MachPort) (hw []byte, count uint32, err error) {
	buf := make([]byte, int(p.fpCount.Load())*4)
	count = p.fpCount.Load()
	if err := hostunix.MachThreadGetState(th, machXFloatFlavor, unsafe.Pointer(&buf[0]), &count); err != nil {
		return nil, 0, err
	}
	hw = buf[machXFloatHdrBytes:]
	if fpAllZero(hw) {
		def := defaultFPImage()
		out := make([]byte, len(hw))
		copy(out, def)
		return out, count, nil
	}
	return hw, count, nil
}

// fpStateSupported reports whether the Mach kernel exposes FP state
// via flavor 8, probing lazily on first use. th must be a suspended
// thread (get_state on a running thread is not supported by GNU
// Mach for most flavors). srcLen is the XSAVE buffer length used to
// compute the candidate exact state count: the Mach buffer is the
// 16-byte xfloat header plus an hw_state of the same size as the
// XSAVE buffer (both are legacy + header + extended components).
func (p *platformImpl) fpStateSupported(th hostunix.MachPort, srcLen int) bool {
	// Fast path after probing. ConcurrencyCount==1 serializes
	// Switch, so concurrent probing is not expected, but guard
	// anyway: if another goroutine is probing, report unsupported
	// for this call rather than racing the stores below.
	if p.fpProbed.Load() {
		return p.fpSupported.Load()
	}
	if !p.fpProbing.CompareAndSwap(false, true) {
		return false
	}
	defer p.fpProbing.Store(false)
	inCount := uint32((machXFloatHdrBytes + srcLen) / 4)
	count := inCount
	buf := make([]byte, int(count)*4)
	if err := hostunix.MachThreadGetState(th, machXFloatFlavor, unsafe.Pointer(&buf[0]), &count); err != nil {
		if isDeadErr(err) {
			// Transient: the thread tied to this first call died
			// (e.g. exec teardown). Do not latch unsupported;
			// retry the probe on a later Switch.
			return false
		}
		p.fpSupported.Store(false)
		p.fpProbed.Store(true)
		log.Infof("machtrap: Mach kernel does not expose FP thread state (get_state flavor %d: %v); FP state stays resident in guest threads", machXFloatFlavor, err)
		return false
	}
	// GNU Mach 1.8 flavor-8 semantics (probed on the guest): get
	// succeeds and reports live FP state once the thread has
	// executed FP instructions, but returns an all-zero buffer
	// for a thread that has not touched the FPU yet, and set is
	// silently ignored (accepted, readback stays zero, resumed
	// thread observes default state). So: supported iff get
	// succeeds; all-zero reads mean "hardware default" and are
	// translated by readFPState; writes go through seedFPState's
	// FXRSTOR stub because set_state cannot install FP state.
	_ = buf
	supported := true
	// Store the in-count we probed with: that is the exact size
	// the kernel requires on subsequent get calls. (The
	// out-count in count may legitimately differ.)
	p.fpCount.Store(inCount)
	p.fpSupported.Store(supported)
	p.fpProbed.Store(true)
	return supported
}

// xsaveCompacted reports whether the XSAVE buffer header at offset
// 512 has the compacted-layout bit set in xcomp_bv.
func xsaveCompacted(src []byte) bool {
	if len(src) < machXFPLegacyBytes+16 {
		return false
	}
	off := machXFPLegacyBytes + 8 // xcomp_bv follows xstate_bv
	xcomp := uint64(src[off]) | uint64(src[off+1])<<8 | uint64(src[off+2])<<16 | uint64(src[off+3])<<24 |
		uint64(src[off+4])<<32 | uint64(src[off+5])<<40 | uint64(src[off+6])<<48 | uint64(src[off+7])<<56
	return xcomp&xcompCompactedBit != 0
}

// normalizeFP returns the image to compare/install for ac's FP
// buffer: an all-zero buffer (fresh context that never had FP
// read into it) means the default image.
func normalizeFP(src []byte) []byte {
	if fpAllZero(src) {
		out := make([]byte, len(src))
		copy(out, defaultFPImage())
		return out
	}
	return src
}

// writeFPState installs ac's FP state into the Mach thread when
// it diverges from the thread's current FP state. Flavor-8
// set_state is silently ignored by GNU Mach (probed), so the
// install runs a 5-byte FXRSTOR stub in the guest thread itself
// (seedFPState): sigreturn restore, fork inheritance, and ptrace
// SETFPREGS all funnel through here. The common case (ac FP
// identical to the thread's, e.g. straight-line syscall loops)
// costs one flavor-8 get and no seeding. Caller holds excMu.
func (c *taskContext) writeFPState(th hostunix.MachPort, ac *arch.Context64) error {
	fp := ac.FloatingPointData()
	if fp == nil || len(*fp) == 0 {
		return nil
	}
	src := normalizeFP(fp.Slice())
	if !c.platform.fpStateSupported(th, len(src)) {
		return nil
	}
	// No valid cache: ac FP may be stale (never refreshed from
	// the Mach thread) and the Mach thread is ground truth —
	// seeding a stale default image over live guest FP state
	// would lose registers the guest set since the last
	// readback. The exception is a freshly bound thread
	// (fpAcAuthoritative): its Mach thread carries only
	// kernel-default FP state, while ac holds the image the
	// kernel deliberately constructed for this context (the
	// cloned parent image at fork, loader defaults at execve),
	// so seed ac instead of refreshing from the virgin thread.
	if !c.fpCacheValid || c.fpCacheThread != th {
		if c.fpAcAuthoritative {
			c.fpAcAuthoritative = false
			if bytes.Equal(src, defaultFPImage()) {
				// Virgin thread defaults already match; nothing
				// to install, but ac is now established as the
				// thread image for future comparisons.
				c.fpCache = append(c.fpCache[:0], src...)
				c.fpCacheThread = th
				c.fpCacheValid = true
				return nil
			}
			if err := c.seedFPState(th, src); err != nil {
				return err
			}
			c.fpCache = append(c.fpCache[:0], src...)
			c.fpCacheThread = th
			c.fpCacheValid = true
			return nil
		}
		c.readFPState(th, ac)
		return nil
	}
	// Fast path: identical FP was resident at the last readState
	// or seed for this thread, and the kernel did not modify ac
	// since (sigreturn/ptrace would have changed the bytes).
	if bytes.Equal(c.fpCache, src) {
		return nil
	}
	hw, _, err := c.platform.getMachFP(th)
	if err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	}
	// Compare over the overlap; a zeroed Mach extended area
	// (kernel reports only part of the XSAVE size) must not
	// force seeding when the guest-visible legacy state matches
	// and the guest ac extended area is also zero/default.
	n := min(len(src), len(hw))
	if bytes.Equal(src[:n], hw[:n]) {
		c.fpCache = append(c.fpCache[:0], src...)
		c.fpCacheThread = th
		c.fpCacheValid = true
		return nil
	}
	if err := c.seedFPState(th, src); err != nil {
		return err
	}
	c.fpCache = append(c.fpCache[:0], src...)
	c.fpCacheThread = th
	c.fpCacheValid = true
	return nil
}

// fpScratchBase is the fixed VA of the FP seed scratch pages in
// every guest Mach task. Mach's anywhere allocation landed inside
// the guest executable image tail (0x47e000 for a 0x400000-based
// static binary, overlapping .fini), so the VA is pinned far
// above the guest stack top where the Sentry's VA allocator
// never allocates. If a guest MAP_FIXED lands there anyway, the
// per-seed readback verification detects the loss and the pages
// are remapped.
const fpScratchBase = 0x0000600000000000

// fpSeedStub is the FXRSTOR64 stub run in the guest thread to
// install FP state: fxrstor64 (%rax); int3. The buffer page holds
// a 512-byte FXSAVE image built from ac's legacy area. Extended
// XSAVE components (YMM/ZMM/opmask upper state) are not restored
// by FXRSTOR and are not seeded here; that divergence is accepted
// until an XRSTOR path is probed on GNU Mach.
var fpSeedStub = []byte{0x48, 0x0F, 0xAE, 0x08, 0xCC}

// fpSeedStubX is the XRSTOR64 stub run in the guest thread to
// install extended FP state: mov $0x7,%eax; xor %edx,%edx;
// xrstor64 (%rbx); int3. Probed on the guest host (FX-8350, AVX
// present): xrstor64 with EAX=EDX=0 restores nothing (the
// zero mask selects no components), while EAX=0x7,EDX=0 with a
// valid non-compacted buffer restores YMM state correctly,
// natively and under machtrap. EAX=0x7 selects x87+SSE+AVX;
// wider masks (ZMM/opmask bits 5-7) fault on this CPU without
// AVX-512, so they are masked out by fpExtendedMask below.
var fpSeedStubX = []byte{
	0xB8, 0x07, 0x00, 0x00, 0x00, // mov $7, %eax
	0x31, 0xD2, // xor %edx, %edx
	0x48, 0x0F, 0xAE, 0x2B, // xrstor64 (%rbx)
	0xCC, // int3
}

// fpXstateBufPages is the number of scratch pages the XRSTOR
// image may span. The guest fpu.State is sized by the host CPU
// (832B on the FX-8350: 512 legacy + 64 header + 256 YMM), well
// within one page, but size the buffer for larger XSAVE areas
// (ZMM/opmask runs to ~2.7KB) so seeding stays correct there.
const fpXstateBufPages = 4

// fpScratch ensures the platform FP seed backing file exists and
// returns its write-object port. GNU Mach rejects vm_write to
// anonymous objects in another task (EINVAL, probed) and vm_map
// of anonymous pages by task port, so the scratch lives in a
// host file io_map'ed shared into each guest task (the same
// mechanism MapFile uses): the Sentry updates stub/buffer bytes
// with ordinary file writes, visible coherently in the guest
// task. Caller holds excMu.
func (p *platformImpl) fpScratch() (hostunix.MachPort, error) {
	if p.fpScratchFile != nil {
		return p.fpScratchObj, nil
	}
	if p.fpScratchErr != nil {
		return 0, p.fpScratchErr
	}
	fail := func(err error) (hostunix.MachPort, error) {
		p.fpScratchErr = err
		return 0, err
	}
	f, err := os.CreateTemp("", "gvisor-fpseed-*")
	if err != nil {
		return fail(fmt.Errorf("fp scratch create: %w", err))
	}
	if err := f.Truncate((1 + fpXstateBufPages) * hostarch.PageSize); err != nil {
		f.Close()
		return fail(fmt.Errorf("fp scratch truncate: %w", err))
	}
	if _, err := f.WriteAt(fpSeedStub, 0); err != nil {
		f.Close()
		return fail(fmt.Errorf("fp scratch stub write: %w", err))
	}
	if _, err := f.WriteAt(fpSeedStubX, int64(hostarch.PageSize)); err != nil {
		f.Close()
		return fail(fmt.Errorf("fp scratch xstub write: %w", err))
	}
	// The mapping keeps the object alive; unlink so no litter
	// remains if the Sentry dies.
	os.Remove(f.Name())
	port, err := hostunix.MachIOGetdport(int(f.Fd()))
	if err != nil {
		f.Close()
		return fail(fmt.Errorf("fp scratch dport: %w", err))
	}
	_, wt, err := hostunix.MachIOmap(port)
	_ = hostunix.MachPortDeallocate(hostunix.MachTaskSelf(), port)
	if err != nil {
		f.Close()
		return fail(fmt.Errorf("fp scratch io_map: %w", err))
	}
	p.fpScratchFile = f
	p.fpScratchObj = wt
	return wt, nil
}

// seedFPState installs src's legacy FP image into th by running
// fpSeedStub in the thread. th must be parked (suspend count 1)
// under excMu; on return the thread is parked again at count 1
// with its saved GPR state restored, so the caller's resume
// proceeds normally. The scratch pages are file-backed shared
// mappings in the guest Mach task, outside the Sentry address
// space (fpScratch); stub bytes are re-verified before each use
// because the guest shares the task and could overwrite them.
func (c *taskContext) seedFPState(th hostunix.MachPort, src []byte) error {
	p := c.platform
	as := c.threadAS.Load()
	if as == nil {
		return fmt.Errorf("machtrap: seedFPState without address space")
	}
	task, err := as.taskPort()
	if err != nil {
		return err
	}
	obj, err := p.fpScratch()
	if err != nil {
		return err
	}
	// Scratch layout in the backing file (1 stub page + buffer
	// pages): [0] FXRSTOR stub, [1] XRSTOR stub, [2..] buffer.
	// Existing deployments mapped only 2 pages (stub+legacy
	// buffer); the buffer now starts at page 2 so the XRSTOR
	// stub has its own page without aliasing the buffer.
	bufOff := int64(2 * hostarch.PageSize)
	scratchPages := uint64(2 + fpXstateBufPages)
	ensureScratch := func() error {
		if as.fpStubAddr == fpScratchBase {
			if b, rerr := hostunix.MachVMRead(task, as.fpStubAddr, uint64(len(fpSeedStub))); rerr == nil && bytes.Equal(b, fpSeedStub) {
				if b2, rerr2 := hostunix.MachVMRead(task, as.fpStubAddr+hostarch.PageSize, uint64(len(fpSeedStubX))); rerr2 == nil && bytes.Equal(b2, fpSeedStubX) {
					return nil
				}
			}
		}
		// (Re)map: clear any occupant first (vm_map fixed fails
		// on occupied ranges on GNU Mach).
		_ = hostunix.MachVMDeallocate(task, fpScratchBase, scratchPages*hostarch.PageSize)
		base, err := hostunix.MachVMMap(task, fpScratchBase, scratchPages*hostarch.PageSize, 0, false,
			obj, 0, false, hostunix.VMProtAll, hostunix.VMProtAll, hostunix.VMInheritNone)
		if err != nil {
			return fmt.Errorf("seed scratch map: %w", err)
		}
		if base != fpScratchBase {
			return fmt.Errorf("seed scratch map at %#x, want %#x", base, uint64(fpScratchBase))
		}
		as.fpStubAddr = base
		as.fpBufAddr = base + 2*hostarch.PageSize
		return nil
	}
	if err := ensureScratch(); err != nil {
		return err
	}
	// Stage the image in the buffer pages. Extended components
	// beyond the legacy area are seeded via XRSTOR (EAX=7 mask
	// covers x87+SSE+AVX); with no extended divergence the
	// legacy image alone suffices for FXRSTOR, but the full
	// buffer is staged either way so one code path serves both.
	img := make([]byte, fpXstateBufPages*hostarch.PageSize)
	copy(img, src)
	if _, err := p.fpScratchFile.WriteAt(img, bufOff); err != nil {
		return fmt.Errorf("seed buf write: %w", err)
	}
	useX := fpExtendedDiverges(src)
	stubAddr := as.fpStubAddr
	stubLen := uint64(len(fpSeedStub))
	if useX {
		stubAddr = as.fpStubAddr + hostarch.PageSize
		stubLen = uint64(len(fpSeedStubX))
	}
	// Save current GPR state, point rip/rax at the stub, run to
	// the int3, then restore. Mirrors the Switch suspend model:
	// resume (1->0), exception parks the thread, explicit suspend
	// + handled reply leave it parked at count 1.
	var saved hostunix.MachThreadState64
	count := uint32(hostunix.MachThreadState64Count)
	if err := hostunix.MachThreadGetState(th, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&saved), &count); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	}
	st := saved
	st.RIP = stubAddr
	st.RAX = as.fpBufAddr
	st.RBX = as.fpBufAddr
	st.RCX = stubAddr + stubLen - 1 // int3 rip for sanity checks
	if err := hostunix.MachThreadSetState(th, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&st), hostunix.MachThreadState64Count); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return fmt.Errorf("seed set_state stub: %w", err)
	}
	if err := hostunix.MachThreadResume(th); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	}
	msg, eth, excType, _, _, err := p.recvException(1000)
	if err != nil {
		return fmt.Errorf("machtrap: FP seed recv: %w", err)
	}
	c.suspendThread(th)
	_ = eth
	if excType != hostunix.MachExcBreakpoint {
		_ = p.sendReply(msg, retFail)
		// Restore state so the failure is not compounded.
		_ = hostunix.MachThreadSetState(th, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&saved), hostunix.MachThreadState64Count)
		return fmt.Errorf("machtrap: FP seed unexpected exception %d", excType)
	}
	_ = p.sendReply(msg, retHandled)
	// Restore the guest GPR state (FP effect of FXRSTOR remains).
	if err := hostunix.MachThreadSetState(th, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&saved), hostunix.MachThreadState64Count); err != nil {
		if isDeadErr(err) {
			return errDeadTask
		}
		return err
	}
	{
		var chk hostunix.MachThreadState64
		cc := uint32(hostunix.MachThreadState64Count)
		if herr := hostunix.MachThreadGetState(th, hostunix.I386ThreadStateFlavor, unsafe.Pointer(&chk), &cc); herr == nil {
		} else {
		}
	}
	c.stateValid = false // GPR cache no longer describes the thread
	return nil
}

func (c *taskContext) readFPState(th hostunix.MachPort, ac *arch.Context64) {
	fp := ac.FloatingPointData()
	if fp == nil || len(*fp) == 0 {
		return
	}
	dst := fp.Slice()
	if !c.platform.fpStateSupported(th, len(dst)) {
		return
	}
	hw, _, err := c.platform.getMachFP(th)
	if err != nil {
		return
	}
	clear(dst)
	copy(dst, hw)
	// Refresh the write-side compare cache: ac now mirrors the
	// thread, so a kernel-side ac modification (sigreturn,
	// ptrace) is detected by inequality at the next write. The
	// thread image is established, so a later cache miss may
	// again treat ac as potentially stale.
	c.fpAcAuthoritative = false
	c.fpCache = append(c.fpCache[:0], dst...)
	c.fpCacheThread = th
	c.fpCacheValid = true
	c.fpDirty = false
}

// ---------------------------------------------------------------------
// Exception message receive/reply (GNU Mach native layout, probed).
//
// Request (112B): mach_msg_header_t with 8-byte port unions
// (bits, size, remote+pad, local+pad, seqno, id=2400), then sixteen
// bytes of kernel preamble {0, 2400, type, 1, thread, 0, type, 1},
// then per-field {type, 1, value, pad} groups: task, exception,
// code, subcode(8B value).
//
// Reply (48B): bits=0x12 (MACH_MSGH_BITS_REMOTE of request), size=48,
// remote=request.remote, local=0, seqno=0, id=2500, {0, 2500},
// {typeInt32=0x20002002, 1, RetCode, 0}.
// ---------------------------------------------------------------------

func (p *platformImpl) recvException(timeoutMs uint32) (msg []byte, thread hostunix.MachPort, excType int32, code int32, subcode int64, err error) {
	buf := make([]byte, 4096)
	for {
		n, rerr := hostunix.MachMsgReceive(buf, p.excPort, hostunix.MachRcvMsg|hostunix.MachRcvTimeout, timeoutMs)
		if rerr != nil {
			return nil, 0, 0, 0, 0, rerr
		}
		if n < 48 {
			continue
		}
		w := words(buf)
		if w[5] != excRequestID && w[7] != excRequestID {
			// Not an exception_raise (e.g. stray/forged message).
			log.Warningf("machtrap: dropping non-exception message id words w5=%d w7=%d size=%d", w[5], w[7], n)
			continue
		}
		thread = hostunix.MachPort(w[10])
		excType = int32(w[18])
		code = int32(w[22])
		subcode = int64(uint64(w[26]) | uint64(w[27])<<32)
		return buf[:n], thread, excType, code, subcode, nil
	}
}

// sendReply sends the 48-byte native reply for msg (the request
// buffer returned by recvException). rc is KERN_SUCCESS (0) to
// resume the thread, or nonzero to propagate the exception.
func (p *platformImpl) sendReply(msg []byte, rc int32) error {
	if len(msg) < 48 {
		return fmt.Errorf("machtrap: short exception message (%d bytes)", len(msg))
	}
	rw := words(msg)
	out := make([]byte, excReplyLen)
	ow := words(out)
	// Header.
	ow[0] = rw[0] & 0xff // MACH_MSGH_BITS_REMOTE(req bits) = 0x12
	ow[1] = excReplyLen
	ow[2] = rw[2] // remote = request remote (reply destination)
	ow[3] = 0
	ow[4] = 0
	ow[5] = excReplyID
	// Preamble echo with reply id.
	ow[6] = 0
	ow[7] = excReplyID
	// Typed RetCode at offset 32.
	ow[8] = 0x20002002 // MACH_MSG_TYPE_INTEGER_32, 32 bits
	ow[9] = 1
	ow[10] = uint32(rc)
	ow[11] = 0
	return hostunix.MachMsgSend(out, hostunix.MachSendMsg, hostunix.MachMsgTimeoutNone)
}

func words(b []byte) []uint32 {
	return unsafe.Slice((*uint32)(unsafe.Pointer(&b[0])), len(b)/4)
}

// isDeadErr reports whether err is a Mach invalid-destination error.
func isDeadErr(err error) bool {
	if me, ok := err.(hostunix.MachError); ok {
		return int32(me) == 0x10000003 // KERN_INVALID_DESTINATION_PORT
	}
	return false
}

func isTimeout(err error) bool {
	if me, ok := err.(hostunix.MachError); ok {
		// MACH_RCV_TIMED_OUT = 0x10004000-ish; match on low bits via
		// string is brittle; instead compare known Mach codes.
		v := int32(me)
		return v == 0x10004000 || v == 268451843 // observed recv timeout
	}
	return false
}
