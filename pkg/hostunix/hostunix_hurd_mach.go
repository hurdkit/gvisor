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

package hostunix

// Mach kernel interface used by the machtrap platform: task and
// thread management, VM mapping, and exception-port plumbing.
// All operations return a Mach kern_return_t as an error
// (KERN_SUCCESS == 0 == nil error). Types mirror the Hurd Mach
// headers; MachThreadState64 layout was verified against
// <mach/x86_64/thread_status.h> struct i386_thread_state and
// the sigcontext register order (r8..r15, rdi, rsi, rbp, rsp,
// rbx, rdx, rcx, rax, rip, cs, rfl, ursp, ss).

// MachPort is a Mach port name (capability index into a task's
// port namespace).
type MachPort uint32

// Mach task/thread port constants.
const (
	MachPortNull MachPort = 0
)

// MachTaskSelf returns the calling task's self port name. The
// send right is held implicitly (MACH_PORT_NULL-style traps
// resolve it); callers must not deallocate it.
func MachTaskSelf() MachPort {
	return machTaskSelf()
}

// Mach port right types (mach/port.h).
const (
	MachPortRightSend    = 0
	MachPortRightReceive = 1
)

// Mach message types (mach/message.h).
const (
	MachMsgTypeCopySend    = 19
	MachMsgTypeMakeSend    = 20
	MachMsgTypeMakeSendOnce = 21
)

// Mach VM protections (mach/vm_prot.h).
const (
	VMProtNone    = 0x00
	VMProtRead    = 0x01
	VMProtWrite   = 0x02
	VMProtExecute = 0x04
	VMProtDefault = VMProtRead | VMProtWrite
	VMProtAll     = VMProtRead | VMProtWrite | VMProtExecute
)

// Mach inheritance (mach/vm_inherit.h).
const (
	VMInheritShare   = 0
	VMInheritCopy    = 1
	VMInheritNone    = 2
	VMInheritDefault = VMInheritCopy
)

// Mach message options (mach/message.h).
const (
	MachSendMsg      = 0x00000001
	MachRcvMsg       = 0x00000002
	MachSendTimeout  = 0x00000010
	MachRcvTimeout   = 0x00000100
	MachMsgTimeoutNone = 0
)

// Mach special ports (mach/task_special_ports.h,
// mach/thread_special_ports.h).
const (
	MachTaskExceptionPort   = 3
	MachThreadExceptionPort = 3
)

// MachThreadState64 mirrors struct i386_thread_state
// (flavor i386_THREAD_STATE=1) for x86_64. Note that GNU Mach
// ignores Rsp on set and reports 0 for it on get; the user
// stack pointer is Ursp. Callers must set both (RSP for
// symmetry with other Machs, Ursp for GNU Mach).
type MachThreadState64 struct {
	R8  uint64
	R9  uint64
	R10 uint64
	R11 uint64
	R12 uint64
	R13 uint64
	R14 uint64
	R15 uint64
	RDI uint64
	RSI uint64
	RBP uint64
	RSP uint64
	RBX uint64
	RDX uint64
	RCX uint64
	RAX uint64
	RIP uint64
	CS  uint32
	_   uint32 // padding to 8-byte alignment for Rfl
	Rfl uint64
	Ursp uint64
	SS  uint32
	_   uint32 // tail padding to 8-byte alignment
}

// MachThreadState64Count is i386_THREAD_STATE_COUNT (in
// natural_t units) for MachThreadState64: sizeof/4 = 168/4.
const MachThreadState64Count = 42

// I386ThreadStateFlavor is the thread-state flavor to pass to
// MachThreadGetState/MachThreadSetState.
const I386ThreadStateFlavor = 1

// Mach exception types relevant to the platform
// (mach/exception.h).
const (
	MachExcBadAccess      = 1
	MachExcBadInstruction = 2
	MachExcArithmetic     = 3
	MachExcEmulation      = 4
	MachExcSoftware       = 5
	MachExcBreakpoint     = 6
)

// MachMsgHeader mirrors mach_msg_header_t. On GNU Mach
// amd64 the port fields are 8-byte unions (port name in the
// low 32 bits); total size 32 bytes (verified by offsetof
// probe against the C headers).
type MachMsgHeader struct {
	Bits        uint32
	Size        uint32
	RemotePort  MachPort
	_           uint32 // remote-port union padding
	LocalPort   MachPort
	_           uint32 // local-port union padding
	Seqno       uint32
	ID          int32
}

// MachMsgSend sends a complete message. msg must begin with a
// MachMsgHeader; size is its total byte length.
func MachMsgSend(msg []byte, options uint32, timeout uint32) error {
	return machMsgSendReceive(msg, options, timeout, 0, MachPortNull)
}

// MachMsgReceive receives a message into buf (which must begin
// with a MachMsgHeader-sized reservation). Returns the message
// size in bytes.
func MachMsgReceive(msg []byte, rcvPort MachPort, options uint32, timeout uint32) (int, error) {
	return machMsgReceive(msg, rcvPort, options, timeout)
}

// Mach helpers implemented in hostunix_hurd_mach_cgo.go; see
// there for the C signatures.
