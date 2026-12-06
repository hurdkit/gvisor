//go:build hurd

// Copyright 2018 The gVisor Authors.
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

#include "textflag.h"

// The signals handled by sigHandler.
#define SIGILL  4
#define SIGBUS  10
#define SIGSEGV 11

// Hurd traditional signal ABI: handler(sig, code, scp) with
// DI=signal number, SI=code (the Mach exception subcode: the
// faulting address for EXC_BAD_ACCESS), DX=struct sigcontext *.
// glibc-hurd sigreturn restores registers from the sigcontext,
// ignoring ucontext_t modifications, so fault redirection must
// write the sigcontext. Offsets verified in-guest via offsetof
// against bits/sigcontext.h.
#define SC_RDI 0x60 // sc_rdi at 96
#define SC_RAX 0x98 // sc_rax at 152
#define SC_RIP 0xa0 // sc_rip at 160

// signalHandler is the signal handler for SIGSEGV, SIGBUS and
// (on Hurd) SIGILL signals. It must not be set up as a handler
// to any other signals. Hurd installs it for SIGILL as well
// because Mach reports #GP faults as SIGILL there (see
// safecopy_hurd.go).
//
// If the instruction causing the signal is within a
// safecopy-protected function, the signal is handled such that
// execution resumes in the appropriate fault handling stub with
// AX containing the faulting address and DI containing the
// signal number. Otherwise control is transferred to the
// previously configured signal handler (savedSigSegvHandler,
// savedSigBusHandler or savedSigIllHandler).
//
// This function cannot be written in go because it runs whenever
// a signal is received by the thread (preempting whatever was
// running), which includes when garbage collector has stopped
// or isn't expecting any interactions (like barriers).
//
// The arguments are the following:
// DI - The signal number.
// SI - The faulting address (Mach exception subcode).
// DX - Pointer to struct sigcontext.
TEXT ·signalHandler(SB),NOSPLIT|NOFRAME,$0
	// Hurd exception codes are positive Mach codes, unlike
	// Linux negative sentinel checks. Skip the si_code gate;
	// RIP range checks below decide ownership, and
	// non-safecopy faults fall through to original_handler.

	// Check if RIP is within the area we care about.
	MOVQ SC_RIP(DX), CX
	CMPQ CX, ·memcpyBegin(SB)
	JB not_memcpy
	CMPQ CX, ·memcpyEnd(SB)
	JAE not_memcpy

	// Modify the context such that execution will resume in the
	// fault handler.
	LEAQ handleMemcpyFault(SB), CX
	JMP handle_fault

not_memcpy:
	CMPQ CX, ·memclrBegin(SB)
	JB not_memclr
	CMPQ CX, ·memclrEnd(SB)
	JAE not_memclr

	LEAQ handleMemclrFault(SB), CX
	JMP handle_fault

not_memclr:
	CMPQ CX, ·swapUint32Begin(SB)
	JB not_swapuint32
	CMPQ CX, ·swapUint32End(SB)
	JAE not_swapuint32

	LEAQ handleSwapUint32Fault(SB), CX
	JMP handle_fault

not_swapuint32:
	CMPQ CX, ·swapUint64Begin(SB)
	JB not_swapuint64
	CMPQ CX, ·swapUint64End(SB)
	JAE not_swapuint64

	LEAQ handleSwapUint64Fault(SB), CX
	JMP handle_fault

not_swapuint64:
	CMPQ CX, ·compareAndSwapUint32Begin(SB)
	JB not_casuint32
	CMPQ CX, ·compareAndSwapUint32End(SB)
	JAE not_casuint32

	LEAQ handleCompareAndSwapUint32Fault(SB), CX
	JMP handle_fault

not_casuint32:
	CMPQ CX, ·loadUint32Begin(SB)
	JB not_loaduint32
	CMPQ CX, ·loadUint32End(SB)
	JAE not_loaduint32

	LEAQ handleLoadUint32Fault(SB), CX
	JMP handle_fault

not_loaduint32:
	CMPQ CX, ·checkXstateBegin(SB)
	JB not_checkXstate
	CMPQ CX, ·checkXstateEnd(SB)
	JAE not_checkXstate

	LEAQ handleCheckXstateFault(SB), CX
	JMP handle_fault
not_checkXstate:
original_handler:
	// Jump to the previous signal handler, which is likely the
	// golang one. The register ABI (DI=sig, SI=code, DX=sigcontext)
	// is passed through unchanged.
	XORQ CX, CX
	MOVQ ·savedSigBusHandler(SB), AX
	CMPL DI, $SIGSEGV
	CMOVQEQ ·savedSigSegVHandler(SB), AX
	CMPL DI, $SIGILL
	CMOVQEQ ·savedSigIllHandler(SB), AX
	JMP AX

handle_fault:
	// Entered with the address of the fault handler in RCX.
	MOVQ CX, SC_RIP(DX)

	// Store the faulting address in RAX.
	MOVQ SI, CX
	MOVQ CX, SC_RAX(DX)

	// Store the signal number in EDI.
	MOVL DI, SC_RDI(DX)

	RET

// func addrOfSignalHandler() uintptr
TEXT ·addrOfSignalHandler(SB), $0-8
	MOVQ	$·signalHandler(SB), AX
	MOVQ	AX, ret+0(FP)
	RET
