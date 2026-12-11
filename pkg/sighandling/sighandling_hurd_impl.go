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

/*
#define _GNU_SOURCE 1
#include <signal.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

// Install handler via sigaction, returning previous handler ptr.
// Deliberately installs Hurd's traditional handler ABI
// (sig, code, struct sigcontext *) without SA_SIGINFO: glibc-hurd
// sigreturn restores registers from the sigcontext, ignoring
// modifications to the ucontext_t an SA_SIGINFO handler receives,
// so context-redirecting handlers (safecopy) must use the
// sigcontext ABI. No SA_RESTORER (glibc provides the trampoline).
static int hurd_replace_handler(int sig, void *handler, void **prev_out) {
	struct sigaction sa, old;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = (void (*)(int))handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_ONSTACK;
	if (sigaction(sig, &sa, &old) != 0) return errno;
	// sa_handler is a union; extract raw pointer.
	void *prev;
	memcpy(&prev, &old.sa_handler, sizeof prev);
	*prev_out = prev;
	return 0;
}

// hurd_ignore_child_stop gets SIGCHLD's disposition, ORs in
// SA_NOCLDSTOP, and reinstalls it.
static int hurd_ignore_child_stop(void) {
	struct sigaction sa;
	if (sigaction(SIGCHLD, NULL, &sa) != 0) return errno;
	sa.sa_flags |= SA_NOCLDSTOP;
	if (sigaction(SIGCHLD, &sa, NULL) != 0) return errno;
	return 0;
}
*/
import "C"

import (
	"errors"
	"os"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
)

// IgnoreChildStop sets SA_NOCLDSTOP via sigaction, causing child
// processes to not generate SIGCHLD when they stop.
func IgnoreChildStop() error {
	if e := C.hurd_ignore_child_stop(); e != 0 {
		return &os.SyscallError{Syscall: "sigaction", Err: hostunix.Errno(e)}
	}
	return nil
}

// ReplaceSignalHandler replaces the handler for sig via libc
// sigaction, storing the previous handler in *previous. Used by
// safecopy for SIGSEGV/SIGBUS interception. On Hurd the handler
// is installed with the traditional (sig, code, sigcontext *)
// ABI, not SA_SIGINFO, because glibc-hurd sigreturn ignores
// ucontext_t modifications (see hurd_replace_handler).
func ReplaceSignalHandler(sig hostunix.Signal, handler uintptr, previous *uintptr) error {
	if previous == nil {
		return errors.New("previous handler pointer is nil")
	}
	var prev unsafe.Pointer
	r := C.hurd_replace_handler(C.int(sig), unsafe.Pointer(handler), &prev)
	if r != 0 {
		return hostunix.Errno(r)
	}
	if prev == nil {
		return errors.New("previous handler not set")
	}
	*previous = uintptr(prev)
	return nil
}

// KillItself sends SIGKILL to the current process. Hurd has no
// PID namespaces, so plain kill suffices.
func KillItself() error {
	if err := hostunix.Kill(os.Getpid(), hostunix.SIGKILL); err != nil {
		return err
	}
	panic("unreachable")
}
