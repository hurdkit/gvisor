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

// Hurd variant of gvisor-sentry-prewarmer (see prewarmer.c).
//
// The Linux prewarmer exists to dodge a Linux-specific FD-table
// expansion RCU stall and to create a core scheduling cookie
// before the multithreaded Sentry starts. Neither concern
// applies on GNU/Hurd: descriptor tables are Mach port arrays
// with no RCU grace period on growth, and there is no core
// tagging. What remains is the contract: verify that the Sentry
// binary arrived at FD `SENTRY_EXE_FD`, then exec it in place
// with argv and environment unchanged.
//
// Unlike the Linux version this is a normal static-libc program:
// Hurd has no userland syscall instruction, so the freestanding
// raw-syscall trick cannot be used. Build with the cross
// toolchain, e.g.:
//   x86_64-gnu-gcc -static -O2 -o gvisor-sentry-prewarmer \
//       prewarmer_hurd.c

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

// The FD at which runsc hands this program the Sentry binary to exec.
// Must match `sentryExeFD` in `runsc/sandbox/sandbox.go` and
// `SENTRY_EXE_FD` in `prewarmer.c`.
#define SENTRY_EXE_FD 3

extern char **environ;

int main(int argc, char **argv) {
  (void)argc;
  // Verify the Sentry binary FD is open, and mark it close-on-exec
  // so the Sentry does not inherit it. Mirrors the F_SETFD in the
  // Linux prewarmer.
  if (fcntl(SENTRY_EXE_FD, F_SETFD, FD_CLOEXEC) < 0) {
    fprintf(stderr,
            "gvisor-sentry-prewarmer: the Sentry binary FD is not open.\n"
            "Do not run this by hand; it is exec'd by runsc ahead of the "
            "sandbox process.\n");
    return 1;
  }
  fexecve(SENTRY_EXE_FD, argv, environ);
  fprintf(stderr, "gvisor-sentry-prewarmer: exec of the Sentry binary failed\n");
  return 127;
}
