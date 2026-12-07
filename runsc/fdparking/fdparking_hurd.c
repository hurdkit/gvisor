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

// runsc-fd-parking for GNU/Hurd: holds FD 4 open until the process whose
// pidfd-emulation pipe it inherits as FD 3 has exited, then exits.
// Inherited FDs above 4 are closed at startup. See fdparking.c for the
// Linux version and the rationale for this sidecar.
//
// On GNU/Hurd there is no pidfd; hostunix.PidfdOpen emulates one with a
// pipe whose write end is held by a watcher in the parent and closed
// when the target process exits. The read end (inherited as FD 3)
// therefore becomes readable at EOF once the sandbox has exited, which
// is exactly the wakeup this process polls for.
//
// Unlike the Linux version this is a plain libc program: GNU/Hurd has
// no pidfd to poll directly, and the address-space slimming tricks in
// fdparking.c rely on Linux-specific syscall numbers and ABI. The
// footprint difference is acceptable for the Hurd port; correctness of
// the pin-ring lifetime is what matters.

#include <errno.h>
#include <poll.h>
#include <unistd.h>

// The pidfd (pipe read end) of the sandbox process.
#define SANDBOX_PIDFD 3

// The pin ring FD. Never touched, but must remain open until exit.
#define PIN_RING_FD 4

int main(void) {
  // Close out any unexpected FDs beyond the ones we understand.
  for (int fd = PIN_RING_FD + 1;; fd++) {
    if (close(fd) != 0) {
      if (errno == EBADF) {
        break;
      }
      if (errno == EINTR) {
        // Retry the same FD.
        fd--;
      }
      // Any other error: advance anyway. Retrying a persistently
      // failing close would hang startup holding the pin ring.
    }
  }

  // Wait until the sandbox process has exited: the emulation pipe
  // reaches EOF (readable, zero bytes) when the watcher in the parent
  // observes the exit and closes the write end.
  struct pollfd pfd = {.fd = SANDBOX_PIDFD, .events = POLLIN};
  for (;;) {
    int n = poll(&pfd, 1, -1);
    if (n > 0) {
      char buf;
      ssize_t r = read(SANDBOX_PIDFD, &buf, 1);
      if (r == 0) {
        // EOF: sandbox exited.
        break;
      }
      if (r < 0 && errno == EINTR) {
        continue;
      }
      // Unexpected data or error: treat any non-EINTR wakeup after a
      // readable event as exit of the sandbox to avoid hanging forever
      // holding the pin ring.
      break;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      // Poll itself failed; fall back to blocking read semantics by
      // breaking out only on EOF via exhausted retry is pointless,
      // so exit and release the pin ring rather than leak forever.
      break;
    }
  }
  return 0;
}
