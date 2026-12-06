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

// gvisor-proc-umounter (Hurd): waits for one byte on FD 3, then exits.
// Hurd has no procfs mount to detach, so there is nothing to unmount;
// the sync protocol is preserved so callers need no special casing.

#include <unistd.h>

#define SYNC_FD 3

int main(void) {
    char c;
    ssize_t n;
    do {
        n = read(SYNC_FD, &c, 1);
    } while (n < 0);
    return 0;
}
