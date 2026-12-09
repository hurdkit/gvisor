// Copyright 2019 The gVisor Authors.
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

package gofer

import (
	"fmt"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Global pipe used by blockUntilNonblockingPipeHasWriter since we can't create
// pipes after sentry initialization due to syscall filters.
var (
	tempPipeMu      sync.Mutex
	tempPipeReadFD  int
	tempPipeWriteFD int
	tempPipeBuf     [1]byte
)

func init() {
	var pipeFDs [2]int
	if err := hostunix.Pipe(pipeFDs[:]); err != nil {
		panic(fmt.Sprintf("failed to create pipe for gofer.blockUntilNonblockingPipeHasWriter: %v", err))
	}
	tempPipeReadFD = pipeFDs[0]
	tempPipeWriteFD = pipeFDs[1]
}

func blockUntilNonblockingPipeHasWriter(ctx context.Context, fd int32) error {
	for {
		ok, err := nonblockingPipeHasWriter(fd)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		// Delay before trying again.
		if sleepErr := sleepBetweenNamedPipeOpenChecks(ctx); sleepErr != nil {
			// Another application thread may have opened this pipe for
			// writing, succeeded because we previously opened the pipe for
			// reading, and subsequently interrupted us for checkpointing (e.g.
			// this occurs in mknod tests under cooperative save/restore). In
			// this case, our open has to succeed for the checkpoint to include
			// a readable FD for the pipe, which is in turn necessary to
			// restore the other thread's writable FD for the same pipe
			// (otherwise it will get ENXIO). So we have to check
			// nonblockingPipeHasWriter() once last time.
			ok, err := nonblockingPipeHasWriter(fd)
			if err != nil {
				return err
			}
			if ok {
				return nil
			}
			return sleepErr
		}
	}
}

func nonblockingPipeHasWriter(fd int32) (bool, error) {
	tempPipeMu.Lock()
	defer tempPipeMu.Unlock()
	// Copy 1 byte from fd into the temporary pipe.
	n, err := hostunix.Tee(int(fd), tempPipeWriteFD, 1, hostunix.SPLICE_F_NONBLOCK)
	if linuxerr.Equals(linuxerr.ENOSYS, err) {
		// No tee(2) on this platform (GNU/Hurd): peek instead.
		// A readable byte proves a writer exists or existed;
		// an empty pipe is ambiguous, so treat "empty" as
		// has-writer (open proceeds; reads block correctly
		// until data or EOF) rather than spinning forever on
		// a writer that may already be present. This errs
		// toward early return; Linux probes precisely.
		return nonblockingPipeHasWriterPeek(fd)
	}
	if linuxerr.Equals(linuxerr.EAGAIN, err) {
		// The pipe represented by fd is empty, but has a writer.
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if n == 0 {
		// The pipe represented by fd is empty and has no writer.
		return false, nil
	}
	// The pipe represented by fd is non-empty, so it either has, or has
	// previously had, a writer. Remove the byte copied to the temporary pipe
	// before returning.
	if n, err := hostunix.Read(tempPipeReadFD, tempPipeBuf[:]); err != nil || n != 1 {
		panic(fmt.Sprintf("failed to drain pipe for gofer.blockUntilNonblockingPipeHasWriter: got (%d, %v), wanted (1, nil)", n, err))
	}
	return true, nil
}

// nonblockingPipeHasWriterPeek is the no-tee(2) fallback (GNU/Hurd):
// MSG_PEEK is unavailable on Hurd pipes and poll cannot distinguish
// "empty with writer" from "empty without writer", so any readable
// byte or hangup proves a writer, and an empty pipe is reported as
// has-writer to avoid an unbounded open spin. The caller is opening
// for read; returning early only risks the subsequent reads blocking
// (correct FIFO semantics) instead of the open itself failing.
func nonblockingPipeHasWriterPeek(fd int32) (bool, error) {
	var pfd [1]hostunix.PollFd
	pfd[0] = hostunix.PollFd{Fd: fd, Events: hostunix.POLLIN}
	n, err := hostunix.Poll(pfd[:], 0)
	if err != nil {
		return false, err
	}
	if n == 0 {
		// Empty pipe: cannot distinguish writerless from
		// empty-with-writer without tee(2); assume writer.
		return true, nil
	}
	// Readable or hangup: a writer exists or existed.
	return true, nil
}

func sleepBetweenNamedPipeOpenChecks(ctx context.Context) error {
	var q waiter.NeverReady
	left, ok := ctx.BlockWithTimeoutOn(&q, waiter.EventIn, 100*time.Millisecond)
	if !ok && left != 0 {
		return linuxerr.ErrInterrupted
	}
	return nil
}
