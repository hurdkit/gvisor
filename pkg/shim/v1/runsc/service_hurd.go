// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hurd

package runsc

import (
	"context"
	"io"
	"sync"
	"syscall"

	"github.com/containerd/console"
	"github.com/containerd/fifo"
)

// Hurd console platform: no epoll available. Streams are copied with
// plain goroutines, mirroring the Linux platform's fifo plumbing but
// reading from the console directly instead of through an EpollConsole.
// Returning the raw console preserves Resize (TIOCSWINSZ via the
// console fork). Shutdown is a no-op because there is no epoller to
// unregister from; the output copier closes the console when the
// master reaches EOF.
type hurdPlatform struct{}

func (hurdPlatform) CopyConsole(ctx context.Context, cons console.Console, _, stdin, stdout, _ string, wg *sync.WaitGroup) (console.Console, error) {
	if stdin != "" {
		in, err := fifo.OpenFifo(context.Background(), stdin, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		go func() {
			p := bufPool.Get().(*[]byte)
			defer bufPool.Put(p)
			io.CopyBuffer(cons, in, *p)
		}()
	}

	outw, err := fifo.OpenFifo(ctx, stdout, syscall.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	outr, err := fifo.OpenFifo(ctx, stdout, syscall.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	wg.Add(1)
	go func() {
		p := bufPool.Get().(*[]byte)
		defer bufPool.Put(p)
		io.CopyBuffer(outw, cons, *p)
		cons.Close()
		outr.Close()
		outw.Close()
		wg.Done()
	}()
	return cons, nil
}

func (hurdPlatform) ShutdownConsole(context.Context, console.Console) error { return nil }

func (hurdPlatform) Close() error { return nil }

func (s *runscService) initPlatform() error {
	if s.platform != nil {
		return nil
	}
	s.platform = hurdPlatform{}
	return nil
}
