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
	"sync"

	"github.com/containerd/console"
)

// Hurd console platform: no epoll. Consoles pass through
// untouched (mirrors the test nopPlatform); fifo plumbing
// in proc handles the actual streams.
type hurdPlatform struct{}

func (hurdPlatform) CopyConsole(_ context.Context, cons console.Console, _, _, _, _ string, _ *sync.WaitGroup) (console.Console, error) {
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
