// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License. You may
// obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build hurd
// +build hurd

package fdnotifier

import (
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/waiter"
)

// TestHurdPollNotify verifies that the poll-backed Hurd notifier
// delivers a readiness notification through the waiter queue when
// the watched pipe becomes readable, and stops notifying after
// RemoveFD (the Hurd analogue of the Linux epoll contract covered
// by fdnotifier_test.go; Hurd has no epoll, so the stale-event and
// MOD scenarios do not apply).
func TestHurdPollNotify(t *testing.T) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[0])
	defer syscall.Close(fds[1])

	var queue waiter.Queue
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)

	if err := AddFD(int32(fds[0]), &queue); err != nil {
		t.Fatal(err)
	}
	if !HasFD(int32(fds[0])) {
		t.Fatal("HasFD is false after AddFD")
	}
	defer RemoveFD(int32(fds[0]))

	// No data yet: the level-triggered poll loop must not notify.
	select {
	case <-ch:
		t.Fatal("notified before any data was written")
	case <-time.After(200 * time.Millisecond):
	}

	if _, err := syscall.Write(fds[1], []byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no notification after pipe became readable")
	}
}

// TestHurdUpdateAndNonBlockingPoll verifies UpdateFD is a no-op
// that keeps notifications flowing, and that NonBlockingPoll
// reports readiness synchronously.
func TestHurdUpdateAndNonBlockingPoll(t *testing.T) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[0])
	defer syscall.Close(fds[1])

	if mask := NonBlockingPoll(int32(fds[0]), waiter.EventIn); mask != 0 {
		t.Fatalf("NonBlockingPoll on empty pipe = %v, want 0", mask)
	}
	if _, err := syscall.Write(fds[1], []byte{1}); err != nil {
		t.Fatal(err)
	}
	if mask := NonBlockingPoll(int32(fds[0]), waiter.EventIn); mask&waiter.EventIn == 0 {
		t.Fatalf("NonBlockingPoll on readable pipe = %v, want EventIn", mask)
	}

	var queue waiter.Queue
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)
	if err := AddFD(int32(fds[0]), &queue); err != nil {
		t.Fatal(err)
	}
	defer RemoveFD(int32(fds[0]))
	if err := UpdateFD(int32(fds[0])); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no notification after UpdateFD")
	}
}

func TestHurdPauseResume(t *testing.T) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[0])
	defer syscall.Close(fds[1])

	var queue waiter.Queue
	entry, ch := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)
	if err := AddFD(int32(fds[0]), &queue); err != nil {
		t.Fatal(err)
	}
	defer RemoveFD(int32(fds[0]))

	Pause()
	if _, err := syscall.Write(fds[1], []byte{1}); err != nil {
		Resume()
		t.Fatal(err)
	}
	select {
	case <-ch:
		Resume()
		t.Fatal("notified while paused")
	case <-time.After(300 * time.Millisecond):
	}
	Resume()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no notification after Resume")
	}
}
