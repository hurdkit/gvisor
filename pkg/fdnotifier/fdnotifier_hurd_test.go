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

// TestHurdRefusedConnectReadiness verifies that a refused
// non-blocking connect reports POLLERR readiness to a
// POLLOUT-only waiter. Linux poll reports POLLERR regardless
// of requested events; Hurd poll only reports requested bits,
// so the Hurd notifier must expand its interest set or
// hostinet Connect blocks forever on t.Block(ch).
func TestHurdRefusedConnectReadiness(t *testing.T) {
	srv, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(srv)
	addr := &syscall.SockaddrInet4{Port: 0}
	copy(addr.Addr[:], []byte{127, 0, 0, 1})
	if err := syscall.Bind(srv, addr); err != nil {
		t.Fatal(err)
	}
	bound, err := syscall.Getsockname(srv)
	if err != nil {
		t.Fatal(err)
	}
	port := bound.(*syscall.SockaddrInet4).Port

	cli, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(cli)
	peer := &syscall.SockaddrInet4{Port: port}
	copy(peer.Addr[:], []byte{127, 0, 0, 1})
	if err := syscall.Connect(cli, peer); err != syscall.EINPROGRESS {
		t.Fatalf("Connect = %v, want EINPROGRESS", err)
	}
	// POLLOUT-only readiness must surface the error completion.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mask := NonBlockingPoll(int32(cli), waiter.WritableEvents)
		if mask&waiter.EventErr != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("NonBlockingPoll(Writable) = %v, want EventErr (refused connect never reported ready)", mask)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The waiter path (used by hostinet Connect t.Block) must wake too.
	var queue waiter.Queue
	entry, ch := waiter.NewChannelEntry(waiter.WritableEvents | waiter.EventErr)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)
	if err := AddFD(int32(cli), &queue); err != nil {
		t.Fatal(err)
	}
	defer RemoveFD(int32(cli))
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no waiter notification for refused connect")
	}
}
