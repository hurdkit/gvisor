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

package hostinet

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func newKeepaliveTestSocket(t *testing.T) *Socket {
	t.Helper()
	fd, err := hostunix.Socket(hostunix.AF_INET, hostunix.SOCK_STREAM|hostunix.SOCK_NONBLOCK|hostunix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("hostunix.Socket: %v", err)
	}
	s := &Socket{
		family:   linux.AF_INET,
		stype:    linux.SOCK_STREAM,
		protocol: linux.IPPROTO_TCP,
		fd:       fd,
	}
	t.Cleanup(func() {
		s.keepaliveStop()
		_ = hostunix.Close(fd)
	})
	return s
}

func setInt32SockOpt(t *testing.T, s *Socket, level, name int, v int32) *syserr.Error {
	t.Helper()
	opt := make([]byte, 4)
	hostarch.ByteOrder.PutUint32(opt, uint32(v))
	return s.SetSockOpt(nil, level, name, opt)
}

func getInt32SockOpt(t *testing.T, s *Socket, level, name int) int32 {
	t.Helper()
	m, err := s.GetSockOpt(nil, level, name, 0, 4)
	if err != nil {
		t.Fatalf("GetSockOpt(%d, %d) failed: %v", level, name, err)
	}
	buf := make([]byte, 4)
	m.MarshalBytes(buf)
	return int32(hostarch.ByteOrder.Uint32(buf))
}

func TestHurdKeepAliveOptions(t *testing.T) {
	s := newKeepaliveTestSocket(t)

	if got := getInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE); got != 0 {
		t.Errorf("default SO_KEEPALIVE = %d, want 0", got)
	}
	for _, tc := range []struct {
		name int
		want int32
	}{
		{linux.TCP_KEEPIDLE, 7200},
		{linux.TCP_KEEPINTVL, 75},
		{linux.TCP_KEEPCNT, 9},
	} {
		if got := getInt32SockOpt(t, s, linux.SOL_TCP, tc.name); got != tc.want {
			t.Errorf("default TCP option %d = %d, want %d", tc.name, got, tc.want)
		}
	}

	if err := setInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 1); err != nil {
		t.Fatalf("SetSockOpt(SO_KEEPALIVE, 1): %v", err)
	}
	if got := getInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE); got != 1 {
		t.Errorf("SO_KEEPALIVE = %d, want 1", got)
	}
	for _, tc := range []struct {
		name int
		val  int32
	}{
		{linux.TCP_KEEPIDLE, 60},
		{linux.TCP_KEEPINTVL, 5},
		{linux.TCP_KEEPCNT, 4},
	} {
		if err := setInt32SockOpt(t, s, linux.SOL_TCP, tc.name, tc.val); err != nil {
			t.Fatalf("SetSockOpt(%d, %d): %v", tc.name, tc.val, err)
		}
		if got := getInt32SockOpt(t, s, linux.SOL_TCP, tc.name); got != tc.val {
			t.Errorf("TCP option %d = %d, want %d", tc.name, got, tc.val)
		}
	}
	for _, tc := range []struct {
		name int
		val  int32
	}{
		{linux.TCP_KEEPIDLE, 0},
		{linux.TCP_KEEPIDLE, linux.MAX_TCP_KEEPIDLE + 1},
		{linux.TCP_KEEPINTVL, 0},
		{linux.TCP_KEEPINTVL, linux.MAX_TCP_KEEPINTVL + 1},
		{linux.TCP_KEEPCNT, 0},
		{linux.TCP_KEEPCNT, linux.MAX_TCP_KEEPCNT + 1},
	} {
		if err := setInt32SockOpt(t, s, linux.SOL_TCP, tc.name, tc.val); err != syserr.ErrInvalidArgument {
			t.Errorf("SetSockOpt(%d, %d) error = %v, want EINVAL", tc.name, tc.val, err)
		}
	}

	if err := setInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 0); err != nil {
		t.Fatalf("SetSockOpt(SO_KEEPALIVE, 0): %v", err)
	}
	if s.keepalive.armed.Load() {
		t.Error("keepalive timer still armed after SO_KEEPALIVE=0")
	}
}

func TestHurdKeepAliveFallbackTimeout(t *testing.T) {
	s := newKeepaliveTestSocket(t)
	if err := setInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 1); err != nil {
		t.Fatalf("SetSockOpt(SO_KEEPALIVE, 1): %v", err)
	}
	for _, tc := range []struct {
		name int
		val  int32
	}{
		{linux.TCP_KEEPIDLE, 1},
		{linux.TCP_KEEPINTVL, 1},
		{linux.TCP_KEEPCNT, 1},
	} {
		if err := setInt32SockOpt(t, s, linux.SOL_TCP, tc.name, tc.val); err != nil {
			t.Fatalf("SetSockOpt(%d, %d): %v", tc.name, tc.val, err)
		}
	}
	s.keepaliveConnectSucceeded()
	if s.keepaliveTimedOut() {
		t.Fatal("socket timed out before keepalive deadline")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !s.keepaliveTimedOut() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !s.keepaliveTimedOut() {
		t.Fatal("keepalive fallback timer did not expire")
	}
	if ready := s.Readiness(waiter.EventIn); ready&(waiter.EventErr|waiter.EventHUp|waiter.EventRdHUp) == 0 {
		t.Errorf("Readiness(EventIn) = %#x, want error/hangup", ready)
	}
	if ready := s.Readiness(waiter.EventOut); ready&(waiter.EventErr|waiter.EventHUp) == 0 {
		t.Errorf("Readiness(EventOut) = %#x, want error/hangup", ready)
	}
	if _, _, _, _, err := s.recvMsgFromHost(nil, 0, false, 0); err != hostunix.ETIMEDOUT {
		t.Errorf("recvMsgFromHost after timeout = %v, want ETIMEDOUT", err)
	}
	if got, want := getInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_ERROR), int32(syserr.ErrTimedOut.ToLinux()); got != want {
		t.Errorf("SO_ERROR after timeout = %d, want %d", got, want)
	}
}

func TestHurdKeepAliveInheritedFromListener(t *testing.T) {
	parent := newKeepaliveTestSocket(t)
	for _, tc := range []struct {
		name int
		val  int32
	}{
		{linux.TCP_KEEPIDLE, 60},
		{linux.TCP_KEEPINTVL, 5},
		{linux.TCP_KEEPCNT, 4},
	} {
		if err := setInt32SockOpt(t, parent, linux.SOL_TCP, tc.name, tc.val); err != nil {
			t.Fatalf("parent SetSockOpt(%d, %d): %v", tc.name, tc.val, err)
		}
	}
	if err := setInt32SockOpt(t, parent, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 1); err != nil {
		t.Fatalf("parent SetSockOpt(SO_KEEPALIVE, 1): %v", err)
	}
	child := newKeepaliveTestSocket(t)
	child.keepaliveInherit(parent)
	if got := getInt32SockOpt(t, child, linux.SOL_SOCKET, linux.SO_KEEPALIVE); got != 1 {
		t.Errorf("child SO_KEEPALIVE = %d, want 1", got)
	}
	for _, tc := range []struct {
		name int
		want int32
	}{
		{linux.TCP_KEEPIDLE, 60},
		{linux.TCP_KEEPINTVL, 5},
		{linux.TCP_KEEPCNT, 4},
	} {
		if got := getInt32SockOpt(t, child, linux.SOL_TCP, tc.name); got != tc.want {
			t.Errorf("child TCP option %d = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestHurdKeepAliveTouchResetsDeadlineAndWakes(t *testing.T) {
	s := newKeepaliveTestSocket(t)
	if err := setInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 1); err != nil {
		t.Fatalf("SetSockOpt(SO_KEEPALIVE, 1): %v", err)
	}
	for _, tc := range []struct {
		name int
		val  int32
	}{
		{linux.TCP_KEEPIDLE, 1},
		{linux.TCP_KEEPINTVL, 1},
		{linux.TCP_KEEPCNT, 1},
	} {
		if err := setInt32SockOpt(t, s, linux.SOL_TCP, tc.name, tc.val); err != nil {
			t.Fatalf("SetSockOpt(%d, %d): %v", tc.name, tc.val, err)
		}
	}
	s.keepaliveConnectSucceeded()
	for range 5 {
		time.Sleep(500 * time.Millisecond)
		s.keepaliveTouch()
	}
	if s.keepaliveTimedOut() {
		t.Fatal("socket timed out despite keepaliveTouch resetting the deadline")
	}
	var entry waiter.Entry
	entry, ch := waiter.NewChannelEntry(waiter.EventErr | waiter.EventHUp)
	s.queue.EventRegister(&entry)
	defer s.queue.EventUnregister(&entry)
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatal("keepalive timeout did not wake waiter")
	}
	if !s.keepaliveTimedOut() {
		t.Fatal("wakeup without timeout")
	}
	ctx := context.Background()
	if _, err := s.Read(ctx, usermem.BytesIOSequence(make([]byte, 1)), vfs.ReadOptions{}); err != linuxerr.ETIMEDOUT {
		t.Errorf("Read after timeout = %v, want ETIMEDOUT", err)
	}
	if _, err := s.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); err != linuxerr.ETIMEDOUT {
		t.Errorf("Write after timeout = %v, want ETIMEDOUT", err)
	}
}

func TestHurdKeepAliveUnconnectedProbeLatched(t *testing.T) {
	s := newKeepaliveTestSocket(t)
	if err := setInt32SockOpt(t, s, linux.SOL_SOCKET, linux.SO_KEEPALIVE, 1); err != nil {
		t.Fatalf("SetSockOpt(SO_KEEPALIVE, 1): %v", err)
	}
	if !s.keepalive.probeFailed.Load() {
		t.Error("failed unconnected probe was not latched")
	}
	if s.keepalive.armed.Load() {
		t.Error("unconnected socket armed a keepalive timer")
	}
	extra := newKeepaliveTestSocket(t)
	extra.keepalive.enabled.Store(true)
	extra.keepalive.connectAttempted.Store(true)
	extra.keepalive.probeFailed.Store(true)
	extra.keepaliveMaybeArmPolled(waiter.EventOut)
	if extra.keepalive.probeFailed.Load() {
		t.Error("EventOut poll did not clear probe latch")
	}
	extra.keepalive.probeFailed.Store(true)
	extra.keepaliveConnectStarted()
	if extra.keepalive.probeFailed.Load() {
		t.Error("connect attempt did not clear probe latch")
	}
}
