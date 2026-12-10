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

package flipcall

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/fdchannel"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/sync"
)

// newWakeTestConnection builds a test connection whose Endpoints
// have a Hurd wake socketpair installed, mirroring lisafs channel
// setup (wake_pair_hurd.go): one duplex SEQPACKET pair, server
// keeps one end, client keeps the other, each as both wakeR and
// wakeW.
func newWakeTestConnection(tb testing.TB) *testConnection {
	tb.Helper()
	c := newTestConnection(tb)
	pair, err := fdchannel.NewConnectedSockets()
	if err != nil {
		c.destroy()
		tb.Fatalf("NewConnectedSockets() failed: %v", err)
	}
	c.serverEP.SetWakePair(pair[0], pair[0])
	c.clientEP.SetWakePair(pair[1], pair[1])
	return c
}

// sendRecvWithTimeout runs fn (a blocking Endpoint call) in a
// goroutine so a hang becomes a test failure with a clean message
// instead of a global test timeout. Callers must Shutdown the
// Endpoint on timeout to release the goroutine before Destroy;
// the deferred cleanup in each test does so via serverEP.Shutdown
// plus the client's own Shutdown where noted.
func sendRecvWithTimeout(t *testing.T, d time.Duration, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
		return nil
	}
}

func waitWithTimeout(t *testing.T, wg *sync.WaitGroup, d time.Duration, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not complete within %v", what, d)
	}
}

// TestWakeSendRecvDelayedPeer exercises the poll wait path: the
// server delays well past the spin prefix before answering, so
// the client's wait is intended to enter poll and return via the
// wake byte. Poll entry itself is not directly observable, so
// this is a smoke test for delayed-peer completion, not proof of
// the poll branch.
func TestWakeSendRecvDelayedPeer(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()

	var serverRun sync.WaitGroup
	serverRun.Add(1)
	go func() {
		defer serverRun.Done()
		if _, err := c.serverEP.RecvFirst(); err != nil {
			t.Errorf("server Endpoint.RecvFirst() failed: %v", err)
			return
		}
		time.Sleep(time.Second)
		if _, err := c.serverEP.SendRecv(0); err != nil {
			t.Errorf("server Endpoint.SendRecv() failed: %v", err)
			return
		}
	}()
	defer func() {
		c.serverEP.Shutdown()
		waitWithTimeout(t, &serverRun, 5*time.Second, "server goroutine")
	}()

	if err := c.clientEP.Connect(); err != nil {
		t.Fatalf("client Endpoint.Connect() failed: %v", err)
	}
	start := time.Now()
	err := sendRecvWithTimeout(t, 10*time.Second, "client Endpoint.SendRecv()", func() error {
		_, err := c.clientEP.SendRecv(0)
		return err
	})
	if err != nil {
		t.Fatalf("client Endpoint.SendRecv() failed: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 500*time.Millisecond {
		t.Errorf("client Endpoint.SendRecv() returned after %v, before delayed server answer", elapsed)
	}
	if err := c.clientEP.SendLast(0); err != nil {
		t.Fatalf("client Endpoint.SendLast() failed: %v", err)
	}
}

// TestWakeBasicSendRecv runs the standard handshake with wake
// pairs installed, guarding that SetWakePair and wake-byte
// draining do not corrupt a normal round trip.
func TestWakeBasicSendRecv(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()
	testSendRecv(t, c)
}

// TestWakeShutdownDuringSendRecvLocal verifies a locally-initiated
// Shutdown unblocks a blocked SendRecv via the shutdown flag
// re-check in poll slices.
func TestWakeShutdownDuringSendRecvLocal(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()

	var serverRun sync.WaitGroup
	serverRun.Add(1)
	go func() {
		defer serverRun.Done()
		if _, err := c.serverEP.RecvFirst(); err != nil {
			t.Errorf("server Endpoint.RecvFirst() failed: %v", err)
		}
		time.Sleep(time.Second)
		c.clientEP.Shutdown()
	}()
	defer func() {
		c.serverEP.Shutdown()
		waitWithTimeout(t, &serverRun, 5*time.Second, "server goroutine")
	}()

	if err := c.clientEP.Connect(); err != nil {
		t.Fatalf("client Endpoint.Connect() failed: %v", err)
	}
	err := sendRecvWithTimeout(t, 10*time.Second, "client Endpoint.SendRecv()", func() error {
		_, err := c.clientEP.SendRecv(0)
		return err
	})
	if err == nil {
		t.Errorf("client Endpoint.SendRecv() succeeded unexpectedly after local shutdown")
	}
}

// TestWakeShutdownDuringSendRecvRemote verifies the peer's Shutdown
// (csShutdown flip plus wake byte) unblocks a blocked SendRecv.
func TestWakeShutdownDuringSendRecvRemote(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()

	var serverRun sync.WaitGroup
	serverRun.Add(1)
	go func() {
		defer serverRun.Done()
		if _, err := c.serverEP.RecvFirst(); err != nil {
			t.Errorf("server Endpoint.RecvFirst() failed: %v", err)
		}
		time.Sleep(time.Second)
		c.serverEP.Shutdown()
	}()
	defer func() {
		c.serverEP.Shutdown()
		waitWithTimeout(t, &serverRun, 5*time.Second, "server goroutine")
	}()

	if err := c.clientEP.Connect(); err != nil {
		t.Fatalf("client Endpoint.Connect() failed: %v", err)
	}
	err := sendRecvWithTimeout(t, 10*time.Second, "client Endpoint.SendRecv()", func() error {
		_, err := c.clientEP.SendRecv(0)
		return err
	})
	if err == nil {
		t.Errorf("client Endpoint.SendRecv() succeeded unexpectedly after remote shutdown")
	}
}

// TestWakePeerCloseWithoutShutdown closes the peer wake end
// without Shutdown while the client is blocked. The client must
// fail promptly instead of spinning forever on a permanently
// ready poll; destroy-without-shutdown teardown depends on this.
func TestWakePeerCloseWithoutShutdown(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()

	var serverRun sync.WaitGroup
	serverRun.Add(1)
	go func() {
		defer serverRun.Done()
		if _, err := c.serverEP.RecvFirst(); err != nil {
			t.Errorf("server Endpoint.RecvFirst() failed: %v", err)
			return
		}
		time.Sleep(time.Second)
		c.serverEP.closeWakePair()
	}()
	defer func() {
		c.serverEP.Shutdown()
		waitWithTimeout(t, &serverRun, 5*time.Second, "server goroutine")
	}()

	if err := c.clientEP.Connect(); err != nil {
		t.Fatalf("client Endpoint.Connect() failed: %v", err)
	}
	start := time.Now()
	err := sendRecvWithTimeout(t, 10*time.Second, "client Endpoint.SendRecv()", func() error {
		_, err := c.clientEP.SendRecv(0)
		return err
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("client Endpoint.SendRecv() succeeded unexpectedly after peer wake close")
	}
	if elapsed > 5*time.Second {
		t.Errorf("client Endpoint.SendRecv() took %v to fail after peer wake close", elapsed)
	}
}

// TestWakeDestroyClosesPair verifies Destroy closes the shared
// (r==w) wake FD and resets it to -1.
func TestWakeDestroyClosesPair(t *testing.T) {
	c := newWakeTestConnection(t)
	clientWakeFD := c.clientEP.wakeR
	serverWakeFD := c.serverEP.wakeR
	c.clientEP.Destroy()
	if c.clientEP.wakeR != -1 || c.clientEP.wakeW != -1 {
		t.Errorf("after Destroy wakeR=%d wakeW=%d, want -1/-1", c.clientEP.wakeR, c.clientEP.wakeW)
	}
	if _, err := hostunix.GetsockoptInt(clientWakeFD, hostunix.SOL_SOCKET, hostunix.SO_TYPE); err == nil {
		t.Errorf("wake FD %d still a valid socket after Destroy; want closed", clientWakeFD)
	}
	c.serverEP.Shutdown()
	c.serverEP.Destroy()
	if c.serverEP.wakeR != -1 || c.serverEP.wakeW != -1 {
		t.Errorf("after Destroy wakeR=%d wakeW=%d, want -1/-1", c.serverEP.wakeR, c.serverEP.wakeW)
	}
	if _, err := hostunix.GetsockoptInt(serverWakeFD, hostunix.SOL_SOCKET, hostunix.SO_TYPE); err == nil {
		t.Errorf("wake FD %d still a valid socket after Destroy; want closed", serverWakeFD)
	}
	c.pwa.Destroy()
}

// TestWakePairIsNonblocking verifies SetWakePair puts the wake FD
// into nonblocking mode.
func TestWakePairIsNonblocking(t *testing.T) {
	c := newWakeTestConnection(t)
	defer c.destroy()
	for _, ep := range []*Endpoint{&c.clientEP, &c.serverEP} {
		done := make(chan error, 1)
		go func(fd int) {
			var buf [1]byte
			_, err := hostunix.Read(fd, buf[:])
			done <- err
		}(ep.wakeR)
		select {
		case err := <-done:
			if err != hostunix.EAGAIN {
				t.Errorf("wake read on empty socket: got %v, want EAGAIN", err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("wake read blocked; wake FD is not nonblocking")
		}
	}
}
