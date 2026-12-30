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
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultKeepAliveIdleSeconds     = 7200
	defaultKeepAliveIntervalSeconds = 75
	defaultKeepAliveCount           = 9
)

// keepaliveState tracks guest TCP keepalive timer options on Hurd. pfinet
// accepts SO_KEEPALIVE but has no per-socket TCP_KEEPIDLE/TCP_KEEPINTVL/
// TCP_KEEPCNT and uses fixed host defaults. hostinet accepts and returns the
// guest values and enforces a conservative idle deadline using the guest
// settings; see tools/hurd-keepalive.md.
type keepaliveState struct {
	mu sync.Mutex

	// Atomic fields are read on I/O paths; options are protected by mu.
	enabled atomicbitops.Bool
	armed   atomicbitops.Bool
	expired atomicbitops.Bool
	// probeFailed latches a failed Getpeername probe so Readiness does not
	// retry a syscall on every wakeup for an unconnected socket or listener.
	probeFailed atomicbitops.Bool
	// connectAttempted is set once connect returns success or EINPROGRESS.
	// After that, a failed probe is not latched because the connection may
	// complete without a poll that requests writability.
	connectAttempted atomicbitops.Bool

	// lastActivity is nanoseconds since keepaliveEpoch using the monotonic
	// clock.
	lastActivity atomicbitops.Int64

	// +checklocks:mu
	idle int32
	// +checklocks:mu
	interval int32
	// +checklocks:mu
	count int32
	// +checklocks:mu
	timer *time.Timer
	// +checklocks:mu
	generation uint64
	stopped    atomicbitops.Bool
}

var keepaliveEpoch = time.Now()

func keepaliveNow() int64 {
	return time.Since(keepaliveEpoch).Nanoseconds()
}

func (st *keepaliveState) idleLocked() int32 {
	if st.idle > 0 {
		return st.idle
	}
	return defaultKeepAliveIdleSeconds
}

func (st *keepaliveState) intervalLocked() int32 {
	if st.interval > 0 {
		return st.interval
	}
	return defaultKeepAliveIntervalSeconds
}

func (st *keepaliveState) countLocked() int32 {
	if st.count > 0 {
		return st.count
	}
	return defaultKeepAliveCount
}

func (st *keepaliveState) timeoutLocked() time.Duration {
	seconds := int64(st.idleLocked()) + int64(st.intervalLocked())*int64(st.countLocked())
	return time.Duration(seconds) * time.Second
}

func (st *keepaliveState) stopTimerLocked() {
	if st.timer != nil {
		st.timer.Stop()
		st.timer = nil
	}
	st.generation++
	st.armed.Store(false)
}

func (s *Socket) armKeepaliveLocked() {
	st := &s.keepalive
	if st.stopped.Load() || !st.enabled.Load() || st.expired.Load() || st.timer != nil {
		return
	}
	last := st.lastActivity.Load()
	if last == 0 {
		last = keepaliveNow()
		st.lastActivity.Store(last)
	}
	remaining := st.timeoutLocked() - time.Duration(keepaliveNow()-last)
	if remaining < 0 {
		remaining = 0
	}
	st.generation++
	gen := st.generation
	st.timer = time.AfterFunc(remaining, func() {
		s.keepaliveTimerFired(gen)
	})
	st.armed.Store(true)
}

func (s *Socket) keepaliveMaybeArm() {
	st := &s.keepalive
	if !st.enabled.Load() || st.expired.Load() || st.armed.Load() || st.stopped.Load() || st.probeFailed.Load() {
		return
	}
	// Only connected sockets have a keepalive timer. SO_KEEPALIVE set on an
	// unconnected client or listener is armed after connect or the first I/O.
	if _, err := hostunix.Getpeername(s.fd); err != nil {
		if !st.connectAttempted.Load() {
			st.probeFailed.Store(true)
			// Connect may have started during the probe.
			if st.connectAttempted.Load() {
				st.probeFailed.Store(false)
			}
		}
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stopped.Load() || !st.enabled.Load() || st.expired.Load() || st.timer != nil {
		return
	}
	s.armKeepaliveLocked()
}

func (s *Socket) keepaliveMaybeArmPolled(r waiter.EventMask) {
	if r&waiter.EventOut != 0 {
		// A writable poll result can indicate async connect completion.
		s.keepalive.probeFailed.Store(false)
	}
	s.keepaliveMaybeArm()
}

func (s *Socket) keepaliveTimerFired(gen uint64) {
	st := &s.keepalive
	st.mu.Lock()
	if st.stopped.Load() || gen != st.generation || !st.enabled.Load() {
		st.mu.Unlock()
		return
	}
	st.timer = nil
	st.armed.Store(false)
	now := keepaliveNow()
	last := st.lastActivity.Load()
	if last == 0 {
		last = now
		st.lastActivity.Store(last)
	}
	if remaining := st.timeoutLocked() - time.Duration(now-last); remaining > 0 {
		st.generation++
		nextGen := st.generation
		st.timer = time.AfterFunc(remaining, func() {
			s.keepaliveTimerFired(nextGen)
		})
		st.armed.Store(true)
		st.mu.Unlock()
		return
	}
	st.expired.Store(true)
	fd := s.fd
	if fd >= 0 {
		_ = hostunix.Shutdown(fd, hostunix.SHUT_RDWR)
	}
	st.mu.Unlock()
	log.Debugf("hostinet: Hurd TCP keepalive fallback timed out socket FD %d", fd)
	s.queue.Notify(waiter.EventErr | waiter.EventHUp | waiter.EventRdHUp | waiter.EventIn)
}

func (s *Socket) keepaliveSetEnabled(enabled bool) {
	st := &s.keepalive
	st.probeFailed.Store(false)
	st.mu.Lock()
	wasEnabled := st.enabled.Load()
	if enabled {
		if !wasEnabled {
			st.lastActivity.Store(keepaliveNow())
		}
		st.enabled.Store(true)
		st.stopTimerLocked()
	} else {
		st.enabled.Store(false)
		st.stopTimerLocked()
	}
	st.mu.Unlock()
	if enabled {
		s.keepaliveMaybeArm()
	}
}

func (s *Socket) keepaliveSetTimerOption(name int, value int32) {
	st := &s.keepalive
	st.probeFailed.Store(false)
	st.mu.Lock()
	switch name {
	case linux.TCP_KEEPIDLE:
		st.idle = value
	case linux.TCP_KEEPINTVL:
		st.interval = value
	case linux.TCP_KEEPCNT:
		st.count = value
	}
	st.stopTimerLocked()
	st.mu.Unlock()
	s.keepaliveMaybeArm()
}

func (s *Socket) keepaliveGetTimerOption(name int) int32 {
	st := &s.keepalive
	st.mu.Lock()
	defer st.mu.Unlock()
	switch name {
	case linux.TCP_KEEPIDLE:
		return st.idleLocked()
	case linux.TCP_KEEPINTVL:
		return st.intervalLocked()
	case linux.TCP_KEEPCNT:
		return st.countLocked()
	default:
		return 0
	}
}

func (s *Socket) keepaliveEnabled() bool {
	return s.keepalive.enabled.Load()
}

func (s *Socket) keepaliveTimedOut() bool {
	return s.keepalive.expired.Load()
}

func (s *Socket) keepaliveTouch() {
	st := &s.keepalive
	if !st.enabled.Load() || st.expired.Load() {
		return
	}
	st.probeFailed.Store(false)
	st.lastActivity.Store(keepaliveNow())
	if !st.armed.Load() {
		s.keepaliveMaybeArm()
	}
}

func (s *Socket) keepaliveConnectStarted() {
	st := &s.keepalive
	st.connectAttempted.Store(true)
	st.probeFailed.Store(false)
}

func (s *Socket) keepaliveConnectSucceeded() {
	st := &s.keepalive
	st.probeFailed.Store(false)
	st.mu.Lock()
	st.expired.Store(false)
	st.lastActivity.Store(keepaliveNow())
	st.stopTimerLocked()
	if st.enabled.Load() && !st.stopped.Load() {
		s.armKeepaliveLocked()
	}
	st.mu.Unlock()
}

func (s *Socket) keepaliveStop() {
	st := &s.keepalive
	st.stopped.Store(true)
	st.mu.Lock()
	st.stopTimerLocked()
	st.mu.Unlock()
}

func (s *Socket) keepaliveRestoreState(enabled bool, idle, interval, count int32) {
	st := &s.keepalive
	st.probeFailed.Store(false)
	st.connectAttempted.Store(false)
	st.mu.Lock()
	st.enabled.Store(enabled)
	st.idle = idle
	st.interval = interval
	st.count = count
	st.lastActivity.Store(0)
	st.stopTimerLocked()
	st.mu.Unlock()
	if enabled {
		s.keepaliveMaybeArm()
	}
}

func (s *Socket) keepaliveInherit(parent *Socket) {
	pst := &parent.keepalive
	pst.mu.Lock()
	enabled := pst.enabled.Load()
	idle := pst.idleLocked()
	interval := pst.intervalLocked()
	count := pst.countLocked()
	pst.mu.Unlock()
	if enabled {
		if err := hurdSetKeepAlive(s.fd, true); err != nil {
			log.Debugf("hostinet: inheriting SO_KEEPALIVE on accepted socket: %v", err)
			enabled = false
		}
	}
	s.keepaliveRestoreState(enabled, idle, interval, count)
}

func hurdSetKeepAlive(fd int, enabled bool) error {
	v := int32(0)
	if enabled {
		v = 1
	}
	_, _, errno := hostunix.Syscall6(hostunix.SYS_SETSOCKOPT, uintptr(fd), uintptr(linux.SOL_SOCKET), uintptr(linux.SO_KEEPALIVE), uintptr(unsafe.Pointer(&v)), 4, 0)
	if errno != 0 && errno != hostunix.ENOPROTOOPT {
		return errno
	}
	return nil
}
