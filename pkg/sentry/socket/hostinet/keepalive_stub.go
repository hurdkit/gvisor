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

//go:build !hurd

package hostinet

import "gvisor.dev/gvisor/pkg/waiter"

// keepaliveState is empty on non-Hurd hosts, which configure TCP keepalive
// timers through the host kernel.
type keepaliveState struct{}

func (s *Socket) keepaliveSetEnabled(bool)                        {}
func (s *Socket) keepaliveSetTimerOption(int, int32)              {}
func (s *Socket) keepaliveGetTimerOption(int) int32               { return 0 }
func (s *Socket) keepaliveEnabled() bool                          { return false }
func (s *Socket) keepaliveTimedOut() bool                         { return false }
func (s *Socket) keepaliveTouch()                                 {}
func (s *Socket) keepaliveConnectStarted()                        {}
func (s *Socket) keepaliveConnectSucceeded()                      {}
func (s *Socket) keepaliveStop()                                  {}
func (s *Socket) keepaliveMaybeArm()                              {}
func (s *Socket) keepaliveMaybeArmPolled(waiter.EventMask)        {}
func (s *Socket) keepaliveRestoreState(bool, int32, int32, int32) {}
func (s *Socket) keepaliveInherit(*Socket)                        {}
func hurdSetKeepAlive(int, bool) error                            { return nil }
