// Copyright 2021 The gVisor Authors.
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

package time

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
)

func BenchmarkReferenceClockSample(b *testing.B) {
	for _, tc := range []struct {
		name string
		id   ClockID
	}{{"monotonic", Monotonic}, {"realtime", Realtime}} {
		b.Run(tc.name, func(b *testing.B) {
			clock := syscallTSCReferenceClocks{}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := clock.Sample(tc.id); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestClockGetTime(t *testing.T) {
	ts := hostunix.Timespec{}
	if ret := vdsoClockGettime(linux.CLOCK_MONOTONIC, &ts); ret != 0 {
		t.Fatalf("Unexpected error code: %v", ret)
	}
	sts := hostunix.Timespec{}
	if runtime.GOOS == "hurd" {
		// No trap numbers on Hurd (hostunix.RawSyscall is a
		// stub); vdsoClockGettime itself is libc-backed there.
		if err := hostunix.ClockGettime(int(linux.CLOCK_MONOTONIC), &sts); err != nil {
			t.Fatalf("Unexpected error code: %v", err)
		}
	} else if _, _, errno := hostunix.RawSyscall(hostunix.SYS_CLOCK_GETTIME,
		uintptr(linux.CLOCK_MONOTONIC),
		uintptr(unsafe.Pointer(&sts)), 0); errno != 0 {
		t.Fatalf("Unexpected error code: %v", errno)
	}
	// Check that ts.Sec is in [sts.Sec, sts.Sec + 5].
	if sts.Sec < ts.Sec || sts.Sec > ts.Sec+5 {
		t.Fatalf("Unexpected delta: vdso %+v syscall %+v", ts, sts)
	}
}

func TestClockGetTimeEINVAL(t *testing.T) {
	ts := hostunix.Timespec{}
	if ret := vdsoClockGettime(-1, &ts); ret != -int(syscall.EINVAL) {
		t.Fatalf("Unexpected error code: %v", ret)
	}
}

// TestClockGetTimeSignal verifies that asynchronous signals delivered while a
// thread is calling vdsoClockGettime are handled safely.
func TestClockGetTimeSignal(t *testing.T) {
	// Tgkill has no Hurd substrate (hostunix.Tgkill is ENOSYS;
	// Hurd signals are per-task), so the signal storm cannot
	// be delivered there.
	if runtime.GOOS == "hurd" {
		t.Skip("tgkill unsupported on Hurd")
	}
	tidCh := make(chan int, 1)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tidCh <- hostunix.Gettid()
		var ts hostunix.Timespec
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			if ret := vdsoClockGettime(linux.CLOCK_MONOTONIC, &ts); ret != 0 {
				t.Errorf("Unexpected error code: %v", ret)
				return
			}
		}
	}()

	pid := hostunix.Getpid()
	tid := <-tidCh
	for i := 0; i < 10000; i++ {
		if err := hostunix.Tgkill(pid, tid, hostunix.SIGCHLD); err != nil {
			t.Fatalf("Tgkill failed: %v", err)
		}
	}
	close(stopCh)
	<-doneCh
}
