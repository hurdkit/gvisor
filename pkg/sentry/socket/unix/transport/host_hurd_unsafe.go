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

package transport

import (
	"syscall"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/log"
)

var usingRootCredsLogger = log.BasicRateLimitedLogger(time.Minute)

// fdReadVec receives from fd to bufs (Hurd twin). Loops singular
// recvmsg per buffer; SEQPACKET datagram boundaries preserved by
// stopping after the first short read (see unet hurd notes).
func fdReadVec(fd int, bufs [][]byte, control []byte, peek bool, maxlen int64) (readLen int64, msgLen int64, controlLen uint64, controlTrunc bool, err error) {
	length, iovecs, intermediate, berr := buildIovec(bufs, maxlen, true)
	_ = iovecs
	if berr != nil && len(bufs) == 0 {
		return 0, 0, 0, false, berr
	}
	flags := syscall.MSG_DONTWAIT | syscall.MSG_TRUNC
	if peek {
		flags |= syscall.MSG_PEEK
	}
	var total int
	var lastErr error
	for _, b := range bufs {
		n, _, rf, _, rerr := syscall.Recvmsg(fd, b, control, flags)
		if rf&syscall.MSG_CTRUNC != 0 {
			controlTrunc = true
		}
		if rerr != nil {
			lastErr = rerr
			break
		}
		total += n
		if n < len(b) {
			break
		}
	}
	if lastErr != nil && total == 0 {
		return 0, 0, 0, false, errnoOf(lastErr)
	}
	if intermediate != nil {
		copyToMulti(bufs, intermediate)
	}
	// controlLen: bytes of control buffer actually filled is not
	// returned by stdlib Recvmsg separately; approximate with full
	// capacity when any control was requested (callers re-parse).
	cl := uint64(0)
	if len(control) > 0 {
		cl = uint64(len(control))
	}
	if int64(total) > length {
		return length, int64(total), cl, controlTrunc, nil
	}
	return int64(total), int64(total), cl, controlTrunc, nil
}

func fdWriteVec(fd int, bufs [][]byte, maxlen int64, truncate bool, creds bool) (int64, int64, error) {
	length, _, intermediate, berr := buildIovec(bufs, maxlen, truncate)
	if berr != nil && len(bufs) == 0 {
		return 0, length, berr
	}
	if intermediate != nil {
		copyFromMulti(intermediate, bufs)
	}
	var control []byte
	if creds {
		// Hurd has no SCM_CREDENTIALS substrate. Fail loudly
		// rather than silently dropping credentials: callers
		// only request creds when Passcred() reported true, which
		// is never the case on Hurd (SO_PASSCRED unsupported).
		return 0, length, hostunix.EINVAL
	}
	total := 0
	for _, b := range bufs {
		if err := syscall.Sendmsg(fd, b, control, nil, syscall.MSG_DONTWAIT|syscall.MSG_NOSIGNAL); err != nil {
			if total > 0 {
				return int64(total), length, berr
			}
			return 0, length, errnoOf(err)
		}
		total += len(b)
	}
	return int64(total), length, berr
}

func errnoOf(err error) hostunix.Errno {
	if e, ok := err.(hostunix.Errno); ok {
		return e
	}
	if e, ok := err.(syscall.Errno); ok {
		return hostunix.Errno(e)
	}
	return hostunix.EIO
}

var _ = unsafe.Pointer(nil)
