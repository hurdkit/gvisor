// Copyright 2018 The gVisor Authors.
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

package linuxerr_test

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	gErrors "gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostunix"
	_ "gvisor.dev/gvisor/pkg/syserr"
)

var globalError error

func BenchmarkAssignUnix(b *testing.B) {
	for i := b.N; i > 0; i-- {
		globalError = hostunix.EINVAL
	}
}

func BenchmarkAssignLinuxerr(b *testing.B) {
	for i := b.N; i > 0; i-- {
		globalError = linuxerr.EINVAL
	}
}

func BenchmarkCompareUnix(b *testing.B) {
	globalError = hostunix.EAGAIN
	j := 0
	for i := b.N; i > 0; i-- {
		if globalError == hostunix.EINVAL {
			j++
		}
	}
}

func BenchmarkCompareLinuxerr(b *testing.B) {
	globalError = linuxerr.E2BIG
	j := 0
	for i := b.N; i > 0; i-- {
		if globalError == linuxerr.EINVAL {
			j++
		}
	}
}

func BenchmarkSwitchUnix(b *testing.B) {
	globalError = hostunix.EPERM
	j := 0
	for i := b.N; i > 0; i-- {
		switch globalError {
		case hostunix.EINVAL:
			j++
		case hostunix.EINTR:
			j += 2
		case hostunix.EAGAIN:
			j += 3
		}
	}
}

func BenchmarkSwitchLinuxerr(b *testing.B) {
	globalError = linuxerr.EPERM
	j := 0
	for i := b.N; i > 0; i-- {
		switch globalError {
		case linuxerr.EINVAL:
			j++
		case linuxerr.EINTR:
			j += 2
		case linuxerr.EAGAIN:
			j += 3
		}
	}
}

func BenchmarkReturnUnix(b *testing.B) {
	var localError error
	f := func() error {
		return hostunix.EINVAL
	}
	for i := b.N; i > 0; i-- {
		localError = f()
	}
	if localError != nil {
		return
	}
}

func BenchmarkReturnLinuxerr(b *testing.B) {
	var localError error
	f := func() error {
		return linuxerr.EINVAL
	}
	for i := b.N; i > 0; i-- {
		localError = f()
	}
	if localError != nil {
		return
	}
}

func BenchmarkConvertUnixLinuxerr(b *testing.B) {
	var localError error
	for i := b.N; i > 0; i-- {
		localError = linuxerr.ErrorFromUnix(hostunix.EINVAL)
	}
	if localError != nil {
		return
	}
}

func BenchmarkConvertUnixLinuxerrZero(b *testing.B) {
	var localError error
	for i := b.N; i > 0; i-- {
		localError = linuxerr.ErrorFromUnix(hostunix.Errno(0))
	}
	if localError != nil {
		return
	}
}

type translationTestTable struct {
	errIn               error
	expectedBool        bool
	expectedTranslation *gErrors.Error
}

func TestErrorTranslation(t *testing.T) {
	testTable := []translationTestTable{
		{
			errIn: linuxerr.ENOENT,
		},
		{
			errIn: hostunix.ENOENT,
		},
		{
			errIn:               linuxerr.ErrInterrupted,
			expectedBool:        true,
			expectedTranslation: linuxerr.EINTR,
		},
		{
			errIn: linuxerr.ERESTART_RESTARTBLOCK,
		},
		{
			errIn: errors.New("some new error"),
		},
	}
	for _, tt := range testTable {
		t.Run(fmt.Sprintf("err: %v %T", tt.errIn, tt.errIn), func(t *testing.T) {
			err, ok := linuxerr.TranslateError(tt.errIn)
			if (!tt.expectedBool && err != nil) || (tt.expectedBool != ok) {
				t.Fatalf("%v => %v %v expected %v err: nil", tt.errIn, err, ok, tt.expectedBool)
			} else if err != tt.expectedTranslation {
				t.Fatalf("%v => %v expected %v", tt.errIn, err, tt.expectedTranslation)
			}
		})
	}
}

func TestSyscallErrnoToErrors(t *testing.T) {
	for _, tc := range []struct {
		errno hostunix.Errno
		err   error
	}{
		{errno: hostunix.EACCES, err: linuxerr.EACCES},
		{errno: hostunix.EAGAIN, err: linuxerr.EAGAIN},
		{errno: hostunix.EBADF, err: linuxerr.EBADF},
		{errno: hostunix.EBUSY, err: linuxerr.EBUSY},
		{errno: hostunix.EDOM, err: linuxerr.EDOM},
		{errno: hostunix.EEXIST, err: linuxerr.EEXIST},
		{errno: hostunix.EFAULT, err: linuxerr.EFAULT},
		{errno: hostunix.EFBIG, err: linuxerr.EFBIG},
		{errno: hostunix.EINTR, err: linuxerr.EINTR},
		{errno: hostunix.EINVAL, err: linuxerr.EINVAL},
		{errno: hostunix.EIO, err: linuxerr.EIO},
		{errno: hostunix.Errno(errno.ENONET), err: linuxerr.ENONET},
		{errno: hostunix.ENOTDIR, err: linuxerr.ENOTDIR},
		{errno: hostunix.ENOTTY, err: linuxerr.ENOTTY},
		{errno: hostunix.EPERM, err: linuxerr.EPERM},
		{errno: hostunix.EPIPE, err: linuxerr.EPIPE},
		{errno: hostunix.ESPIPE, err: linuxerr.ESPIPE},
		{errno: hostunix.EWOULDBLOCK, err: linuxerr.EAGAIN},
	} {
		t.Run(tc.errno.Error(), func(t *testing.T) {
			e := linuxerr.ErrorFromUnix(hostunix.Errno(tc.errno))
			if e != tc.err {
				t.Fatalf("Mismatch errors: want: %+v %T got: %+v %T", tc.err, tc.err, e, e)
			}
		})
	}
}

// TestEqualsMethod tests that the Equals method correctly compares syerror,
// unix.Errno and linuxerr.
// TODO (b/34162363): Remove this.
func TestEqualsMethod(t *testing.T) {
	noError := linuxerr.ErrorFromUnix(hostunix.Errno(0))
	for _, tc := range []struct {
		name     string
		linuxErr []*gErrors.Error
		err      []error
		equal    bool
	}{
		{
			name:     "compare nil",
			linuxErr: []*gErrors.Error{nil},
			err:      []error{nil, noError, hostunix.Errno(0)},
			equal:    true,
		},
		{
			name:     "linuxerr nil error not",
			linuxErr: []*gErrors.Error{nil},
			err:      []error{hostunix.Errno(1), linuxerr.EPERM, linuxerr.EACCES},
			equal:    false,
		},
		{
			name:     "linuxerr not nil error nil",
			linuxErr: []*gErrors.Error{linuxerr.ENOENT},
			err:      []error{nil, hostunix.Errno(0)},
			equal:    false,
		},
		{
			name:     "equal errors",
			linuxErr: []*gErrors.Error{linuxerr.ESRCH},
			err:      []error{linuxerr.ESRCH, linuxerr.ESRCH, hostunix.Errno(linuxerr.ESRCH.Errno())},
			equal:    true,
		},
		{
			name:     "unequal errors",
			linuxErr: []*gErrors.Error{linuxerr.ENOENT},
			err:      []error{linuxerr.ESRCH, linuxerr.ESRCH, hostunix.Errno(linuxerr.ESRCH.Errno())},
			equal:    false,
		},
		{
			name:     "other error",
			linuxErr: []*gErrors.Error{nil, linuxerr.E2BIG, linuxerr.EINVAL},
			err:      []error{fs.ErrInvalid, io.EOF},
			equal:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, le := range tc.linuxErr {
				for _, e := range tc.err {
					if linuxerr.Equals(le, e) != tc.equal {
						t.Fatalf("Expected %t from Equals method for linuxerr: %s %T and error: %s %T", tc.equal, le, le, e, e)
					}
				}
			}
		})
	}
}

func TestConvertIntr(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		intr     error
		expected error
	}{
		{
			name:     "nil error",
			err:      nil,
			intr:     linuxerr.ERESTARTSYS,
			expected: nil,
		},
		{
			name:     "other error",
			err:      linuxerr.EAGAIN,
			intr:     linuxerr.ERESTARTSYS,
			expected: linuxerr.EAGAIN,
		},
		{
			name:     "ErrInterrupted",
			err:      linuxerr.ErrInterrupted,
			intr:     linuxerr.ERESTARTSYS,
			expected: linuxerr.ERESTARTSYS,
		},
		{
			name:     "EINTR",
			err:      hostunix.EINTR,
			intr:     linuxerr.ERESTARTSYS,
			expected: linuxerr.ERESTARTSYS,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := linuxerr.ConvertIntr(tc.err, tc.intr)
			if got != tc.expected {
				t.Fatalf("ConvertIntr(%v, %v) = %v, want %v", tc.err, tc.intr, got, tc.expected)
			}
		})
	}
}
