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

// Package syserr contains sandbox-internal errors. These errors are distinct
// from both the errors returned by host system calls and the errors returned
// to sandboxed applications.
package syserr

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/errors"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/safecopy"
)

// Error represents an internal error.
type Error struct {
	// message is the human readable form of this Error.
	message string

	// noTranslation indicates that this Error cannot be translated to a
	// errno.Errno.
	noTranslation bool

	// errno is the errno.Errno this Error should be translated to.
	errno errno.Errno
}

// New creates a new Error and adds a translation for it.
//
// New must only be called at init.
func New(message string, linuxTranslation errno.Errno) *Error {
	err := &Error{message: message, errno: linuxTranslation}

	// TODO(b/34162363): Remove this.
	if int(err.errno) >= len(linuxBackwardsTranslations) {
		panic(fmt.Sprint("invalid errno: ", err.errno))
	}

	e := error(hostunix.Errno(err.errno))
	// linuxerr.ErrWouldBlock gets translated to linuxerr.EWOULDBLOCK and
	// enables proper blocking semantics. This should temporary address the
	// class of blocking bugs that keep popping up with the current state of
	// the error space.
	if err.errno == linuxerr.EWOULDBLOCK.Errno() {
		e = linuxerr.ErrWouldBlock
	}
	linuxBackwardsTranslations[err.errno] = linuxBackwardsTranslation{err: e, ok: true}

	return err
}

// NewDynamic creates a new error with a dynamic error message and an errno
// translation.
//
// NewDynamic should only be used sparingly and not be used for static error
// messages. Errors with static error messages should be declared with New as
// global variables.
func NewDynamic(message string, linuxTranslation errno.Errno) *Error {
	return &Error{message: message, errno: linuxTranslation}
}

func newWithHost(message string, linuxTranslation errno.Errno, hostErrno hostunix.Errno) *Error {
	e := New(message, linuxTranslation)
	addHostTranslation(hostErrno, e)
	return e
}

// String implements fmt.Stringer.String.
func (e *Error) String() string {
	if e == nil {
		return "<nil>"
	}
	return e.message
}

type linuxBackwardsTranslation struct {
	err error
	ok  bool
}

// TODO(b/34162363): Remove this.
var linuxBackwardsTranslations [maxErrno]linuxBackwardsTranslation

// ToError translates an Error to a corresponding error value.
//
// TODO(b/34162363): Remove this.
func (e *Error) ToError() error {
	if e == nil {
		return nil
	}
	if e.noTranslation {
		panic(fmt.Sprintf("error %q does not support translation", e.message))
	}
	err := int(e.errno)
	if err == errno.NOERRNO {
		return nil
	}
	if err >= len(linuxBackwardsTranslations) || !linuxBackwardsTranslations[err].ok {
		panic(fmt.Sprintf("unknown error %q (%d)", e.message, err))
	}
	return linuxBackwardsTranslations[err].err
}

// ToLinux converts the Error to a Linux ABI error that can be returned to the
// application.
func (e *Error) ToLinux() errno.Errno {
	if e.noTranslation {
		panic(fmt.Sprintf("No Linux ABI translation available for %q", e.message))
	}
	return e.errno
}

// AnnotatedError represents an error with an additional message.
type AnnotatedError struct {
	error   *Error
	message string
}

// Error implements Error() for the error interface
func (e *AnnotatedError) Error() string {
	return fmt.Sprintf("%s: %s", e.error.String(), e.message)
}

// NewAnnotatedError creates a new AnnotatedError with the given error and message.
func NewAnnotatedError(error *Error, message string) *AnnotatedError {
	return &AnnotatedError{error: error, message: message}
}

// GetError returns the underlying error.
func (e *AnnotatedError) GetError() *Error {
	return e.error
}

// TODO(b/34162363): Remove or replace most of these errors.
//
// Some of the errors should be replaced with package specific errors and
// others should be removed entirely.
//
// Note that some errors are declared in platform-specific files.
var (
	ErrNotPermitted               = newWithHost("operation not permitted", errno.EPERM, hostunix.EPERM)
	ErrNoFileOrDir                = newWithHost("no such file or directory", errno.ENOENT, hostunix.ENOENT)
	ErrNoProcess                  = newWithHost("no such process", errno.ESRCH, hostunix.ESRCH)
	ErrInterrupted                = newWithHost("interrupted system call", errno.EINTR, hostunix.EINTR)
	ErrIO                         = newWithHost("I/O error", errno.EIO, hostunix.EIO)
	ErrDeviceOrAddress            = newWithHost("no such device or address", errno.ENXIO, hostunix.ENXIO)
	ErrTooManyArgs                = newWithHost("argument list too long", errno.E2BIG, hostunix.E2BIG)
	ErrEcec                       = newWithHost("exec format error", errno.ENOEXEC, hostunix.ENOEXEC)
	ErrBadFD                      = newWithHost("bad file number", errno.EBADF, hostunix.EBADF)
	ErrNoChild                    = newWithHost("no child processes", errno.ECHILD, hostunix.ECHILD)
	ErrTryAgain                   = newWithHost("try again", errno.EAGAIN, hostunix.EAGAIN)
	ErrNoMemory                   = newWithHost("out of memory", errno.ENOMEM, hostunix.ENOMEM)
	ErrPermissionDenied           = newWithHost("permission denied", errno.EACCES, hostunix.EACCES)
	ErrBadAddress                 = newWithHost("bad address", errno.EFAULT, hostunix.EFAULT)
	ErrNotBlockDevice             = newWithHost("block device required", errno.ENOTBLK, hostunix.ENOTBLK)
	ErrBusy                       = newWithHost("device or resource busy", errno.EBUSY, hostunix.EBUSY)
	ErrExists                     = newWithHost("file exists", errno.EEXIST, hostunix.EEXIST)
	ErrCrossDeviceLink            = newWithHost("cross-device link", errno.EXDEV, hostunix.EXDEV)
	ErrNoDevice                   = newWithHost("no such device", errno.ENODEV, hostunix.ENODEV)
	ErrNotDir                     = newWithHost("not a directory", errno.ENOTDIR, hostunix.ENOTDIR)
	ErrIsDir                      = newWithHost("is a directory", errno.EISDIR, hostunix.EISDIR)
	ErrInvalidArgument            = newWithHost("invalid argument", errno.EINVAL, hostunix.EINVAL)
	ErrFileTableOverflow          = newWithHost("file table overflow", errno.ENFILE, hostunix.ENFILE)
	ErrTooManyOpenFiles           = newWithHost("too many open files", errno.EMFILE, hostunix.EMFILE)
	ErrNotTTY                     = newWithHost("not a typewriter", errno.ENOTTY, hostunix.ENOTTY)
	ErrTestFileBusy               = newWithHost("text file busy", errno.ETXTBSY, hostunix.ETXTBSY)
	ErrFileTooBig                 = newWithHost("file too large", errno.EFBIG, hostunix.EFBIG)
	ErrNoSpace                    = newWithHost("no space left on device", errno.ENOSPC, hostunix.ENOSPC)
	ErrIllegalSeek                = newWithHost("illegal seek", errno.ESPIPE, hostunix.ESPIPE)
	ErrReadOnlyFS                 = newWithHost("read-only file system", errno.EROFS, hostunix.EROFS)
	ErrTooManyLinks               = newWithHost("too many links", errno.EMLINK, hostunix.EMLINK)
	ErrBrokenPipe                 = newWithHost("broken pipe", errno.EPIPE, hostunix.EPIPE)
	ErrDomain                     = newWithHost("math argument out of domain of func", errno.EDOM, hostunix.EDOM)
	ErrRange                      = newWithHost("math result not representable", errno.ERANGE, hostunix.ERANGE)
	ErrNameTooLong                = newWithHost("file name too long", errno.ENAMETOOLONG, hostunix.ENAMETOOLONG)
	ErrNoLocksAvailable           = newWithHost("no record locks available", errno.ENOLCK, hostunix.ENOLCK)
	ErrInvalidSyscall             = newWithHost("invalid system call number", errno.ENOSYS, hostunix.ENOSYS)
	ErrDirNotEmpty                = newWithHost("directory not empty", errno.ENOTEMPTY, hostunix.ENOTEMPTY)
	ErrLinkLoop                   = newWithHost("too many symbolic links encountered", errno.ELOOP, hostunix.ELOOP)
	ErrNoMessage                  = newWithHost("no message of desired type", errno.ENOMSG, hostunix.ENOMSG)
	ErrIdentifierRemoved          = newWithHost("identifier removed", errno.EIDRM, hostunix.EIDRM)
	ErrNotStream                  = newWithHost("device not a stream", errno.ENOSTR, hostunix.ENOSTR)
	ErrNoDataAvailable            = newWithHost("no data available", errno.ENODATA, hostunix.ENODATA)
	ErrTimerExpired               = newWithHost("timer expired", errno.ETIME, hostunix.ETIME)
	ErrStreamsResourceDepleted    = newWithHost("out of streams resources", errno.ENOSR, hostunix.ENOSR)
	ErrIsRemote                   = newWithHost("object is remote", errno.EREMOTE, hostunix.EREMOTE)
	ErrNoLink                     = newWithHost("link has been severed", errno.ENOLINK, hostunix.ENOLINK)
	ErrProtocol                   = newWithHost("protocol error", errno.EPROTO, hostunix.EPROTO)
	ErrMultihopAttempted          = newWithHost("multihop attempted", errno.EMULTIHOP, hostunix.EMULTIHOP)
	ErrInvalidDataMessage         = newWithHost("not a data message", errno.EBADMSG, hostunix.EBADMSG)
	ErrOverflow                   = newWithHost("value too large for defined data type", errno.EOVERFLOW, hostunix.EOVERFLOW)
	ErrIllegalByteSequence        = newWithHost("illegal byte sequence", errno.EILSEQ, hostunix.EILSEQ)
	ErrTooManyUsers               = newWithHost("too many users", errno.EUSERS, hostunix.EUSERS)
	ErrNotASocket                 = newWithHost("socket operation on non-socket", errno.ENOTSOCK, hostunix.ENOTSOCK)
	ErrDestinationAddressRequired = newWithHost("destination address required", errno.EDESTADDRREQ, hostunix.EDESTADDRREQ)
	ErrMessageTooLong             = newWithHost("message too long", errno.EMSGSIZE, hostunix.EMSGSIZE)
	ErrWrongProtocolForSocket     = newWithHost("protocol wrong type for socket", errno.EPROTOTYPE, hostunix.EPROTOTYPE)
	ErrProtocolNotAvailable       = newWithHost("protocol not available", errno.ENOPROTOOPT, hostunix.ENOPROTOOPT)
	ErrProtocolNotSupported       = newWithHost("protocol not supported", errno.EPROTONOSUPPORT, hostunix.EPROTONOSUPPORT)
	ErrSocketNotSupported         = newWithHost("socket type not supported", errno.ESOCKTNOSUPPORT, hostunix.ESOCKTNOSUPPORT)
	ErrEndpointOperation          = newWithHost("operation not supported on transport endpoint", errno.EOPNOTSUPP, hostunix.EOPNOTSUPP)
	ErrProtocolFamilyNotSupported = newWithHost("protocol family not supported", errno.EPFNOSUPPORT, hostunix.EPFNOSUPPORT)
	ErrAddressFamilyNotSupported  = newWithHost("address family not supported by protocol", errno.EAFNOSUPPORT, hostunix.EAFNOSUPPORT)
	ErrAddressInUse               = newWithHost("address already in use", errno.EADDRINUSE, hostunix.EADDRINUSE)
	ErrAddressNotAvailable        = newWithHost("cannot assign requested address", errno.EADDRNOTAVAIL, hostunix.EADDRNOTAVAIL)
	ErrNetworkDown                = newWithHost("network is down", errno.ENETDOWN, hostunix.ENETDOWN)
	ErrNetworkUnreachable         = newWithHost("network is unreachable", errno.ENETUNREACH, hostunix.ENETUNREACH)
	ErrNetworkReset               = newWithHost("network dropped connection because of reset", errno.ENETRESET, hostunix.ENETRESET)
	ErrConnectionAborted          = newWithHost("software caused connection abort", errno.ECONNABORTED, hostunix.ECONNABORTED)
	ErrConnectionReset            = newWithHost("connection reset by peer", errno.ECONNRESET, hostunix.ECONNRESET)
	ErrNoBufferSpace              = newWithHost("no buffer space available", errno.ENOBUFS, hostunix.ENOBUFS)
	ErrAlreadyConnected           = newWithHost("transport endpoint is already connected", errno.EISCONN, hostunix.EISCONN)
	ErrNotConnected               = newWithHost("transport endpoint is not connected", errno.ENOTCONN, hostunix.ENOTCONN)
	ErrShutdown                   = newWithHost("cannot send after transport endpoint shutdown", errno.ESHUTDOWN, hostunix.ESHUTDOWN)
	ErrTooManyRefs                = newWithHost("too many references: cannot splice", errno.ETOOMANYREFS, hostunix.ETOOMANYREFS)
	ErrTimedOut                   = newWithHost("connection timed out", errno.ETIMEDOUT, hostunix.ETIMEDOUT)
	ErrConnectionRefused          = newWithHost("connection refused", errno.ECONNREFUSED, hostunix.ECONNREFUSED)
	ErrHostDown                   = newWithHost("host is down", errno.EHOSTDOWN, hostunix.EHOSTDOWN)
	ErrHostUnreachable            = newWithHost("no route to host", errno.EHOSTUNREACH, hostunix.EHOSTUNREACH)
	ErrAlreadyInProgress          = newWithHost("operation already in progress", errno.EALREADY, hostunix.EALREADY)
	ErrInProgress                 = newWithHost("operation now in progress", errno.EINPROGRESS, hostunix.EINPROGRESS)
	ErrStaleFileHandle            = newWithHost("stale file handle", errno.ESTALE, hostunix.ESTALE)
	ErrQuotaExceeded              = newWithHost("quota exceeded", errno.EDQUOT, hostunix.EDQUOT)
	ErrCanceled                   = newWithHost("operation canceled", errno.ECANCELED, hostunix.ECANCELED)
	ErrOwnerDied                  = newWithHost("owner died", errno.EOWNERDEAD, hostunix.EOWNERDEAD)
	ErrNotRecoverable             = newWithHost("state not recoverable", errno.ENOTRECOVERABLE, hostunix.ENOTRECOVERABLE)

	// ErrWouldBlock translates to EWOULDBLOCK which is the same as EAGAIN
	// on Linux.
	ErrWouldBlock = New("operation would block", errno.EWOULDBLOCK)
)

// FromHost translates a hostunix.Errno to a corresponding Error value.
func FromHost(err hostunix.Errno) *Error {
	got := getHostTranslation(err)
	if got == nil {
		panic(fmt.Sprintf("unknown host errno %q (%d)", err.Error(), err))
	}
	return got
}

// IsValid checks if the given errno is a valid errno which can be translated
// to an Error.
func IsValid(err hostunix.Errno) bool {
	return getHostTranslation(err) != nil
}

// FromError converts a generic error to an *Error.
//
// TODO(b/34162363): Remove this function.
func FromError(err error) *Error {
	if err == nil {
		return nil
	}

	switch e := err.(type) {
	case hostunix.Errno:
		return FromHost(e)
	case *errors.Error:
		if linuxerr.IsRestartError(e) {
			return ErrInterrupted
		}
		return FromHost(hostunix.Errno(e.Errno()))
	case safecopy.SegvError, safecopy.BusError, safecopy.AlignmentError:
		return FromHost(hostunix.EFAULT)
	}

	msg := fmt.Sprintf("err: %s type: %T", err.Error(), err)
	panic(msg)
}
