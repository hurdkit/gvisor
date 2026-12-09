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

package syserr

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/abi/linux/errno"
	"gvisor.dev/gvisor/pkg/hostunix"
)

// maxErrno sizes syserr.go's linuxBackwardsTranslations table
// (indexed by *Linux* errno, not host errno). Hurd host errnos are
// Mach-valued (0x40000000|n) and cannot index an array, so host
// translations below use a map. 256 leaves headroom over the
// Linux table's 134.
const maxErrno = 256

var hurdHostTranslations = make(map[hostunix.Errno]*Error)

// hurdLinuxTranslations maps Linux errno numbers to translations.
// It exists for callers that pass Linux-numbered errnos (e.g. via
// pkg/errors/linuxerr values reaching FromError) instead of
// Mach-encoded host errnos. The Mach low byte is Hurd's internal
// numbering, which differs from Linux numbering, so OR-ing a Linux
// number with 0x40000000 would resolve to an unrelated host errno
// (e.g. Linux ELOOP=40 would hit the host errno whose internal
// number is 40, translating to ENOPROTOOPT=90).
var hurdLinuxTranslations = make(map[errno.Errno]*Error)

func getHostTranslation(err hostunix.Errno) *Error {
	if t, ok := hurdHostTranslations[err]; ok {
		return t
	}
	// Linux-numbered fallback via the reverse map.
	if err < 0x40000000 {
		if t, ok := hurdLinuxTranslations[errno.Errno(err)]; ok {
			return t
		}
		// Errors registered with New (no host equivalent, e.g.
		// ELIBBAD) never enter hurdLinuxTranslations, which is
		// only populated by addHostTranslation. They are still
		// present in linuxBackwardsTranslations under their
		// Linux number (populated by New), but that table stores
		// the linuxerr side, not *Error. Reconstruct via the
		// errno-keyed lookup: every New-registered errno has a
		// unique *Error reachable from the package vars; the
		// table below is built from them at init in
		// hurdNewTranslations. Convert the stored linuxerr back
		// through FromError's *errors.Error path would recurse,
		// so consult the dedicated map instead.
		return hurdNewTranslations[errno.Errno(err)]
	}
	return nil
}

func addHostTranslation(host hostunix.Errno, trans *Error) {
	if hurdHostTranslations[host] != nil {
		panic(fmt.Sprintf("duplicate translation for host errno %q (%d)", host.Error(), host))
	}
	hurdHostTranslations[host] = trans
	hurdLinuxTranslations[trans.ToLinux()] = trans
	hostunix.RegisterErrnoLinuxNumber(host, hostunix.Errno(trans.ToLinux()))
}

// The following mirror host_linux.go's extra error variables.
// Errors whose host errno has no Hurd equivalent use New (no host
// translation): FromHost on that value panics as "unknown", which
// is correct — Hurd can never produce it.

var (
	ErrDeadlock                  = New("resource deadlock would occur", errno.EDEADLOCK)                 // Hurd has no EDEADLOCK; no host translation
	ErrChannelOutOfRange         = New("channel number out of range", errno.ECHRNG)                      // Hurd has no ECHRNG; no host translation
	ErrLevelTwoNotSynced         = New("level 2 not synchronized", errno.EL2NSYNC)                       // Hurd has no EL2NSYNC; no host translation
	ErrLevelThreeHalted          = New("level 3 halted", errno.EL3HLT)                                   // Hurd has no EL3HLT; no host translation
	ErrLevelThreeReset           = New("level 3 reset", errno.EL3RST)                                    // Hurd has no EL3RST; no host translation
	ErrLinkNumberOutOfRange      = New("link number out of range", errno.ELNRNG)                         // Hurd has no ELNRNG; no host translation
	ErrProtocolDriverNotAttached = New("protocol driver not attached", errno.EUNATCH)                    // Hurd has no EUNATCH; no host translation
	ErrNoCSIAvailable            = New("no CSI structure available", errno.ENOCSI)                       // Hurd has no ENOCSI; no host translation
	ErrLevelTwoHalted            = New("level 2 halted", errno.EL2HLT)                                   // Hurd has no EL2HLT; no host translation
	ErrInvalidExchange           = New("invalid exchange", errno.EBADE)                                  // Hurd has no EBADE; no host translation
	ErrInvalidRequestDescriptor  = New("invalid request descriptor", errno.EBADR)                        // Hurd has no EBADR; no host translation
	ErrExchangeFull              = New("exchange full", errno.EXFULL)                                    // Hurd has no EXFULL; no host translation
	ErrNoAnode                   = New("no anode", errno.ENOANO)                                         // Hurd has no ENOANO; no host translation
	ErrInvalidRequestCode        = New("invalid request code", errno.EBADRQC)                            // Hurd has no EBADRQC; no host translation
	ErrInvalidSlot               = New("invalid slot", errno.EBADSLT)                                    // Hurd has no EBADSLT; no host translation
	ErrBadFontFile               = New("bad font file format", errno.EBFONT)                             // Hurd has no EBFONT; no host translation
	ErrMachineNotOnNetwork       = New("machine is not on the network", errno.ENONET)                    // Hurd has no ENONET; no host translation
	ErrPackageNotInstalled       = New("package not installed", errno.ENOPKG)                            // Hurd has no ENOPKG; no host translation
	ErrAdvertise                 = New("advertise error", errno.EADV)                                    // Hurd has no EADV; no host translation
	ErrSRMount                   = New("srmount error", errno.ESRMNT)                                    // Hurd has no ESRMNT; no host translation
	ErrSendCommunication         = New("communication error on send", errno.ECOMM)                       // Hurd has no ECOMM; no host translation
	ErrRFS                       = New("RFS specific error", errno.EDOTDOT)                              // Hurd has no EDOTDOT; no host translation
	ErrNetworkNameNotUnique      = New("name not unique on network", errno.ENOTUNIQ)                     // Hurd has no ENOTUNIQ; no host translation
	ErrFDInBadState              = New("file descriptor in bad state", errno.EBADFD)                     // Hurd has no EBADFD; no host translation
	ErrRemoteAddressChanged      = New("remote address changed", errno.EREMCHG)                          // Hurd has no EREMCHG; no host translation
	ErrSharedLibraryInaccessible = New("can not access a needed shared library", errno.ELIBACC)          // Hurd has no ELIBACC; no host translation
	ErrCorruptedSharedLibrary    = New("accessing a corrupted shared library", errno.ELIBBAD)            // Hurd has no ELIBBAD; no host translation
	ErrLibSectionCorrupted       = New(".lib section in a.out corrupted", errno.ELIBSCN)                 // Hurd has no ELIBSCN; no host translation
	ErrTooManySharedLibraries    = New("attempting to link in too many shared libraries", errno.ELIBMAX) // Hurd has no ELIBMAX; no host translation
	ErrSharedLibraryExeced       = New("cannot exec a shared library directly", errno.ELIBEXEC)          // Hurd has no ELIBEXEC; no host translation
	ErrShouldRestart             = New("interrupted system call should be restarted", errno.ERESTART)    // Hurd has no ERESTART; no host translation
	ErrStreamPipe                = New("streams pipe error", errno.ESTRPIPE)                             // Hurd has no ESTRPIPE; no host translation
	ErrStructureNeedsCleaning    = New("structure needs cleaning", errno.EUCLEAN)                        // Hurd has no EUCLEAN; no host translation
	ErrIsNotNamedFile            = New("not a XENIX named type file", errno.ENOTNAM)                     // Hurd has no ENOTNAM; no host translation
	ErrNotAvailable              = New("no XENIX semaphores available", errno.ENAVAIL)                   // Hurd has no ENAVAIL; no host translation
	ErrIsNamedFile               = New("is a named type file", errno.EISNAM)                             // Hurd has no EISNAM; no host translation
	ErrRemoteIO                  = New("remote I/O error", errno.EREMOTEIO)                              // Hurd has no EREMOTEIO; no host translation
	ErrNoMedium                  = New("no medium found", errno.ENOMEDIUM)                               // Hurd has no ENOMEDIUM; no host translation
	ErrWrongMediumType           = New("wrong medium type", errno.EMEDIUMTYPE)                           // Hurd has no EMEDIUMTYPE; no host translation
	ErrNoKey                     = New("required key not available", errno.ENOKEY)                       // Hurd has no ENOKEY; no host translation
	ErrKeyExpired                = New("key has expired", errno.EKEYEXPIRED)                             // Hurd has no EKEYEXPIRED; no host translation
	ErrKeyRevoked                = New("key has been revoked", errno.EKEYREVOKED)                        // Hurd has no EKEYREVOKED; no host translation
	ErrKeyRejected               = New("key was rejected by service", errno.EKEYREJECTED)                // Hurd has no EKEYREJECTED; no host translation
	ErrRFKill                    = New("operation not possible due to RF-kill", errno.ERFKILL)           // Hurd has no ERFKILL; no host translation
	ErrHwPoison                  = New("memory page has hardware error", errno.EHWPOISON)                // Hurd has no EHWPOISON; no host translation
)

// hurdNewTranslations indexes the New-registered (hostless) errors
// above by Linux errno number, for getHostTranslation's
// Linux-numbered fallback. Without it, FromError on a linuxerr
// value with no host equivalent (e.g. ELIBBAD from the loader)
// panics "unknown host errno" instead of resolving, wedging the
// calling task goroutine.
var hurdNewTranslations = map[errno.Errno]*Error{
	ErrDeadlock.ToLinux():                  ErrDeadlock,
	ErrChannelOutOfRange.ToLinux():         ErrChannelOutOfRange,
	ErrLevelTwoNotSynced.ToLinux():         ErrLevelTwoNotSynced,
	ErrLevelThreeHalted.ToLinux():          ErrLevelThreeHalted,
	ErrLevelThreeReset.ToLinux():           ErrLevelThreeReset,
	ErrLinkNumberOutOfRange.ToLinux():      ErrLinkNumberOutOfRange,
	ErrProtocolDriverNotAttached.ToLinux(): ErrProtocolDriverNotAttached,
	ErrNoCSIAvailable.ToLinux():            ErrNoCSIAvailable,
	ErrLevelTwoHalted.ToLinux():            ErrLevelTwoHalted,
	ErrInvalidExchange.ToLinux():           ErrInvalidExchange,
	ErrInvalidRequestDescriptor.ToLinux():  ErrInvalidRequestDescriptor,
	ErrExchangeFull.ToLinux():              ErrExchangeFull,
	ErrNoAnode.ToLinux():                   ErrNoAnode,
	ErrInvalidRequestCode.ToLinux():        ErrInvalidRequestCode,
	ErrInvalidSlot.ToLinux():               ErrInvalidSlot,
	ErrBadFontFile.ToLinux():               ErrBadFontFile,
	ErrMachineNotOnNetwork.ToLinux():       ErrMachineNotOnNetwork,
	ErrPackageNotInstalled.ToLinux():       ErrPackageNotInstalled,
	ErrAdvertise.ToLinux():                 ErrAdvertise,
	ErrSRMount.ToLinux():                   ErrSRMount,
	ErrSendCommunication.ToLinux():         ErrSendCommunication,
	ErrRFS.ToLinux():                       ErrRFS,
	ErrNetworkNameNotUnique.ToLinux():      ErrNetworkNameNotUnique,
	ErrFDInBadState.ToLinux():              ErrFDInBadState,
	ErrRemoteAddressChanged.ToLinux():      ErrRemoteAddressChanged,
	ErrSharedLibraryInaccessible.ToLinux(): ErrSharedLibraryInaccessible,
	ErrCorruptedSharedLibrary.ToLinux():    ErrCorruptedSharedLibrary,
	ErrLibSectionCorrupted.ToLinux():       ErrLibSectionCorrupted,
	ErrTooManySharedLibraries.ToLinux():    ErrTooManySharedLibraries,
	ErrSharedLibraryExeced.ToLinux():       ErrSharedLibraryExeced,
	ErrShouldRestart.ToLinux():             ErrShouldRestart,
	ErrStreamPipe.ToLinux():                ErrStreamPipe,
	ErrStructureNeedsCleaning.ToLinux():    ErrStructureNeedsCleaning,
	ErrIsNotNamedFile.ToLinux():            ErrIsNotNamedFile,
	ErrNotAvailable.ToLinux():              ErrNotAvailable,
	ErrIsNamedFile.ToLinux():               ErrIsNamedFile,
	ErrRemoteIO.ToLinux():                  ErrRemoteIO,
	ErrNoMedium.ToLinux():                  ErrNoMedium,
	ErrWrongMediumType.ToLinux():           ErrWrongMediumType,
	ErrNoKey.ToLinux():                     ErrNoKey,
	ErrKeyExpired.ToLinux():                ErrKeyExpired,
	ErrKeyRevoked.ToLinux():                ErrKeyRevoked,
	ErrKeyRejected.ToLinux():               ErrKeyRejected,
	ErrRFKill.ToLinux():                    ErrRFKill,
	ErrHwPoison.ToLinux():                  ErrHwPoison,
}
