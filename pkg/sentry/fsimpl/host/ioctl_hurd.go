// Copyright 2020 The gVisor Authors.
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

package host

import (
	"unsafe"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostunix"
)

func ioctlGetTermios(fd int) (*linux.Termios, error) {
	ht, err := hostunix.IoctlGetTermios(fd, linux.TCGETS)
	if err != nil {
		return nil, err
	}
	return hostTermiosToLinux(ht), nil
}

// IsTTY returns whether the given file descriptor is a terminal.
func IsTTY(fd int) bool {
	_, err := ioctlGetTermios(fd)
	return err == nil
}

func ioctlSetTermios(fd int, req uint64, t *linux.Termios) error {
	return hostunix.IoctlSetTermios(fd, uint(req), linuxTermiosToHost(t))
}

func ioctlGetWinsize(fd int) (*linux.Winsize, error) {
	ws, err := hostunix.IoctlGetWinsize(fd)
	if err != nil {
		return nil, err
	}
	return (*linux.Winsize)(unsafe.Pointer(ws)), nil
}

func ioctlSetWinsize(fd int, w *linux.Winsize) error {
	return hostunix.IoctlSetWinsize(fd, (*hostunix.Winsize)(unsafe.Pointer(w)))
}

// Hurd struct termios has no line-discipline byte and carries
// 20 control characters (Linux 19) plus ispeed/ospeed fields;
// convert field-wise instead of aliasing buffers.
// Neither the flag bit layouts nor the c_cc indices coincide
// between Hurd (BSD-style, see Hurd glibc bits/termios.h) and
// Linux, so both flag words and Cc are translated explicitly
// below. Copying raw values (the previous behavior) scrambles
// every Cc entry and most flag bits: guest stty showed VERASE
// in VKILL, VINTR in VSTART, and ISIG clear while set, and
// canonical erase/kill processing used the wrong characters.

// Hurd flag bits (Hurd glibc bits/termios.h). Linux equivalents
// are the constants in pkg/abi/linux.
const (
	hurdIGNBRK  = 1 << 0
	hurdBRKINT  = 1 << 1
	hurdIGNPAR  = 1 << 2
	hurdPARMRK  = 1 << 3
	hurdINPCK   = 1 << 4
	hurdISTRIP  = 1 << 5
	hurdINLCR   = 1 << 6
	hurdIGNCR   = 1 << 7
	hurdICRNL   = 1 << 8
	hurdIXON    = 1 << 9
	hurdIXOFF   = 1 << 10
	hurdIXANY   = 1 << 11
	hurdIMAXBEL = 1 << 13
	hurdIUCLC   = 1 << 14

	hurdOPOST  = 1 << 0
	hurdONLCR  = 1 << 1
	hurdOCRNL  = 1 << 4
	hurdONOCR  = 1 << 5
	hurdONLRET = 1 << 6
	hurdTAB3   = 1 << 2
	hurdOLCUC  = 1 << 17
	hurdOFILL  = 1 << 18
	hurdOFDEL  = 1 << 19

	hurdCSIZE   = 3 << 8
	hurdCSTOPB  = 1 << 10
	hurdCREAD   = 1 << 11
	hurdPARENB  = 1 << 12
	hurdPARODD  = 1 << 13
	hurdHUPCL   = 1 << 14
	hurdCLOCAL  = 1 << 15
	hurdCRTSCTS = 1 << 16
	hurdCDTRCTS = 1 << 17
	hurdMDMBUF  = 1 << 20

	hurdECHOKE     = 1 << 0
	hurdECHOE      = 1 << 1
	hurdECHOK      = 1 << 2
	hurdECHO       = 1 << 3
	hurdECHONL     = 1 << 4
	hurdECHOPRT    = 1 << 5
	hurdECHOCTL    = 1 << 6
	hurdISIG       = 1 << 7
	hurdICANON     = 1 << 8
	hurdIEXTEN     = 1 << 10
	hurdEXTPROC    = 1 << 11
	hurdTOSTOP     = 1 << 22
	hurdFLUSHO     = 1 << 23
	hurdXCASE      = 1 << 24
	hurdNOKERNINFO = 1 << 25
	hurdPENDIN     = 1 << 29
	hurdNOFLSH     = 1 << 31
)

// bitPair maps one flag bit between the Linux and Hurd layouts.
type bitPair struct{ linux, hurd uint32 }

func mapBits(v uint32, pairs []bitPair, toHurd bool) uint32 {
	var out uint32
	for _, p := range pairs {
		// toHurd=false converts Hurd -> Linux (input holds Hurd
		// bits); toHurd=true converts Linux -> Hurd.
		from, to := p.hurd, p.linux
		if toHurd {
			from, to = to, from
		}
		if v&from != 0 {
			out |= to
		}
	}
	return out
}

var hurdInputBits = []bitPair{
	{linux.IGNBRK, hurdIGNBRK},
	{linux.BRKINT, hurdBRKINT},
	{linux.IGNPAR, hurdIGNPAR},
	{linux.PARMRK, hurdPARMRK},
	{linux.INPCK, hurdINPCK},
	{linux.ISTRIP, hurdISTRIP},
	{linux.INLCR, hurdINLCR},
	{linux.IGNCR, hurdIGNCR},
	{linux.ICRNL, hurdICRNL},
	{linux.IXON, hurdIXON},
	{linux.IXOFF, hurdIXOFF},
	{linux.IXANY, hurdIXANY},
	{linux.IMAXBEL, hurdIMAXBEL},
	{linux.IUCLC, hurdIUCLC},
	// IUTF8 has no Hurd equivalent and is dropped both ways.
}

var hurdOutputBits = []bitPair{
	{linux.OPOST, hurdOPOST},
	{linux.OLCUC, hurdOLCUC},
	{linux.ONLCR, hurdONLCR},
	{linux.OCRNL, hurdOCRNL},
	{linux.ONOCR, hurdONOCR},
	{linux.ONLRET, hurdONLRET},
	{linux.OFILL, hurdOFILL},
	{linux.OFDEL, hurdOFDEL},
	{linux.BSDLY, 1 << 15},
	{linux.VTDLY, 1 << 16},
	{linux.FFDLY, 1 << 14},
}

var hurdControlBits = []bitPair{
	{linux.CSTOPB, hurdCSTOPB},
	{linux.CREAD, hurdCREAD},
	{linux.PARENB, hurdPARENB},
	{linux.PARODD, hurdPARODD},
	{linux.HUPCL, hurdHUPCL},
	{linux.CLOCAL, hurdCLOCAL},
	{linux.CRTSCTS, hurdCRTSCTS},
	// CMSPAR has no Hurd equivalent; CDTRCTS/MDMBUF have no
	// Linux counterpart in the guest ABI we expose. Dropped.
}

var hurdLocalBits = []bitPair{
	{linux.ISIG, hurdISIG},
	{linux.ICANON, hurdICANON},
	{linux.XCASE, hurdXCASE},
	{linux.ECHO, hurdECHO},
	{linux.ECHOE, hurdECHOE},
	{linux.ECHOK, hurdECHOK},
	{linux.ECHONL, hurdECHONL},
	{linux.NOFLSH, hurdNOFLSH},
	{linux.TOSTOP, hurdTOSTOP},
	{linux.ECHOCTL, hurdECHOCTL},
	{linux.ECHOPRT, hurdECHOPRT},
	{linux.ECHOKE, hurdECHOKE},
	{linux.FLUSHO, hurdFLUSHO},
	{linux.PENDIN, hurdPENDIN},
	{linux.IEXTEN, hurdIEXTEN},
	{linux.EXTPROC, hurdEXTPROC},
	// NOKERNINFO is Hurd-only (VSTATUS enable); no Linux bit.
}

// hurdCCToLinux maps a Hurd c_cc index to the Linux index for
// the same function, or -1 when Linux has no equivalent.
// Hurd order (bits/termios.h): VEOF VEOL VEOL2 VERASE VWERASE
// VKILL VREPRINT - VINTR VQUIT VSUSP VDSUSP VSTART VSTOP
// VLNEXT VDISCARD VMIN VTIME VSTATUS -
var hurdCCToLinux = [20]int{
	linux.VEOF,     // 0 VEOF
	linux.VEOL,     // 1 VEOL
	linux.VEOL2,    // 2 VEOL2
	linux.VERASE,   // 3 VERASE
	linux.VWERASE,  // 4 VWERASE
	linux.VKILL,    // 5 VKILL
	linux.VREPRINT, // 6 VREPRINT
	-1,             // 7 unused
	linux.VINTR,    // 8 VINTR
	linux.VQUIT,    // 9 VQUIT
	linux.VSUSP,    // 10 VSUSP
	-1,             // 11 VDSUSP: no Linux equivalent
	linux.VSTART,   // 12 VSTART
	linux.VSTOP,    // 13 VSTOP
	linux.VLNEXT,   // 14 VLNEXT
	linux.VDISCARD, // 15 VDISCARD
	linux.VMIN,     // 16 VMIN
	linux.VTIME,    // 17 VTIME
	-1,             // 18 VSTATUS: no Linux equivalent
	-1,             // 19 unused
}

// hurdBaudSpeeds maps a Linux CBAUD index (low CBAUD bits) to
// a baud rate; Hurd carries speeds only in ispeed/ospeed.
var hurdBaudSpeeds = [16]uint32{
	0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
}

// hurdBaudIndex returns the Linux CBAUD bits for a baud rate,
// falling back to B38400 for unlisted rates (the TCGETS v1
// encoding cannot express BOTHER; TCGETS2 carries the exact
// speed in InputSpeed/OutputSpeed).
func hurdBaudIndex(speed uint32) uint32 {
	for i, s := range hurdBaudSpeeds {
		if s == speed {
			return uint32(i)
		}
	}
	return linux.B38400
}

func hurdBaudSpeed(cflag uint32) uint32 {
	if cflag&linux.CBAUDEX != 0 {
		switch cflag & 017 {
		case 1:
			return 57600
		case 2:
			return 115200
		case 3:
			return 230400
		case 4:
			return 460800
		case 5:
			return 500000
		case 6:
			return 576000
		case 7:
			return 921600
		case 8:
			return 1000000
		case 9:
			return 1152000
		case 10:
			return 1500000
		case 11:
			return 2000000
		case 12:
			return 2500000
		case 13:
			return 3000000
		case 14:
			return 3500000
		case 15:
			return 4000000
		}
		return 38400
	}
	return hurdBaudSpeeds[cflag&017]
}

func hurdOflagToLinux(v uint32) uint32 {
	out := mapBits(v, hurdOutputBits, false)
	if v&(3<<8) != 0 {
		out |= linux.NL1
	}
	out |= (v >> 12 & 3) << 9 & linux.CRDLY
	tab := (v >> 10) & 3
	switch {
	case v&hurdTAB3 != 0:
		out |= linux.XTABS
	case tab == 1:
		out |= linux.TAB1
	case tab == 2:
		out |= linux.TAB2
	}
	return out
}

func linuxOflagToHurd(v uint32) uint32 {
	out := mapBits(v, hurdOutputBits, true)
	if v&linux.NL1 != 0 {
		out |= 1 << 8
	}
	out |= (v & linux.CRDLY) >> 9 << 12
	switch v & linux.TABDLY {
	case linux.XTABS:
		out |= hurdTAB3
	case linux.TAB1:
		out |= 1 << 10
	case linux.TAB2:
		out |= 2 << 10
	}
	return out
}

func hurdCflagToLinux(v uint32, ispeed uint32) uint32 {
	out := mapBits(v, hurdControlBits, false)
	switch v & hurdCSIZE {
	case 0:
		out |= linux.CS5
	case 1 << 8:
		out |= linux.CS6
	case 2 << 8:
		out |= linux.CS7
	default:
		out |= linux.CS8
	}
	out |= hurdBaudIndex(ispeed)
	return out
}

func linuxCflagToHurd(v uint32) (cflag uint32, ispeed uint32, ospeed uint32) {
	cflag = mapBits(v, hurdControlBits, true)
	switch v & linux.CSIZE {
	case linux.CS5:
	case linux.CS6:
		cflag |= 1 << 8
	case linux.CS7:
		cflag |= 2 << 8
	default:
		cflag |= 3 << 8
	}
	ispeed = hurdBaudSpeed(v)
	ospeed = ispeed
	return cflag, ispeed, ospeed
}

func hostTermiosToLinux(ht *hostunix.Termios) *linux.Termios {
	t := &linux.Termios{
		InputFlags:   mapBits(ht.Iflag, hurdInputBits, false),
		OutputFlags:  hurdOflagToLinux(ht.Oflag),
		ControlFlags: hurdCflagToLinux(ht.Cflag, ht.X__ispeed),
		LocalFlags:   mapBits(ht.Lflag, hurdLocalBits, false),
	}
	for hi, li := range hurdCCToLinux {
		if li >= 0 {
			t.ControlCharacters[li] = ht.Cc[hi]
		}
	}
	return t
}

func linuxTermiosToHost(t *linux.Termios) *hostunix.Termios {
	cflag, ispeed, ospeed := linuxCflagToHurd(t.ControlFlags)
	ht := &hostunix.Termios{
		Iflag:     mapBits(t.InputFlags, hurdInputBits, true),
		Oflag:     linuxOflagToHurd(t.OutputFlags),
		Cflag:     cflag,
		Lflag:     mapBits(t.LocalFlags, hurdLocalBits, true),
		X__ispeed: ispeed,
		X__ospeed: ospeed,
	}
	for hi, li := range hurdCCToLinux {
		if li >= 0 {
			ht.Cc[hi] = t.ControlCharacters[li]
		}
	}
	return ht
}

func ioctlGetTermios2(fd int) (*linux.KernelTermios, error) {
	ht, err := hostunix.IoctlGetTermios(fd, linux.TCGETS2)
	if err != nil {
		return nil, err
	}
	lt := hostTermiosToLinux(ht)
	return &linux.KernelTermios{
		InputFlags:        lt.InputFlags,
		OutputFlags:       lt.OutputFlags,
		ControlFlags:      lt.ControlFlags,
		LocalFlags:        lt.LocalFlags,
		LineDiscipline:    lt.LineDiscipline,
		ControlCharacters: lt.ControlCharacters,
		InputSpeed:        ht.X__ispeed,
		OutputSpeed:       ht.X__ospeed,
	}, nil
}

func ioctlSetTermios2(fd int, req uint64, t *linux.KernelTermios) error {
	lt := t.ToTermios()
	ht := linuxTermiosToHost(&lt)
	ht.X__ispeed = t.InputSpeed
	ht.X__ospeed = t.OutputSpeed
	return hostunix.IoctlSetTermios(fd, uint(req), ht)
}
