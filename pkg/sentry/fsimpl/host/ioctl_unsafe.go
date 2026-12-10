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

//go:build linux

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

func hostTermiosToLinux(ht *hostunix.Termios) *linux.Termios {
	return (*linux.Termios)(unsafe.Pointer(ht))
}

func linuxTermiosToHost(t *linux.Termios) *hostunix.Termios {
	return (*hostunix.Termios)(unsafe.Pointer(t))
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
		InputSpeed:        ht.Ispeed,
		OutputSpeed:       ht.Ospeed,
	}, nil
}

func ioctlSetTermios2(fd int, req uint64, t *linux.KernelTermios) error {
	lt := t.ToTermios()
	ht := linuxTermiosToHost(&lt)
	ht.Ispeed = t.InputSpeed
	ht.Ospeed = t.OutputSpeed
	return hostunix.IoctlSetTermios(fd, uint(req), ht)
}
