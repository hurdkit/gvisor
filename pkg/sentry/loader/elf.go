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

package loader

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"

	"gvisor.dev/gvisor/pkg/abi"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/limits"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/mm"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
)

const (
	// elfMagic identifies an ELF file.
	elfMagic = "\x7fELF"
)

var (
	// maxTotalPhdrSize is the maximum combined size of all program
	// headers.  Linux limits this to one page.
	maxTotalPhdrSize = int(hostarch.PageSize)

	// header64Size is the size of elf.Header64.
	header64Size = (*linux.ElfHeader64)(nil).SizeBytes()

	// Prog64Size is the size of elf.Prog64.
	prog64Size = (*linux.ElfProg64)(nil).SizeBytes()
)

func progFlagsAsPerms(f elf.ProgFlag) hostarch.AccessType {
	var p hostarch.AccessType
	if f&elf.PF_R == elf.PF_R {
		p.Read = true
	}
	if f&elf.PF_W == elf.PF_W {
		p.Write = true
	}
	if f&elf.PF_X == elf.PF_X {
		p.Execute = true
	}
	return p
}

// elfInfo contains the metadata needed to load an ELF binary.
type elfInfo struct {
	// os is the target OS of the ELF.
	os abi.OS

	// arch is the target architecture of the ELF.
	arch arch.Arch

	// entry is the program entry point.
	entry hostarch.Addr

	// phdrs are the program headers.
	phdrs []elf.ProgHeader

	// phdrSize is the size of a single program header in the ELF.
	phdrSize int

	// phdrOff is the offset of the program headers in the file.
	phdrOff uint64

	// sharedObject is true if the ELF represents a shared object.
	sharedObject bool
}

type fullReader interface {
	// ReadFull is the same as vfs.FileDescription.ReadFull.
	ReadFull(ctx context.Context, dst usermem.IOSequence, offset int64) (int64, error)
}

// parseHeader parse the ELF header, verifying that this is a supported ELF
// file and returning the ELF program headers.
//
// This is similar to elf.NewFile, except that it is more strict about what it
// accepts from the ELF, and it doesn't parse unnecessary parts of the file.
func parseHeader(ctx context.Context, f fullReader) (elfInfo, error) {
	// Check ident first; it will tell us the endianness of the rest of the
	// structs.
	var ident [elf.EI_NIDENT]byte
	_, err := f.ReadFull(ctx, usermem.BytesIOSequence(ident[:]), 0)
	if err != nil {
		log.Infof("Error reading ELF ident: %v", err)
		// The entire ident array always exists.
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = linuxerr.ENOEXEC
		}
		return elfInfo{}, err
	}

	// Only some callers pre-check the ELF magic.
	if !bytes.Equal(ident[:len(elfMagic)], []byte(elfMagic)) {
		log.Infof("File is not an ELF")
		return elfInfo{}, linuxerr.ENOEXEC
	}

	// We only support 64-bit, little endian binaries
	if class := elf.Class(ident[elf.EI_CLASS]); class != elf.ELFCLASS64 {
		log.Infof("Unsupported ELF class: %v", class)
		return elfInfo{}, linuxerr.ENOEXEC
	}
	if endian := elf.Data(ident[elf.EI_DATA]); endian != elf.ELFDATA2LSB {
		log.Infof("Unsupported ELF endianness: %v", endian)
		return elfInfo{}, linuxerr.ENOEXEC
	}

	if version := elf.Version(ident[elf.EI_VERSION]); version != elf.EV_CURRENT {
		log.Infof("Unsupported ELF version: %v", version)
		return elfInfo{}, linuxerr.ENOEXEC
	}
	// EI_OSABI is ignored by Linux, which is the only OS supported.
	os := abi.Linux

	var hdr linux.ElfHeader64
	hdrBuf := make([]byte, header64Size)
	_, err = f.ReadFull(ctx, usermem.BytesIOSequence(hdrBuf), 0)
	if err != nil {
		log.Infof("Error reading ELF header: %v", err)
		// The entire header always exists.
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = linuxerr.ENOEXEC
		}
		return elfInfo{}, err
	}
	hdr.UnmarshalUnsafe(hdrBuf)

	// We support amd64 and arm64.
	var a arch.Arch
	switch machine := elf.Machine(hdr.Machine); machine {
	case elf.EM_X86_64:
		a = arch.AMD64
	case elf.EM_AARCH64:
		a = arch.ARM64
	default:
		log.Infof("Unsupported ELF machine %d", machine)
		return elfInfo{}, linuxerr.ENOEXEC
	}

	var sharedObject bool
	elfType := elf.Type(hdr.Type)
	switch elfType {
	case elf.ET_EXEC:
		sharedObject = false
	case elf.ET_DYN:
		sharedObject = true
	default:
		log.Infof("Unsupported ELF type %v", elfType)
		return elfInfo{}, linuxerr.ENOEXEC
	}

	if int(hdr.Phentsize) != prog64Size {
		log.Infof("Unsupported phdr size %d", hdr.Phentsize)
		return elfInfo{}, linuxerr.ENOEXEC
	}
	totalPhdrSize := prog64Size * int(hdr.Phnum)
	if totalPhdrSize < prog64Size {
		log.Warningf("No phdrs or total phdr size overflows: prog64Size: %d phnum: %d", prog64Size, int(hdr.Phnum))
		return elfInfo{}, linuxerr.ENOEXEC
	}
	if totalPhdrSize > maxTotalPhdrSize {
		log.Infof("Too many phdrs (%d): total size %d > %d", hdr.Phnum, totalPhdrSize, maxTotalPhdrSize)
		return elfInfo{}, linuxerr.ENOEXEC
	}
	if int64(hdr.Phoff) < 0 || int64(hdr.Phoff+uint64(totalPhdrSize)) < 0 {
		ctx.Infof("Unsupported phdr offset %d", hdr.Phoff)
		return elfInfo{}, linuxerr.ENOEXEC
	}

	phdrBuf := make([]byte, totalPhdrSize)
	_, err = f.ReadFull(ctx, usermem.BytesIOSequence(phdrBuf), int64(hdr.Phoff))
	if err != nil {
		log.Infof("Error reading ELF phdrs: %v", err)
		// If phdrs were specified, they should all exist.
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = linuxerr.ENOEXEC
		}
		return elfInfo{}, err
	}

	phdrs := make([]elf.ProgHeader, hdr.Phnum)
	for i := range phdrs {
		var prog64 linux.ElfProg64
		phdrBuf = prog64.UnmarshalUnsafe(phdrBuf)
		phdrs[i] = elf.ProgHeader{
			Type:   elf.ProgType(prog64.Type),
			Flags:  elf.ProgFlag(prog64.Flags),
			Off:    prog64.Off,
			Vaddr:  prog64.Vaddr,
			Paddr:  prog64.Paddr,
			Filesz: prog64.Filesz,
			Memsz:  prog64.Memsz,
			Align:  prog64.Align,
		}
	}

	return elfInfo{
		os:           os,
		arch:         a,
		entry:        hostarch.Addr(hdr.Entry),
		phdrs:        phdrs,
		phdrOff:      hdr.Phoff,
		phdrSize:     prog64Size,
		sharedObject: sharedObject,
	}, nil
}

// mapSegment maps a phdr into the Task. offset is the offset to apply to
// phdr.Vaddr.
func mapSegment(ctx context.Context, m *mm.MemoryManager, fd *vfs.FileDescription, phdr *elf.ProgHeader, offset hostarch.Addr) error {
	// We must make a page-aligned mapping.
	adjust := hostarch.Addr(phdr.Vaddr).PageOffset()

	addr, ok := offset.AddLength(phdr.Vaddr)
	if !ok {
		// If offset != 0 we should have ensured this would fit.
		ctx.Warningf("Computed segment load address overflows: %#x + %#x", phdr.Vaddr, offset)
		return linuxerr.ENOEXEC
	}
	addr -= hostarch.Addr(adjust)

	fileSize := phdr.Filesz + adjust
	if fileSize < phdr.Filesz {
		ctx.Infof("Computed segment file size overflows: %#x + %#x", phdr.Filesz, adjust)
		return linuxerr.ENOEXEC
	}
	ms, ok := hostarch.Addr(fileSize).RoundUp()
	if !ok {
		ctx.Infof("fileSize %#x too large", fileSize)
		return linuxerr.ENOEXEC
	}
	mapSize := uint64(ms)

	if mapSize > 0 {
		// This must result in a page-aligned offset. i.e., the original
		// phdr.Off must have the same alignment as phdr.Vaddr. If that is not
		// true, MMap will reject the mapping.
		fileOffset := phdr.Off - adjust

		prot := progFlagsAsPerms(phdr.Flags)
		mopts := memmap.MMapOpts{
			Length: mapSize,
			Offset: fileOffset,
			Addr:   addr,
			Fixed:  true,
			// Linux will happily allow conflicting segments to map over
			// one another.
			Unmap:    true,
			Private:  true,
			Perms:    prot,
			MaxPerms: hostarch.AnyAccess,
		}
		defer func() {
			if mopts.MappingIdentity != nil {
				mopts.MappingIdentity.DecRef(ctx)
			}
		}()
		if err := fd.ConfigureMMap(ctx, &mopts); err != nil {
			ctx.Infof("File is not memory-mappable: %v", err)
			return err
		}
		if _, err := m.MMap(ctx, mopts); err != nil {
			ctx.Infof("Error mapping PT_LOAD segment %+v at %#x: %v", phdr, addr, err)
			return err
		}

		// When phdr.Memsz > phdr.Filesz, we need to clear the end of the last page that
		// exceeds fileSize so we don't map part of the file beyond fileSize.
		//
		// Note that:
		//   1) Linux *does not* clear the portion of the first page before phdr.Off;
		//   2) There are cases when other sections (eg. DYNAMIC) falls outside of
		//      LOAD's phdr.Memsz, but within the extended memory region towards
		//      last page's ending boundary. Linux *does not* clear this portion when
		//      phdr.Memsz <= phdr.Filesz, thus we do not as well.
		if phdr.Memsz > phdr.Filesz && mapSize > fileSize {
			zeroAddr, ok := addr.AddLength(fileSize)
			if !ok {
				panic(fmt.Sprintf("successfully mmaped address overflows? %#x + %#x", addr, fileSize))
			}
			zeroSize := int64(mapSize - fileSize)
			if zeroSize < 0 {
				panic(fmt.Sprintf("zeroSize too big? %#x", uint64(zeroSize)))
			}
			if _, err := m.ZeroOut(ctx, zeroAddr, zeroSize, usermem.IOOpts{IgnorePermissions: true}); err != nil {
				ctx.Warningf("Failed to zero end of page [%#x, %#x): %v", zeroAddr, zeroAddr+hostarch.Addr(zeroSize), err)
				return err
			}
		}
	}

	memSize := phdr.Memsz + adjust
	if memSize < phdr.Memsz {
		ctx.Infof("Computed segment mem size overflows: %#x + %#x", phdr.Memsz, adjust)
		return linuxerr.ENOEXEC
	}

	// Allocate more anonymous pages if necessary.
	if mapSize < memSize {
		anonAddr, ok := addr.AddLength(mapSize)
		if !ok {
			panic(fmt.Sprintf("anonymous memory doesn't fit in pre-sized range? %#x + %#x", addr, mapSize))
		}
		anonSize, ok := hostarch.Addr(memSize - mapSize).RoundUp()
		if !ok {
			ctx.Infof("extra anon pages too large: %#x", memSize-mapSize)
			return linuxerr.ENOEXEC
		}

		// N.B. Linux uses vm_brk_flags to map these pages, which only
		// honors the X bit, always mapping at least RW. ignoring These
		// pages are not included in the final brk region.
		prot := hostarch.ReadWrite
		if phdr.Flags&elf.PF_X == elf.PF_X {
			prot.Execute = true
		}

		if _, err := m.MMap(ctx, memmap.MMapOpts{
			Length: uint64(anonSize),
			Addr:   anonAddr,
			// Fixed without Unmap will fail the mmap if something is
			// already at addr.
			Fixed:    true,
			Private:  true,
			Perms:    prot,
			MaxPerms: hostarch.AnyAccess,
		}); err != nil {
			ctx.Infof("Error mapping PT_LOAD segment %v anonymous memory: %v", phdr, err)
			return err
		}
	}

	return nil
}

// patchSyscallInstructions rewrites amd64 syscall instructions
// (0x0f 0x05) in the given executable ranges to UD2 (0x0f 0x0b).
// Platforms that require this (see
// platform.SyscallPatchingAddressSpace) trap UD2 exceptions to the
// Sentry for every patched site, including syscall number 0, which
// their host kernels may otherwise handle in-kernel.
//
// A raw byte scan would also rewrite 0x0f05 pairs that occur inside
// other instructions' immediates or displacements. Patching such a
// pair corrupts the enclosing instruction: a call rel32 whose
// displacement contains 0f05 is retargeted, and a conditional branch
// is redirected, when the patched bytes are later executed. To avoid
// corrupting guest code, candidates are validated with a length
// decoder: a linear sweep over each range records the instruction
// boundaries, and a candidate is patched only if no decoded
// instruction strictly contains it (i.e. it is at an instruction
// start, or in bytes the sweep never decoded, such as data embedded
// in text or code reached only through unusual entries). Real
// syscall sites in normally reached code are always at instruction
// starts and are always patched; skipping a real syscall would
// leave SYS_read broken, so unreached candidates err on the side of
// patching.
//
// Writes go through the MemoryManager, so private executable pages
// are copy-on-write broken into anonymous copies owned by this
// address space; backing files are never modified.
func patchSyscallInstructions(ctx context.Context, m *mm.MemoryManager, ranges []hostarch.AddrRange) error {
	ud2 := []byte{0x0f, 0x0b}
	opts := usermem.IOOpts{IgnorePermissions: true}
	for _, ar := range ranges {
		length := uint64(ar.End - ar.Start)
		if length == 0 {
			continue
		}
		buf := make([]byte, length)
		if _, err := m.CopyIn(ctx, ar.Start, buf, opts); err != nil {
			return err
		}
		covered := syscallCandidateBad(buf)
		for i := 0; i+1 < len(buf); i++ {
			if buf[i] == 0x0f && buf[i+1] == 0x05 && !covered[i] {
				if _, err := m.CopyOut(ctx, ar.Start+hostarch.Addr(i), ud2, opts); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// syscallCandidateBad linear-sweeps buf with insnLen64 and returns a
// mask marking offsets strictly inside a decoded instruction (i.e.
// not at an instruction start). Bytes the sweep cannot decode are
// treated as single-byte instructions, so the sweep always
// terminates and resynchronizes at the next byte.
func syscallCandidateBad(buf []byte) []bool {
	bad := make([]bool, len(buf))
	for i := 0; i < len(buf); {
		n := insnLen64(buf[i:])
		if n <= 0 {
			n = 1
		}
		for j := i + 1; j < i+n && j < len(buf); j++ {
			bad[j] = true
		}
		i += n
	}
	return bad
}

// insnLen64 returns the length of the first x86-64 instruction in
// b, or 0 if b does not start a valid instruction. It implements
// only the length-relevant parts of the encoding: legacy prefixes,
// REX, one/two/three-byte opcode maps, ModR/M with SIB and
// displacement, and immediate sizes by opcode class. It is used to
// validate syscall-instruction candidates; an incorrect length only
// risks patching (or skipping) a candidate, so undecodable or
// exotic encodings report failure and the caller resynchronizes by
// one byte.
func insnLen64(b []byte) int {
	i := 0
	op66 := false
	// Legacy prefixes.
	for i < len(b) {
		switch b[i] {
		case 0x66:
			op66 = true
			i++
		case 0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65:
			i++
		default:
			goto prefixesDone
		}
	}
prefixesDone:
	// REX prefix.
	rex := byte(0)
	if i < len(b) && b[i] >= 0x40 && b[i] <= 0x4f {
		rex = b[i]
		i++
	}
	if i >= len(b) {
		return 0
	}
	// VEX prefixes (C4 = 3-byte, C5 = 2-byte form). VEX-encoded
	// instructions are common in optimized libc routines;
	// misdecoding them would desynchronize the sweep inside their
	// immediates. The opcode byte after the prefix uses the
	// 0F/0F38/0F3A maps, always with a ModR/M byte, plus imm8 for
	// 0F3A forms. Legacy prefixes before VEX are ignored by the
	// encoding (the sweep starts fresh at the VEX prefix).
	if b[i] == 0xc5 || b[i] == 0xc4 {
		return vexInsnLen(b, i)
	}
	// EVEX (0x62) and XOP (0x8f with RXB.xxxxx map selector >= 8)
	// prefixes. EVEX is common in AVX-512 libc routines; without
	// decoding it the sweep desynchronizes inside EVEX
	// displacements/immediates and may patch a false 0x0f05 there.
	if b[i] == 0x62 {
		return evexInsnLen(b, i)
	}
	if b[i] == 0x8f && i+1 < len(b) && b[i+1]&0x1f >= 8 {
		return xopInsnLen(b, i)
	}
	op := b[i]
	i++
	modrm := false
	// immKind: 0 = none, 1 = imm8, 2 = imm16, 4 = imm32 (2 with 0x66
	// where noted), 8 = imm64-ish. Negative specials:
	// -1 = rel16/32 (2 with 0x66, else 4), -3 = enter (3),
	// -6 = group-3 test immediate (resolved via ModR/M reg field).
	imm := 0
	if op == 0x0f {
		if i >= len(b) {
			return 0
		}
		op2 := b[i]
		i++
		switch {
		case op2 == 0x05:
			return i // syscall
		case op2 == 0x0b:
			return i // ud2
		case op2 == 0x38:
			if i >= len(b) {
				return 0
			}
			i++ // third opcode byte
			modrm = true
		case op2 == 0x3a:
			if i >= len(b) {
				return 0
			}
			i++
			modrm = true
			imm = 1
		case op2 >= 0x80 && op2 <= 0x8f:
			imm = -1 // Jcc rel16/32
		case op2 >= 0xc8 && op2 <= 0xcf, op2 == 0x31,
			op2 == 0xa2:
			// bswap / rdtsc / cpuid: no ModR/M, no imm.
		case op2 == 0xac, op2 == 0xa4:
			// shrd/shld imm8 forms (0xad/0xa5 are CL forms, no imm8).
			modrm = true
			imm = 1
		case op2 == 0xc2 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
			op2 == 0x70 || op2 == 0xc4 || op2 == 0xc5 || op2 == 0xc6:
			modrm = true
			imm = 1 // imm8 (SSE compare / shift groups)
		case op2 == 0xba:
			modrm = true
			imm = 1 // imm8
		default:
			modrm = true
		}
	} else {
		switch {
		// Immediate-only (no ModR/M). These must precede the generic
		// ModR/M ranges below.
		case op >= 0xb8 && op <= 0xbf:
			switch {
			case rex&0x08 != 0:
				imm = 8
			case op66:
				imm = 2
			default:
				imm = 4
			}
		case op >= 0xb0 && op <= 0xb7:
			imm = 1
		case op >= 0x70 && op <= 0x7f, op == 0xeb,
			op >= 0xe0 && op <= 0xe3:
			imm = 1
		case op == 0xe8, op == 0xe9:
			imm = -1
		case op == 0xea, op == 0x9a, op == 0xca:
			return 0 // far branch: invalid in 64-bit mode
		case op == 0xc8:
			imm = -3
		case op == 0xc2:
			imm = 2
		case op >= 0x04 && op <= 0x3f && op&0x07 == 0x04:
			imm = 1 // ALU AL, imm8
		case op >= 0x05 && op <= 0x3d && op&0x07 == 0x05:
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0x68:
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0x6a:
			imm = 1
		case op == 0xa8:
			imm = 1
		case op == 0xa9:
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0xd4, op == 0xd5:
			imm = 1
		case op >= 0xe4 && op <= 0xe7:
			imm = 1
		// ModR/M with immediate.
		case op == 0xc0, op == 0xc1, op == 0x82:
			modrm = true
			imm = 1
		case op == 0xc6:
			modrm = true
			imm = 1
		case op == 0xc7:
			modrm = true
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0x69:
			modrm = true
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0x6b:
			modrm = true
			imm = 1
		case op == 0x80, op == 0x83:
			modrm = true
			imm = 1
		case op == 0x81:
			modrm = true
			if op66 {
				imm = 2
			} else {
				imm = 4
			}
		case op == 0xf6:
			modrm = true
			imm = -6
		case op == 0xf7:
			modrm = true
			imm = -6
		// ModR/M without immediate.
		case op <= 0x03,
			op >= 0x08 && op <= 0x0b, op >= 0x10 && op <= 0x13,
			op >= 0x18 && op <= 0x1b, op >= 0x20 && op <= 0x23,
			op >= 0x28 && op <= 0x2b, op >= 0x30 && op <= 0x33,
			op >= 0x38 && op <= 0x3b, op == 0x63,
			op >= 0x84 && op <= 0x8f, op >= 0xd0 && op <= 0xd3,
			op == 0xd6, op == 0xd7, op >= 0xd8 && op <= 0xdf,
			op == 0xfe, op == 0xff:
			modrm = true
		// No ModR/M, no immediate.
		case op >= 0x50 && op <= 0x5f, op >= 0x90 && op <= 0x9f,
			op >= 0xa4 && op <= 0xa7, op >= 0xaa && op <= 0xaf,
			op == 0xcc, op == 0xcf, op == 0xf1, op == 0xf4, op == 0xf5,
			op == 0xf8, op == 0xf9, op == 0xfa, op == 0xfb,
			op == 0xfc, op == 0xfd,
			op >= 0xec && op <= 0xef:
			// No operands.
		case op >= 0xc3 && op <= 0xc9, op == 0xcb:
			// ret/leave: no operands.
		default:
			// 0x62 is EVEX in 64-bit mode; 0x40-0x4f without a
			// preceding REX position were consumed above. Anything
			// else is not decoded here.
			return 0
		}
	}

	// ModR/M + SIB + displacement.
	regField := -1
	if modrm {
		if i >= len(b) {
			return 0
		}
		m := b[i]
		i++
		mod := m >> 6
		rm := m & 0x07
		regField = int((m >> 3) & 0x07)
		if mod != 3 {
			if rm == 4 {
				// SIB present.
				if i >= len(b) {
					return 0
				}
				sib := b[i]
				i++
				if mod == 0 && sib&0x07 == 5 {
					i += 4 // disp32, no base
				}
			} else if mod == 0 && rm == 5 {
				i += 4 // RIP-relative disp32
			}
			switch mod {
			case 1:
				i += 1
			case 2:
				i += 4
			}
		}
	}

	// Resolve immediates.
	switch imm {
	case 0:
	case -1:
		if op66 {
			i += 2
		} else {
			i += 4
		}
	case -3:
		i += 3 // enter imm16, imm8
	case -6:
		if regField == 0 {
			switch {
			case op == 0xf6:
				i += 1
			case op66:
				i += 2
			default:
				i += 4
			}
		}
	default:
		i += imm
	}
	if i > len(b) {
		return 0
	}
	return i
}

// vexImm8Opcode reports whether a 0F-map VEX/EVEX opcode byte
// carries an imm8 after its ModR/M byte (SSE compare, shuffle and
// shift-group forms).
func vexImm8Opcode(opc byte) bool {
	return opc == 0xc6 || opc == 0xc2 || opc == 0x70 || (opc >= 0x71 && opc <= 0x73)
}

// evexInsnLen returns the length of the EVEX-encoded instruction
// starting at b[start] (the 0x62 prefix byte), or 0 if the bytes
// do not form a complete EVEX instruction within b. EVEX layout:
// 62, P0 (R/X/B/R'/0/mm[1:0]), P1 (W/vvvv/U/pp), P2
// (z/L'/L/b/V'/aaa), opcode, ModR/M... mm selects the 0F (1),
// 0F38 (2) or 0F3A (3) map; 0F3A forms carry an imm8.
func evexInsnLen(b []byte, start int) int {
	if start+4 >= len(b) {
		return 0
	}
	mapSel := b[start+1] & 0x03
	if mapSel == 0 {
		return 0 // reserved
	}
	i := start + 4
	opc := b[i]
	i++ // opcode
	// EVEX instructions have a ModR/M byte, except the
	// vzeroupper/vzeroall encoding (0F 77), which has no EVEX
	// form in practice; treat 0x77 as ModR/M-less for parity
	// with VEX.
	if opc == 0x77 && mapSel == 1 {
		return i
	}
	n := vexModRM(b, i)
	if n <= 0 {
		return 0
	}
	if mapSel == 3 || (mapSel == 1 && vexImm8Opcode(opc)) {
		if n+1 > len(b) {
			return 0
		}
		return n + 1
	}
	return n
}

// xopInsnLen returns the length of the XOP-encoded instruction
// starting at b[start] (the 0x8f prefix byte), or 0 if the bytes
// do not form a complete XOP instruction within b. XOP layout:
// 8f, R/X/B/mmmmm, W/vvvv/L/pp, opcode, ModR/M... mmmmm selects
// the map (8, 9 or 10); map 9 (0F3A-like) forms commonly carry
// imm8. XOP is AMD-only and rare; length accuracy here only needs
// to keep the sweep synchronized.
func xopInsnLen(b []byte, start int) int {
	if start+2 >= len(b) {
		return 0
	}
	mapSel := b[start+1] & 0x1f
	i := start + 3
	if i >= len(b) {
		return 0
	}
	opc := b[i]
	i++ // opcode
	n := vexModRM(b, i)
	if n <= 0 {
		return 0
	}
	// Map 8 imm8 forms (vpperm, vpcom, vpcmov, vprot): opcode byte
	// in {0xa2, 0xa3, 0xc3, 0xcf} carries imm8. Map 9 forms are
	// register-only in the observed set. XOP support is
	// best-effort length estimation for an extinct ISA.
	if mapSel == 8 && (opc == 0xa2 || opc == 0xa3 || opc == 0xc3 || opc == 0xcf) {
		if n+1 > len(b) {
			return 0
		}
		return n + 1
	}
	return n
}

// vexInsnLen returns the length of the VEX-encoded instruction
// starting at b[start] (the 0xc4/0xc5 prefix byte), or 0 if the
// bytes do not form a complete VEX instruction within b.
func vexInsnLen(b []byte, start int) int {
	i := start
	if b[i] == 0xc5 {
		// 2-byte VEX: implicit 0F map.
		i += 2
		if i >= len(b) {
			return 0
		}
		// VZEROALL/VZEROUPPER (opcode 0x77) have no ModR/M byte.
		if b[i] == 0x77 {
			return i + 1
		}
		opc := b[i]
		i++ // opcode
		if vexImm8Opcode(opc) {
			// shufps/cmpps: imm8 after ModR/M.
			if n := vexModRM(b, i); n > 0 && n+1 <= len(b) {
				return n + 1
			}
			return 0
		}
	} else {
		// 3-byte VEX: map selector in low 5 bits of byte 1.
		if i+2 >= len(b) {
			return 0
		}
		mapSel := b[i+1] & 0x1f
		i += 3
		if i >= len(b) {
			return 0
		}
		opc := b[i]
		i++ // opcode
		if vexImm8Opcode(opc) {
			// shufps/cmpps: imm8 after ModR/M.
			if n := vexModRM(b, i); n > 0 && n+1 <= len(b) {
				return n + 1
			}
			return 0
		}
		if mapSel == 3 {
			// 0F3A: imm8 after ModR/M.
			if n := vexModRM(b, i); n > 0 && n+1 <= len(b) {
				return n + 1
			}
			return 0
		}
		if mapSel != 1 && mapSel != 2 {
			return 0 // reserved map
		}
	}
	// All VEX forms have a ModR/M byte.
	return vexModRM(b, i)
}

// vexModRM returns the total instruction length from the ModR/M
// byte at b[i] through displacement, starting its count at the
// VEX prefix (start offset 0 at b[0] of the instruction is the
// caller's problem: this helper expects i to be the absolute index
// of the ModR/M byte and returns the absolute end index).
func vexModRM(b []byte, i int) int {
	if i >= len(b) {
		return 0
	}
	m := b[i]
	i++
	mod := m >> 6
	rm := m & 0x07
	if mod != 3 {
		if rm == 4 {
			if i >= len(b) {
				return 0
			}
			sib := b[i]
			i++
			if mod == 0 && sib&0x07 == 5 {
				i += 4
			}
		} else if mod == 0 && rm == 5 {
			i += 4
		}
		switch mod {
		case 1:
			i += 1
		case 2:
			i += 4
		}
	}
	return i
}

// loadedELF describes an ELF that has been successfully loaded.
type loadedELF struct {
	// os is the target OS of the ELF.
	os abi.OS

	// arch is the target architecture of the ELF.
	arch arch.Arch

	// entry is the entry point of the ELF.
	entry hostarch.Addr

	// start is the end of the ELF.
	start hostarch.Addr

	// end is the end of the ELF.
	end hostarch.Addr

	// interpter is the path to the ELF interpreter.
	interpreter string

	// phdrAddr is the address of the ELF program headers.
	phdrAddr hostarch.Addr

	// phdrSize is the size of a single program header in the ELF.
	phdrSize int

	// phdrNum is the number of program headers.
	phdrNum int

	// auxv contains a subset of ELF-specific auxiliary vector entries:
	//	* AT_PHDR
	//	* AT_PHENT
	//	* AT_PHNUM
	//	* AT_BASE
	//	* AT_ENTRY
	auxv arch.Auxv

	// execRanges are the page-aligned address ranges of executable
	// PT_LOAD segments, with any load offset applied. The loader
	// scans these ranges for syscall instructions when the platform
	// requires syscall patching (see platform.SyscallPatchingAddressSpace).
	execRanges []hostarch.AddrRange
}

// loadParsedELF loads f into mm.
//
// info is the parsed elfInfo from the header.
//
// It does not load the ELF interpreter, or return any auxv entries.
//
// Preconditions: f is an ELF file.
func loadParsedELF(ctx context.Context, m *mm.MemoryManager, fd *vfs.FileDescription, info elfInfo, sharedLoadOffset hostarch.Addr) (loadedELF, error) {
	first := true
	var start, end hostarch.Addr
	var interpreter string
	for _, phdr := range info.phdrs {
		switch phdr.Type {
		case elf.PT_LOAD:
			vaddr := hostarch.Addr(phdr.Vaddr)
			if first {
				first = false
				start = vaddr
			}
			if vaddr < end {
				// NOTE(b/37474556): Linux allows out-of-order
				// segments, in violation of the spec.
				ctx.Infof("PT_LOAD headers out-of-order. %#x < %#x", vaddr, end)
				return loadedELF{}, linuxerr.ENOEXEC
			}
			var ok bool
			end, ok = vaddr.AddLength(phdr.Memsz)
			if !ok {
				ctx.Infof("PT_LOAD header size overflows. %#x + %#x", vaddr, phdr.Memsz)
				return loadedELF{}, linuxerr.ENOEXEC
			}

		case elf.PT_INTERP:
			if phdr.Filesz < 2 {
				ctx.Infof("PT_INTERP path too small: %v", phdr.Filesz)
				return loadedELF{}, linuxerr.ENOEXEC
			}
			if phdr.Filesz > linux.PATH_MAX {
				ctx.Infof("PT_INTERP path too big: %v", phdr.Filesz)
				return loadedELF{}, linuxerr.ENOEXEC
			}
			if int64(phdr.Off) < 0 || int64(phdr.Off+phdr.Filesz) < 0 {
				ctx.Infof("Unsupported PT_INTERP offset %d", phdr.Off)
				return loadedELF{}, linuxerr.ENOEXEC
			}

			path := make([]byte, phdr.Filesz)
			_, err := fd.ReadFull(ctx, usermem.BytesIOSequence(path), int64(phdr.Off))
			if err != nil {
				// If an interpreter was specified, it should exist.
				ctx.Infof("Error reading PT_INTERP path: %v", err)
				return loadedELF{}, linuxerr.ENOEXEC
			}

			if path[len(path)-1] != 0 {
				ctx.Infof("PT_INTERP path not NUL-terminated: %v", path)
				return loadedELF{}, linuxerr.ENOEXEC
			}

			// Strip NUL-terminator and everything beyond from
			// string. Note that there may be a NUL-terminator
			// before len(path)-1.
			interpreter = string(path[:bytes.IndexByte(path, '\x00')])
			if interpreter == "" {
				// Linux actually attempts to open_exec("\0").
				// open_exec -> do_open_execat fails to check
				// that name != '\0' before calling
				// do_filp_open, which thus opens the working
				// directory.  do_open_execat returns EACCES
				// because the directory is not a regular file.
				//
				// We bypass that nonsense and simply
				// short-circuit with EACCES. Those this does
				// mean that there may be some edge cases where
				// the open path would return a different
				// error.
				ctx.Infof("PT_INTERP path is empty: %v", path)
				return loadedELF{}, linuxerr.EACCES
			}
		}
	}

	// Shared objects don't have fixed load addresses. We need to pick a
	// base address big enough to fit all segments, so we first create a
	// mapping for the total size just to find a region that is big enough.
	//
	// It is safe to unmap it immediately without racing with another mapping
	// because we are the only one in control of the MemoryManager.
	//
	// Note that the vaddr of the first PT_LOAD segment is ignored when
	// choosing the load address (even if it is non-zero). The vaddr does
	// become an offset from that load address.
	var offset hostarch.Addr
	if info.sharedObject {
		totalSize := end - start
		totalSize, ok := totalSize.RoundUp()
		if !ok {
			ctx.Infof("ELF PT_LOAD segments too big")
			return loadedELF{}, linuxerr.ENOEXEC
		}

		var err error
		offset, err = m.MMap(ctx, memmap.MMapOpts{
			Length:  uint64(totalSize),
			Addr:    sharedLoadOffset,
			Private: true,
		})
		if err != nil {
			ctx.Infof("Error allocating address space for shared object: %v", err)
			return loadedELF{}, err
		}
		if err := m.MUnmap(ctx, offset, uint64(totalSize)); err != nil {
			panic(fmt.Sprintf("Failed to unmap base address: %v", err))
		}

		start, ok = start.AddLength(uint64(offset))
		if !ok {
			ctx.Infof("Start %#x + offset %#x overflows?", start, offset)
			return loadedELF{}, linuxerr.EINVAL
		}

		end, ok = end.AddLength(uint64(offset))
		if !ok {
			ctx.Infof("End %#x + offset %#x overflows?", end, offset)
			return loadedELF{}, linuxerr.EINVAL
		}

		info.entry, ok = info.entry.AddLength(uint64(offset))
		if !ok {
			ctx.Infof("Entrypoint %#x + offset %#x overflows? Is the entrypoint within a segment?", info.entry, offset)
			return loadedELF{}, err
		}
	}

	// Map PT_LOAD segments.
	var execRanges []hostarch.AddrRange
	for _, phdr := range info.phdrs {
		switch phdr.Type {
		case elf.PT_LOAD:
			if phdr.Memsz == 0 {
				// No need to load segments with size 0, but
				// they exist in some binaries.
				continue
			}

			if err := mapSegment(ctx, m, fd, &phdr, offset); err != nil {
				ctx.Infof("Failed to map PT_LOAD segment: %+v", phdr)
				return loadedELF{}, err
			}
			if phdr.Flags&elf.PF_X == elf.PF_X {
				segStart, ok := offset.AddLength(phdr.Vaddr)
				if !ok {
					return loadedELF{}, linuxerr.ENOEXEC
				}
				segEnd, ok := segStart.AddLength(phdr.Memsz)
				if !ok {
					return loadedELF{}, linuxerr.ENOEXEC
				}
				segEnd, ok = segEnd.RoundUp()
				if !ok {
					return loadedELF{}, linuxerr.ENOEXEC
				}
				execRanges = append(execRanges, hostarch.AddrRange{Start: segStart.RoundDown(), End: segEnd})
			}
		}
	}

	// This assumes that the first segment contains the ELF headers. This
	// may not be true in a malformed ELF, but Linux makes the same
	// assumption.
	phdrAddr, ok := start.AddLength(info.phdrOff)
	if !ok {
		ctx.Warningf("ELF start address %#x + phdr offset %#x overflows", start, info.phdrOff)
		phdrAddr = 0
	}

	return loadedELF{
		os:          info.os,
		arch:        info.arch,
		entry:       info.entry,
		start:       start,
		end:         end,
		interpreter: interpreter,
		phdrAddr:    phdrAddr,
		phdrSize:    info.phdrSize,
		phdrNum:     len(info.phdrs),
		execRanges:  execRanges,
	}, nil
}

// loadInitialELF loads f into mm.
//
// It creates an arch.Context64 for the ELF and prepares the mm for this arch.
//
// It does not load the ELF interpreter, or return any auxv entries.
//
// Preconditions:
//   - f is an ELF file.
//   - f is the first ELF loaded into m.
func loadInitialELF(ctx context.Context, m *mm.MemoryManager, fs cpuid.FeatureSet, fd *vfs.FileDescription) (loadedELF, *arch.Context64, error) {
	info, err := parseHeader(ctx, fd)
	if err != nil {
		ctx.Infof("Failed to parse initial ELF: %v", err)
		return loadedELF{}, nil, err
	}

	// Check Image Compatibility.
	if arch.Host != info.arch {
		ctx.Warningf("Found mismatch for platform %s with ELF type %s", arch.Host.String(), info.arch.String())
		return loadedELF{}, nil, linuxerr.ENOEXEC
	}

	// Create the arch.Context64 now so we can prepare the mmap layout before
	// mapping anything.
	ac := arch.New(info.arch)

	l, err := m.SetMmapLayout(ac, limits.FromContext(ctx))
	if err != nil {
		ctx.Warningf("Failed to set mmap layout: %v", err)
		return loadedELF{}, nil, err
	}

	// PIELoadAddress tries to move the ELF out of the way of the default
	// mmap base to ensure that the initial brk has sufficient space to
	// grow.
	le, err := loadParsedELF(ctx, m, fd, info, ac.PIELoadAddress(l))
	return le, ac, err
}

// loadInterpreterELF loads f into mm.
//
// The interpreter must be for the same OS/Arch as the initial ELF.
//
// It does not return any auxv entries.
//
// Preconditions: f is an ELF file.
func loadInterpreterELF(ctx context.Context, m *mm.MemoryManager, fd *vfs.FileDescription, initial loadedELF) (loadedELF, error) {
	info, err := parseHeader(ctx, fd)
	if err != nil {
		if linuxerr.Equals(linuxerr.ENOEXEC, err) {
			// Bad interpreter.
			err = linuxerr.ELIBBAD
		}
		return loadedELF{}, err
	}

	if info.os != initial.os {
		ctx.Infof("Initial ELF OS %v and interpreter ELF OS %v differ", initial.os, info.os)
		return loadedELF{}, linuxerr.ELIBBAD
	}
	if info.arch != initial.arch {
		ctx.Infof("Initial ELF arch %v and interpreter ELF arch %v differ", initial.arch, info.arch)
		return loadedELF{}, linuxerr.ELIBBAD
	}

	// The interpreter is not given a load offset, as its location does not
	// affect brk.
	return loadParsedELF(ctx, m, fd, info, 0)
}

// loadELF loads args.File into the Task address space.
//
// If loadELF returns ErrSwitchFile it should be called again with the returned
// path and argv.
//
// Preconditions: args.File is an ELF file.
func loadELF(ctx context.Context, args LoadArgs, wds *wouldDumpState) (loadedELF, *arch.Context64, error) {
	bin, ac, err := loadInitialELF(ctx, args.MemoryManager, args.Features, args.File)
	if err != nil {
		ctx.Infof("Error loading binary: %v", err)
		return loadedELF{}, nil, err
	}

	var interp loadedELF
	if bin.interpreter != "" {
		// Even if we do not allow the final link of the script to be
		// resolved, the interpreter should still be resolved if it is
		// a symlink.
		args.ResolveFinal = true
		// Refresh the traversal limit.
		*args.RemainingTraversals = linux.MaxSymlinkTraversals
		args.Filename = bin.interpreter
		intFile, err := openPath(ctx, args)
		if err != nil {
			ctx.Infof("Error opening interpreter %s: %v", bin.interpreter, err)
			return loadedELF{}, nil, err
		}
		defer intFile.DecRef(ctx)

		wouldDump(ctx, intFile, wds)
		interp, err = loadInterpreterELF(ctx, args.MemoryManager, intFile, bin)
		if err != nil {
			ctx.Infof("Error loading interpreter: %v", err)
			return loadedELF{}, nil, err
		}

		if interp.interpreter != "" {
			// No recursive interpreters!
			ctx.Infof("Interpreter requires an interpreter")
			return loadedELF{}, nil, linuxerr.ENOEXEC
		}
		bin.execRanges = append(bin.execRanges, interp.execRanges...)
	}

	// ELF-specific auxv entries.
	bin.auxv = arch.Auxv{
		arch.AuxEntry{linux.AT_PHDR, bin.phdrAddr},
		arch.AuxEntry{linux.AT_PHENT, hostarch.Addr(bin.phdrSize)},
		arch.AuxEntry{linux.AT_PHNUM, hostarch.Addr(bin.phdrNum)},
		arch.AuxEntry{linux.AT_ENTRY, bin.entry},
	}
	if bin.interpreter != "" {
		bin.auxv = append(bin.auxv, arch.AuxEntry{linux.AT_BASE, interp.start})

		// Start in the interpreter.
		// N.B. AT_ENTRY above contains the *original* entry point.
		bin.entry = interp.entry
	} else {
		// Always add AT_BASE even if there is no interpreter.
		bin.auxv = append(bin.auxv, arch.AuxEntry{linux.AT_BASE, 0})
	}

	return bin, ac, nil
}
