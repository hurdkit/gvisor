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

package mm

import (
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/usermem"
)

// PatchSyscallInstructions rewrites amd64 syscall instructions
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
func PatchSyscallInstructions(ctx context.Context, m *MemoryManager, ranges []hostarch.AddrRange) error {
	ud2 := []byte{0x0f, 0x0b}
	opts := usermem.IOOpts{IgnorePermissions: true}
	for _, ar := range ranges {
		if err := patchSyscallRange(ctx, m, ar, ud2, opts); err != nil {
			return err
		}
	}
	return nil
}

// patchSyscallRange patches one executable range in bounded-size
// windows. Bytes after the last instruction boundary decoded in
// each window are carried into the next, so coverage decisions
// match a whole-range sweep while memory use stays O(window).
func patchSyscallRange(ctx context.Context, m *MemoryManager, ar hostarch.AddrRange, ud2 []byte, opts usermem.IOOpts) error {
	const windowSize = 8 << 20
	const maxInsnLen = 15
	var tail []byte
	for addr := ar.Start; addr < ar.End; {
		n := windowSize
		if rem := uint64(ar.End - addr); uint64(n) > rem {
			n = int(rem)
		}
		chunk := make([]byte, n)
		got, err := m.CopyIn(ctx, addr, chunk, opts)
		if err != nil {
			return err
		}
		if got == 0 {
			return linuxerr.EFAULT
		}
		chunk = chunk[:got]
		buf := append(tail, chunk...)
		base := addr - hostarch.Addr(len(tail))
		final := addr+hostarch.Addr(got) >= ar.End
		// Decide coverage only up to cutoff: an instruction (or
		// candidate pair) near the window edge may straddle into
		// the next window, where it is re-decided with full bytes.
		cutoff := len(buf)
		if !final {
			cutoff -= maxInsnLen
		}
		var bad []bool
		var patches []int
		lastBoundary := 0
		for i := 0; i < cutoff; {
			ln := insnLen64(buf[i:])
			if ln <= 0 {
				ln = 1
			}
			if i+ln > cutoff && !final {
				break
			}
			if bad == nil {
				bad = make([]bool, cutoff)
			}
			for j := i + 1; j < i+ln && j < cutoff; j++ {
				bad[j] = true
			}
			if buf[i] == 0x0f && i+1 < len(buf) && buf[i+1] == 0x05 && !bad[i] {
				patches = append(patches, i)
			}
			i += ln
			lastBoundary = i
		}
		for _, off := range patches {
			if _, err := m.CopyOut(ctx, base+hostarch.Addr(off), ud2, opts); err != nil {
				return err
			}
		}
		if final {
			break
		}
		tail = append([]byte(nil), buf[lastBoundary:]...)
		addr += hostarch.Addr(got)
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
