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

//go:build hurd && amd64

#include "textflag.h"

#define M_OFFSET      {{ Offset (Import "runtime") "g.m" }}
#define PROCID_OFFSET {{ Offset (Import "runtime") "m.procid" }}

// On Hurd the Go runtime stores the g pointer at %fs:0x40 (an unused
// tcbhead_t field reserved by HTL), not at %fs:0 as the (TLS) form
// assumes. Mirror the compiler's loadG sequence for Hurd amd64, then
// follow g.m.procid, which minit sets to pthread_self().
TEXT ·Current(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ 64(FS), R14
	MOVQ M_OFFSET(R14), R14
	MOVQ PROCID_OFFSET(R14), R14
	MOVQ R14, ret+0(FP)
	RET
