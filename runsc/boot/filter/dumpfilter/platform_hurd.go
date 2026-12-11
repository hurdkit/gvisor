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

package main

import (
	"gvisor.dev/gvisor/pkg/sentry/platform"
)

// dumpPlatform returns the platform whose seccomp rules dumpfilter
// dumps. Hurd has no seccomp substrate and systrap does not link;
// machtrap's own SeccompInfo is the empty static info, so mirror it
// so the tool still builds and dumps the shared rule sets.
func dumpPlatform() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "machtrap"}
}
