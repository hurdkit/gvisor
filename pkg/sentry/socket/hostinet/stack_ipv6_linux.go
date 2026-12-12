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

//go:build linux

package hostinet

import "os"

// hostSupportsIPv6 reports whether the host has IPv6.
// Linux exposes /proc/net/if_inet6 exactly when IPv6 is
// enabled; presence of the file is the upstream probe.
func hostSupportsIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}
