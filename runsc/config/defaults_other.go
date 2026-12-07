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

//go:build !hurd

package config

// defaultDirectFS is the default value of the --directfs flag.
const defaultDirectFS = true

// defaultIgnoreCgroups is the default value of the --ignore-cgroups flag.
const defaultIgnoreCgroups = false

// defaultPlatform is the default value of the --platform flag.
const defaultPlatform = "systrap"

// directFSUnsupported described why directfs is unavailable, if it is.
const directFSUnsupported = ""

// defaultNetwork is the default value of the --network flag.
func defaultNetwork() NetworkType { return NetworkSandbox }

// networkHostUnsupported describes why host networking is unavailable,
// if it is.
const networkHostUnsupported = ""

// unsupportedFlagValue reports whether setting flag name to val is
// unsupported on this OS. Unsupported bundle values are skipped with
// a warning instead of failing config validation.
func unsupportedFlagValue(name, val string) bool { return false }
