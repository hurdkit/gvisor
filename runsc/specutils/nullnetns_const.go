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

package specutils

// NullNetNSFilename is the name of the file (relative to
// `--shared-root`, when --network=none is used) that is
// bind-mounted to /proc/self/ns/net, so that the gofer/sentry can
// enter the network namespace. On Hurd the mount never happens
// (null_netns.go stubs); the name is kept for path compatibility.
const NullNetNSFilename = "null-netns"
