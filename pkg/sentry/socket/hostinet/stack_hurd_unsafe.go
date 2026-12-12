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

package hostinet

import (
	"gvisor.dev/gvisor/pkg/sentry/inet"
)

// queryInterfaceFeatures is a no-op on Hurd: pfinet has no
// ethtool interface (SIOCETHTOOL returns ENOTTY through the
// trap layer), so interfaces keep empty Features. The guest
// ethtool handler copies out zero feature blocks for them,
// matching a device with no queryable features. Returning an
// error here would make Stack.Interfaces return nil, hiding
// the getifaddrs enumeration entirely.
func queryInterfaceFeatures(interfaces map[int32]inet.Interface) error {
	return nil
}
