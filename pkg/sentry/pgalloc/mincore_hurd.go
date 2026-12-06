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

package pgalloc

// mincore on Hurd: no residency query exists. Report every page
// resident (buf bytes = 1). Callers treat this conservatively:
// pgalloc will save/commit all pages rather than skipping
// non-resident ones. Correct, slower (Tier-1 degradation).
// See stuff/runsc_plan.md §4.2 (pkg/sentry/pgalloc).
func mincore(s []byte, buf []byte) error {
	for i := range buf {
		buf[i] = 1
	}
	return nil
}
