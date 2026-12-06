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

package hostmm

import (
	"errors"
	"fmt"
	"regexp"
)

// ReadTransparentHugepageEnum: no THP sysfs on Hurd.
func ReadTransparentHugepageEnum(filename string) (string, error) {
	return "", errors.New("transparent hugepages not supported on Hurd")
}

// GetTransparentHugepageEnum parses THP enum file contents
// (pure parsing, kept for API compatibility).
func GetTransparentHugepageEnum(data string) (string, error) {
	m := regexp.MustCompile(`\[.*\]`).FindString(data)
	if m == "" {
		return "", fmt.Errorf("failed to find selected option in %q", data)
	}
	return m[1 : len(m)-1], nil
}

// NotifyCurrentMemcgPressureCallback: no memory cgroups on Hurd.
func NotifyCurrentMemcgPressureCallback(f func(), level string) (func(), error) {
	return nil, errors.New("memory cgroups not supported on Hurd")
}

// IMAWorkAroundForMemFile is a no-op on Hurd (no IMA).
func IMAWorkAroundForMemFile(fd uintptr) {}
