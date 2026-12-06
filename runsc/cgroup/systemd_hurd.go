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

package cgroup

import (
	"errors"
	"fmt"
	"os"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// Hurd twins for systemd.go: no systemd/dbus on Hurd. Cgroup
// enforcement is stubbed wholesale (see cgroup_hurd.go); these
// keep the API surface compiling.

var (
	ErrBadResourceSpec = errors.New("misconfigured resource spec")
	ErrInvalidSlice    = errors.New("invalid slice name")
)

type cgroupSystemd struct {
	cgroupV2
	Name        string
	ScopePrefix string
	Parent      string
}

func newCgroupV2Systemd(cgv2 *cgroupV2) (*cgroupSystemd, error) {
	return nil, fmt.Errorf("systemd cgroups not supported on Hurd")
}

func CreateMockSystemdCgroup() Cgroup {
	return &cgroupSystemd{
		Name:        "test",
		ScopePrefix: "runsc",
		Parent:      "system.slice",
		cgroupV2: cgroupV2{
			Mountpoint: "/sys/fs/cgroup",
			Path:       "/a/random/path",
		},
	}
}

func (c *cgroupSystemd) Install(res *specs.LinuxResources) error {
	return fmt.Errorf("systemd cgroups not supported on Hurd")
}

func (c *cgroupSystemd) Update(res *specs.LinuxResources) error {
	return fmt.Errorf("systemd cgroups not supported on Hurd")
}

func (c *cgroupSystemd) unitName() string { return c.Name + ".scope" }

func (c *cgroupSystemd) MakePath(controller string) string { return c.cgroupV2.MakePath(controller) }

func (c *cgroupSystemd) CloneIntoCgroup() (*os.File, error) {
	return nil, fmt.Errorf("systemd cgroups not supported on Hurd")
}

func (c *cgroupSystemd) Join() (func(), error) {
	return nil, fmt.Errorf("systemd cgroups not supported on Hurd")
}

// systemdProperty mirrors dbus.Property shape for controllers'
// generateProperties (unused on Hurd: Install fails before use).
type systemdProperty struct {
	Name  string
	Value interface{}
}

func newProp(name string, units any) systemdProperty {
	return systemdProperty{Name: name, Value: units}
}

func (c *cgroupSystemd) installCompatDir(res *specs.LinuxResources) error {
	return fmt.Errorf("systemd cgroups not supported on Hurd")
}
