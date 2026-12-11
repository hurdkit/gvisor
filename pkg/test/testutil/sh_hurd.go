// Copyright 2020 The gVisor Authors.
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

package testutil

import (
	"context"
	"errors"
)

// Prompt is used as shell prompt. It is meant to be unique enough to not
// be seen in command outputs. Mirrors sh_linux.go.
const Prompt = "PROMPT> "

// Shell is a stub on Hurd: the interactive PTY shell helper needs
// creack/pty, whose ioctl traps do not exist on Hurd (see
// runsc/console/console_hurd.go). NewShell always fails there.
type Shell struct{}

// NewShell always fails on Hurd.
func NewShell(ctx context.Context, logger Logger) (*Shell, func(), error) {
	return nil, nil, errors.New("testutil.NewShell: PTY shell not supported on Hurd")
}
