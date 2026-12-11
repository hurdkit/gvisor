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
// +build hurd

package sandbox

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/config"
)

// TestDialExternalUDSMissingPath verifies the Hurd dialExternalUDS twin
// surfaces ENOENT for a nonexistent socket path.
func TestDialExternalUDSMissingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.sock")
	f, err := dialExternalUDS(path)
	if err == nil {
		_ = f.Close()
		t.Fatalf("dialExternalUDS(%q) succeeded for a nonexistent socket, want error", path)
	}
	if !errors.Is(err, hostunix.ENOENT) {
		t.Errorf("dialExternalUDS(%q) = %v, want ENOENT", path, err)
	}
}

// TestDialExternalUDSSeqpacket verifies dialExternalUDS connects to a
// SOCK_SEQPACKET listener and that setUDSBufSizes raised the buffers
// above the 16384-byte Hurd default (kernel cap is 1MiB).
func TestDialExternalUDSSeqpacket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seq.sock")
	ln, err := net.Listen("unixpacket", path)
	if err != nil {
		t.Fatalf(`net.Listen("unixpacket", %q) failed: %v`, path, err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()
	f, err := dialExternalUDS(path)
	if err != nil {
		t.Fatalf("dialExternalUDS(%q) failed: %v", path, err)
	}
	defer f.Close()
	for _, opt := range []int{hostunix.SO_RCVBUF, hostunix.SO_SNDBUF} {
		sz, err := hostunix.GetsockoptInt(int(f.Fd()), hostunix.SOL_SOCKET, opt)
		if err != nil {
			t.Fatalf("GetsockoptInt(%d) failed: %v", opt, err)
		}
		if sz <= 16384 {
			t.Errorf("GetsockoptInt(%d) = %d, want > 16384 (raised by setUDSBufSizes)", opt, sz)
		}
	}
}

// TestHurdNetworkTwinsUnsupported verifies the Hurd network twins fail
// loudly instead of silently succeeding.
func TestHurdNetworkTwinsUnsupported(t *testing.T) {
	if _, err := primaryInterface(&sentryapi.CreateLinksAndRoutesArgs{}); !errors.Is(err, errNetworkUnsupported) {
		t.Errorf("primaryInterface() = %v, want errNetworkUnsupported", err)
	}
	if _, err := collectLinksAndRoutes(&config.Config{}, false, false); !errors.Is(err, errNetworkUnsupported) {
		t.Errorf("collectLinksAndRoutes() = %v, want errNetworkUnsupported", err)
	}
	if hasFDBasedLink(&sentryapi.CreateLinksAndRoutesArgs{}, "eth0") {
		t.Error("hasFDBasedLink() = true, want false")
	}
}
