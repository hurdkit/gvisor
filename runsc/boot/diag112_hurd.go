//go:build hurd

package boot

import (
	"os"
	"runtime/pprof"
	"time"
)

// DIAG112B (temporary, do not ship): CPU-profile the sentry for 20s
// into /tmp/diag112.cpu so boot112 can attribute residual idle CPU.
// File sink because sentry stderr is swallowed by runsc plumbing.
func init() {
	go func() {
		time.Sleep(6 * time.Second)
		f, err := os.OpenFile("/tmp/diag112.cpu", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			return
		}
		time.Sleep(20 * time.Second)
		pprof.StopCPUProfile()
		f.Close()
	}()
}
