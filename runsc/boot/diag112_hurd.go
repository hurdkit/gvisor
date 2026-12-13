//go:build hurd

package boot

import (
	"os"
	"runtime/pprof"
	"time"
)

// DIAG112 (temporary, do not ship): periodically dump all goroutine
// stacks to /tmp/diag112.log so idle-CPU attribution can see which
// goroutine loops in the sentry. File sink because sentry stderr is
// swallowed by runsc/shim plumbing.
func init() {
	go func() {
		time.Sleep(3 * time.Second)
		f, err := os.OpenFile("/tmp/diag112.log", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return
		}
		defer f.Close()
		for i := 0; i < 12; i++ {
			f.WriteString("=== SNAPSHOT ===\n")
			pprof.Lookup("goroutine").WriteTo(f, 1)
			f.Sync()
			time.Sleep(2 * time.Second)
		}
	}()
}
