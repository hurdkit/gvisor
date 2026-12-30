# Hurd x/sys overlay for the Go export build

Upstream `golang.org/x/sys` tags `unix/ioctl_unsigned.go` for `hurd` but does
not ship Hurd `Winsize`/`Termios` definitions or syscall shims. The Go export
tree therefore cannot compile on `GOOS=hurd` with an unmodified module.

`sync-go-export-hurd.sh` copies the upstream x/sys module into a throwaway
directory and overlays `unix/syscall_hurd_shim.go` and `unix/types_hurd.go`
from this directory before adding a `replace` directive in the export tree.
The shim delegates syscalls to the stdlib Hurd `syscall` package and to the
Hurd glibc headers, matching the Hurd Podman vendor tree. This is a build-time
workaround; the proper long-term fix is Hurd generated x/sys support upstream
in `golang.org/x/sys`.
