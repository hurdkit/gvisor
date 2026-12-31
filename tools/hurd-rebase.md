# Rebasing the Hurd gVisor branch

`sync-go-export-hurd.sh` overlays the Hurd branch onto the synthetic go export
commit at the branch's merge-base with `origin/go`. That keeps the Hurd stack
from silently floating onto unrelated upstream API drift, but the branch base
must be refreshed periodically. The script warns when the base is behind
`origin/master` or the pinned export is behind `origin/go` HEAD.

Checklist:

1. Fetch `origin/master` and `origin/go`.
2. Move the Hurd branch onto current `origin/master` (preserving local port
   commits; resolve conflicts by keeping upstream changes and reapplying the
   Hurd `hostunix` adaptations).
3. Build the synthetic export with `sync-go-export-hurd.sh --stage-only`.
4. Check for new direct `golang.org/x/sys/unix` uses in Hurd-reachable code
   and route host-side calls through `pkg/hostunix`; refresh
   `tools/hurd-xsys/unix/` when the exported `x/sys` version changes.
5. Verify the export materialization fixups (`pkg/goid` asm offset and vdso
   asm removal) still build: run `sync-go-export-hurd.sh` without
   `--stage-only`.
6. Run fresh-VM Podman cell gates (`make test-podman` in `hurdbox`).
7. Record any remaining upstream incompatibilities as separate issues.
