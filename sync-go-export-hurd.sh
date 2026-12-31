#!/usr/bin/env bash
# Sync /tmp/gvisor-go-export to gVisor hurd HEAD and build Hurd artifacts.
#
# Replaces the manual steps discovered across many sessions:
#   1. worktree the origin/go export tree (plain-go buildable).
#   2. overlay every file changed on the hurd branch since the
#      merge-base with origin/go.
#   3. export-only fixups (templates/materialized asm) that the
#      overlay would otherwise break.
#   4. build runsc, sentry, prewarmer; stage tarball.
#
# Usage: sync-go-export-hurd.sh [--stage-only]
# Env: GO_EXPORT (default /tmp/gvisor-go-export), STAGE_TGZ (default /tmp/stage9090.tgz)
set -euo pipefail

GVISOR="${GVISOR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
HURD_REF="${HURD_REF:-hurd}"
EXPORT="${GO_EXPORT:-/tmp/gvisor-go-export}"
STAGE_TGZ="${STAGE_TGZ:-/tmp/stage9090.tgz}"
export GOROOT="${GOROOT:-$HOME/src/golang-hurd/go}"
export PATH="$GOROOT/bin:$PATH"
export GOOS=hurd GOARCH=amd64 CC="${CC:-$HOME/opt/x86_64-gnu/bin/x86_64-gnu-gcc}"
export CGO_ENABLED=1 CGO_LDFLAGS="-static" GOTOOLCHAIN=local

cd "$GVISOR"
if ! git rev-parse --verify -q origin/go >/dev/null; then
    echo "== fetching gVisor go export branch"
    git fetch origin go:refs/remotes/origin/go 2>/dev/null ||
        git fetch https://github.com/gvisor/gvisor.git go:refs/remotes/origin/go
fi
BASE=$(git merge-base origin/go "$HURD_REF")
# The go branch advances daily; use the synthetic go export tree built at
# this port branch's master base rather than a floating origin/go HEAD.
GO_EXPORT_REF="${GO_EXPORT_REF:-$(git rev-list --ancestry-path "$BASE..origin/go" | tail -1)}"
if [ -z "$GO_EXPORT_REF" ]; then
    echo "sync-go-export-hurd: cannot find go export commit after $BASE" >&2
    exit 1
fi

# Warn when the branch base is behind origin/master or the pinned export lags
# origin/go HEAD. See tools/hurd-rebase.md for the rebase checklist.
if git rev-parse --verify -q origin/master >/dev/null; then
    behind=$(git rev-list --count "$BASE..origin/master" 2>/dev/null || echo 0)
    if [ "$behind" -gt 0 ]; then
        echo "sync-go-export-hurd: WARNING: Hurd branch base $(git rev-parse --short "$BASE") is $behind commits behind origin/master $(git rev-parse --short origin/master); rebase before shipping (see tools/hurd-rebase.md)" >&2
    fi
fi
go_behind=$(git rev-list --count "$GO_EXPORT_REF..origin/go" 2>/dev/null || echo 0)
if [ "$go_behind" -gt 0 ]; then
    echo "sync-go-export-hurd: WARNING: export base $(git rev-parse --short "$GO_EXPORT_REF") is $go_behind commits behind origin/go HEAD $(git rev-parse --short origin/go); rebase before shipping (see tools/hurd-rebase.md)" >&2
fi
if ! git -C "$EXPORT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "== creating export worktree $GO_EXPORT_REF"
    git worktree add "$EXPORT" "$GO_EXPORT_REF"
else
    echo "== checking out export worktree $GO_EXPORT_REF"
    git -C "$EXPORT" checkout -f "$GO_EXPORT_REF"
    # Drop untracked/ignored files from a previous ref's overlay so a
    # re-sync with a different HURD_REF or rebased export cannot carry
    # stale Hurd files into the new tree.
    git -C "$EXPORT" clean -fdxq
fi
echo "== overlaying $HURD_REF files since merge-base $BASE"
copied=0
while IFS= read -r f; do
    case "$f" in
        *_autogen.go|*_go_proto/*) continue ;;
    esac
    if [ -f "$f" ]; then
        mkdir -p "$EXPORT/$(dirname "$f")"
        cp "$f" "$EXPORT/$f"
        copied=$((copied + 1))
    fi
done < <(git diff --name-only --diff-filter=AM "$BASE..$HURD_REF")
echo "   copied $copied files"

# Propagate deletions: the AM overlay above never removes files, so
# a hurd-side deletion leaves a stale copy in the export tree that
# keeps compiling (and shipping) long after the master file is gone.
# Observed: watchdog_hurd.go deleted in 56335bd07 yet still present
# in stage t, with client.go still referencing sockClosed only
# because the stale file happened to define it. A plain BASE..hurd
# diff-filter=D misses files added AND deleted inside the range
# (net diff is empty), so prune by existence in the hurd tree:
# every path ever touched in BASE..hurd that is absent from hurd
# HEAD must not exist in the export tree.
echo "== pruning export files deleted on hurd since merge-base $BASE"
deleted=0
while IFS= read -r f; do
    case "$f" in
        *_autogen.go|*_go_proto/*) continue ;;
    esac
    if [ -f "$EXPORT/$f" ] && ! git cat-file -e "$HURD_REF:$f" 2>/dev/null; then
        rm -f "$EXPORT/$f"
        deleted=$((deleted + 1))
        echo "   pruned stale $f"
    fi
done < <(git log --name-only --pretty=format: "$BASE..$HURD_REF" | sort -u)
echo "   pruned $deleted files"

# Reconcile content: files touched on hurd that *still exist* in HEAD
# must match HEAD exactly. The AM overlay above only copies files
# whose content changed between BASE and HEAD in the A/M sense; a
# diagnostic patch committed and later reset away leaves HEAD
# identical to BASE for that file, so the overlay never re-copies
# it and the stale patched copy keeps shipping. Observed: DIAG
# prints in kernel/task_stop.go (calling ThreadID while
# maybeBeginVforkStop holds owner.mu.Lock deadlocked every vfork
# that lost the exec race) survived in the export tree long after
# the diag commits were reset. Overlay every touched file that
# exists in HEAD, skipping the export-only materialized fixups.
echo "== reconciling export files touched on hurd to HEAD content"
reconciled=0
while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$f" in
        *_autogen.go|*_go_proto/*|*_asm_impl_*.s|*.tmpl.s) continue ;;
    esac
    if git cat-file -e "$HURD_REF:$f" 2>/dev/null; then
        mkdir -p "$EXPORT/$(dirname "$f")"
        git show "$HURD_REF:$f" > "$EXPORT/$f"
        reconciled=$((reconciled + 1))
    fi
done < <(git log --name-only --pretty=format: "$BASE..$HURD_REF" | sort -u)
echo "   reconciled $reconciled files"

# --- export-only fixups -------------------------------------------------
# Master *.tmpl.s sources must not enter the export tree: the export
# materializes them as *_asm_impl_*.s with offsets substituted. A
# stray template breaks asm assembly (observed: goid template).
rm -f "$EXPORT/pkg/goid/goid_hurd_amd64.tmpl.s"
# vdso_asm_impl_*.s are export-materialized from vdso_*.tmpl.s; on
# Hurd the Go implementation vdso_hurd.go provides the symbol, so
# the asm impl must be removed or it collides (duplicate symbol).
rm -f "$EXPORT/pkg/sentry/time/vdso_asm_impl_amd64.s" \
      "$EXPORT/pkg/sentry/time/vdso_asm_impl_arm64.s"
# Hurd goid impl is hand-materialized (template Offset expression
# cannot be evaluated by the plain-go export). GOID_OFFSET=152 was
# probe-verified against the golang-hurd runtime (g.goid offset in
# runtime2.go); re-probe if the Go toolchain changes:
#   scan 64(FS)->g fields for the value from runtime.Stack header.
if [ ! -f "$EXPORT/pkg/goid/goid_hurd_impl_amd64.s" ]; then
    echo "== materializing Hurd goid asm impl"
    cat > "$EXPORT/pkg/goid/goid_hurd_impl_amd64.s" <<'EOF'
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

#include "textflag.h"

#define GOID_OFFSET 152

// func goid() int64
//
// On Hurd the Go runtime stores the g pointer at %fs:0x40 (an unused
// tcbhead_t field reserved by HTL), not at %fs:0 as the (TLS) form
// assumes. Mirror the compiler's loadG sequence for Hurd amd64.
// GOID_OFFSET verified by probe against runtime.Stack goroutine
// header (goid field offset in runtime2.go).
TEXT ·goid(SB),NOSPLIT|NOFRAME,$0-8
	MOVQ 64(FS), R14
	MOVQ GOID_OFFSET(R14), R14
	MOVQ R14, ret+0(FP)
	RET
EOF
fi
# The generic asm impls match hurd/amd64 too; exclude Hurd there so
# only the Hurd impl provides goid().
python3 - "$EXPORT" <<'PY'
import sys
root = sys.argv[1]
for p in ["pkg/goid/goid_asm_impl_amd64.s", "pkg/goid/goid_asm_impl_arm64.s"]:
    full = f"{root}/{p}"
    try:
        s = open(full).read()
    except FileNotFoundError:
        continue
    s2 = s.replace("//go:build amd64\n", "//go:build amd64 && !hurd\n").replace(
        "//go:build arm64\n", "//go:build arm64 && !hurd\n")
    if s2 != s:
        open(full, "w").write(s2)
PY

# Hurd x/sys overlay: upstream x/sys lacks Hurd types/syscall shims.
XSYS_VERSION=$(sed -n 's/^[[:space:]]*golang.org\/x\/sys \(v[0-9][0-9A-Za-z.-]*\).*/\1/p' "$EXPORT/go.mod" | head -1)
if [ -z "$XSYS_VERSION" ]; then
    echo "sync-go-export-hurd: cannot find golang.org/x/sys version in export go.mod" >&2
    exit 1
fi
MODCACHE=$(go env GOMODCACHE)
XSYS_SRC="$MODCACHE/golang.org/x/sys@$XSYS_VERSION"
if [ ! -d "$XSYS_SRC" ]; then
    (cd "$EXPORT" && go mod download golang.org/x/sys)
fi
XSYS_DIR="${GO_EXPORT_XSYS:-$EXPORT-xsys}"
rm -rf "$XSYS_DIR"
mkdir -p "$XSYS_DIR"
cp -a "$XSYS_SRC/." "$XSYS_DIR/"
chmod -R u+w "$XSYS_DIR"
cp "$GVISOR/tools/hurd-xsys/unix/"*.go "$XSYS_DIR/unix/"
XSYS_DIR=$(cd "$XSYS_DIR" && pwd)
(cd "$EXPORT" && go mod edit -replace "golang.org/x/sys=$XSYS_DIR")
echo "== overlaid Hurd x/sys shim ($XSYS_VERSION) at $XSYS_DIR"

if [ "${1:-}" = "--stage-only" ]; then
    echo "== sync done (stage-only)"
    exit 0
fi

echo "== building runsc"
(cd "$EXPORT" && go build -o /tmp/runsc-hurd ./runsc)
echo "== building sentry"
(cd "$EXPORT" && go build -o /tmp/sentry-hurd ./runsc/cmd/sentry)
echo "== building prewarmer"
"$CC" -O2 -static -o /tmp/gvisor-sentry-prewarmer-hurd \
    "$EXPORT/runsc/prewarmer/prewarmer_hurd.c"

echo "== staging $STAGE_TGZ"
STAGEDIR=$(mktemp -d)
mkdir -p "$STAGEDIR/gvisor-bin"
cp /tmp/runsc-hurd "$STAGEDIR/runsc"
cp /tmp/sentry-hurd "$STAGEDIR/gvisor-bin/gvisor_sentry"
cp /tmp/gvisor-sentry-prewarmer-hurd "$STAGEDIR/gvisor-bin/gvisor-sentry-prewarmer"
tar -czf "$STAGE_TGZ" -C "$STAGEDIR" .
rm -rf "$STAGEDIR"
echo "done: $STAGE_TGZ"
