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

package forwardcmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/google/subcommands"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"gvisor.dev/gvisor/pkg/cpuid"
	"gvisor.dev/gvisor/pkg/hostunix"
	"gvisor.dev/gvisor/pkg/state/pretty"
	"gvisor.dev/gvisor/pkg/state/statefile"
	"gvisor.dev/gvisor/runsc/boot/sentryapi"
	"gvisor.dev/gvisor/runsc/cmd/util"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/flag"
	"gvisor.dev/gvisor/runsc/specutils"
)

// Statefile implements subcommands.Command for the "statefile" command.
type Statefile struct {
	list    bool
	get     string
	bitmask bool
	key     string
	output  string
	html    bool
}

// Name implements subcommands.Command.
func (*Statefile) Name() string {
	return "statefile"
}

// Synopsis implements subcommands.Command.
func (*Statefile) Synopsis() string {
	return "shows information about a statefile"
}

// Usage implements subcommands.Command.
func (*Statefile) Usage() string {
	return "statefile [flags] <statefile>\n"
}

// SetFlags implements subcommands.Command.
func (s *Statefile) SetFlags(f *flag.FlagSet) {
	f.BoolVar(&s.list, "list", false, "lists the metadata in the statefile.")
	f.StringVar(&s.get, "get", "", "extracts the given metadata key.")
	f.BoolVar(&s.bitmask, "bitmask", false, fmt.Sprintf("when used with -get %s, outputs CPU features as comma-separated hex uint32 block bitmasks.", sentryapi.CPUFeaturesKey))
	f.StringVar(&s.key, "key", "", "the integrity key for the file.")
	f.StringVar(&s.output, "output", "", "target to write the result.")
	f.BoolVar(&s.html, "html", false, "outputs in HTML format.")
}

// MetadataOnly reports whether the command only inspects statefile metadata
// without decoding the serialized object graph.
func (s *Statefile) MetadataOnly() bool {
	return s.list || s.get != "" || s.bitmask
}

// FetchSpec implements util.SubCommand.FetchSpec.
func (*Statefile) FetchSpec(_ *config.Config, _ *flag.FlagSet) (string, *specs.Spec, error) {
	// This command does not operate on a single container, so nothing to fetch.
	return "", nil, nil
}

// Execute implements subcommands.Command.Execute.
func (s *Statefile) Execute(_ context.Context, f *flag.FlagSet, args ...any) subcommands.ExitStatus {
	// Validate flags and positional arguments before opening or modifying files.
	if s.list && s.get != "" {
		return util.Errorf("error: can't specify -list and -get simultaneously.")
	}
	if s.bitmask && s.get != sentryapi.CPUFeaturesKey {
		return util.Errorf("error: -bitmask requires -get %s.", sentryapi.CPUFeaturesKey)
	}
	if f.NArg() != 1 {
		f.Usage()
		return subcommands.ExitUsageError
	}

	// Hurd has no procfs to reopen an inherited fd through
	// its /proc/self/fd path (statefile tests pass the
	// image via ExtraFiles); dup the fd directly there.
	// Linux keeps open-by-path.
	var input *os.File
	if runtime.GOOS == "hurd" {
		if n, ok := specutils.ProcFDNumber(f.Arg(0)); ok {
			fd, err := hostunix.Dup(n)
			if err != nil {
				return util.Errorf("error opening input: %v", err)
			}
			input = os.NewFile(uintptr(fd), f.Arg(0))
		}
	}
	if input == nil {
		var err error
		input, err = os.Open(f.Arg(0))
		if err != nil {
			return util.Errorf("error opening input: %v", err)
		}
	}
	defer input.Close()
	var inStat hostunix.Stat_t
	if err := fstatEINTR(int(input.Fd()), &inStat); err != nil {
		return util.Errorf("error statting input: %v", err)
	}

	if s.output == "" {
		if err := s.writeTo(os.Stdout, input); err != nil {
			return util.Errorf("%v", err)
		}
		return subcommands.ExitSuccess
	}

	if err := writeOutputFile(s.output, &inStat, func(outFile *os.File) error {
		return s.writeTo(outFile, input)
	}); err != nil {
		return util.Errorf("%v", err)
	}
	return subcommands.ExitSuccess
}

const maxSymlinkHops = 40

func sameStat(a, b *hostunix.Stat_t) bool {
	return hostunix.StatDev(a) == hostunix.StatDev(b) && a.Ino == b.Ino
}

// splitParentAndBase splits p on its last '/' without lexical '..' cleaning so
// that parent directory lookup traverses symlinks and '..' in kernel order.
func splitParentAndBase(p string) (parent, base string, hasParent, trailingSlash bool) {
	if strings.HasSuffix(p, "/") {
		return "", "", false, true
	}
	idx := strings.LastIndexByte(p, '/')
	if idx < 0 {
		return "", p, false, false
	}
	if idx == 0 {
		return "/", p[1:], true, false
	}
	return p[:idx], p[idx+1:], true, false
}

// checkStickyDirOwnership enforces Linux fs.protected_symlinks and
// fs.protected_regular ownership rules on an entry in dirStat: inside a
// world-writable sticky directory, the entry must be owned by either the
// effective UID of the caller or the directory owner.
func checkStickyDirOwnership(dirStat *hostunix.Stat_t, entryUID uint32, euid int) error {
	if euid < 0 {
		return hostunix.EACCES
	}
	if dirStat.Mode&(hostunix.S_ISVTX|0002) == (hostunix.S_ISVTX|0002) &&
		entryUID != uint32(euid) &&
		entryUID != dirStat.Uid {
		return hostunix.EACCES
	}
	return nil
}

func openatEINTR(dirfd int, path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := hostunix.Openat(dirfd, path, flags, mode)
		if !errors.Is(err, hostunix.EINTR) {
			return fd, err
		}
	}
}

func fstatEINTR(fd int, st *hostunix.Stat_t) error {
	for {
		err := hostunix.Fstat(fd, st)
		if !errors.Is(err, hostunix.EINTR) {
			return err
		}
	}
}

func fstatatEINTR(dirfd int, path string, st *hostunix.Stat_t, flags int) error {
	for {
		err := hostunix.Fstatat(dirfd, path, st, flags)
		if !errors.Is(err, hostunix.EINTR) {
			return err
		}
	}
}

func fstatfsEINTR(fd int, sfs *hostunix.Statfs_t) error {
	for {
		err := hostunix.Fstatfs(fd, sfs)
		if !errors.Is(err, hostunix.EINTR) {
			return err
		}
	}
}

func readlinkFD(pathFD int) (string, error) {
	for size := 128; ; size *= 2 {
		buf := make([]byte, size)
		var (
			n   int
			err error
		)
		for {
			n, err = hostunix.Readlinkat(pathFD, "", buf)
			if !errors.Is(err, hostunix.EINTR) {
				break
			}
		}
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
}

// writeOutputFile resolves outPath using pinned directory file descriptors and
// writes output via writeFn without truncating existing files on error or
// replacing symlinks.
func writeOutputFile(outPath string, inStat *hostunix.Stat_t, writeFn func(*os.File) error) error {
	dirFD := hostunix.AT_FDCWD
	defer func() {
		if dirFD != hostunix.AT_FDCWD {
			hostunix.Close(dirFD)
		}
	}()

	cur := outPath
	for range maxSymlinkHops {
		parent, base, hasParent, trailingSlash := splitParentAndBase(cur)
		if trailingSlash || base == "" || base == "." || base == ".." {
			fd, err := openatEINTR(dirFD, cur, hostunix.O_WRONLY|hostunix.O_NOFOLLOW|hostunix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("error opening output: %w", err)
			}
			hostunix.Close(fd)
			return fmt.Errorf("error opening output: %w", hostunix.EISDIR)
		}
		if hasParent || dirFD == hostunix.AT_FDCWD {
			lookupDir := parent
			if !hasParent {
				lookupDir = "."
			}
			nextDirFD, err := openatEINTR(dirFD, lookupDir, hostunix.O_PATH|hostunix.O_DIRECTORY|hostunix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("error resolving output: %w", err)
			}
			if dirFD != hostunix.AT_FDCWD {
				hostunix.Close(dirFD)
			}
			dirFD = nextDirFD
		}

		var dirStat hostunix.Stat_t
		if err := fstatEINTR(dirFD, &dirStat); err != nil {
			return fmt.Errorf("error statting output directory: %w", err)
		}
		// Procfs magic links (such as /proc/self/fd/1) cannot be replaced via
		// rename; open them directly through the pinned procfs directory FD.
		var sfs hostunix.Statfs_t
		if err := fstatfsEINTR(dirFD, &sfs); err == nil && sfs.Type == hostunix.PROC_SUPER_MAGIC {
			return writeDirectOpenat(dirFD, base, 0, outPath, inStat, false, writeFn)
		}

		pathFD, err := openatEINTR(dirFD, base, hostunix.O_PATH|hostunix.O_NOFOLLOW|hostunix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, hostunix.ENOENT) {
				return writeStagedNewFile(dirFD, base, writeFn)
			}
			return fmt.Errorf("error opening output: %w", err)
		}
		var lst hostunix.Stat_t
		if err := fstatEINTR(pathFD, &lst); err != nil {
			hostunix.Close(pathFD)
			return fmt.Errorf("error statting output: %w", err)
		}

		switch lst.Mode & hostunix.S_IFMT {
		case hostunix.S_IFLNK:
			if err := checkStickyDirOwnership(&dirStat, lst.Uid, os.Geteuid()); err != nil {
				hostunix.Close(pathFD)
				return fmt.Errorf("error resolving output: %w", err)
			}
			var followStat hostunix.Stat_t
			if err := fstatatEINTR(dirFD, base, &followStat, 0); err != nil && !errors.Is(err, hostunix.ENOENT) {
				hostunix.Close(pathFD)
				return fmt.Errorf("error resolving output: %w", err)
			}
			linkDest, err := readlinkFD(pathFD)
			hostunix.Close(pathFD)
			if err != nil {
				return fmt.Errorf("error reading output symlink: %w", err)
			}
			if linkDest == "" {
				return fmt.Errorf("error resolving output: %w", hostunix.ENOENT)
			}
			cur = linkDest
			continue

		case hostunix.S_IFREG:
			hostunix.Close(pathFD)
			if sameStat(inStat, &lst) {
				return fmt.Errorf("error: input and output refer to the same file: %s", outPath)
			}
			if err := checkStickyDirOwnership(&dirStat, lst.Uid, os.Geteuid()); err != nil {
				return fmt.Errorf("error opening output: %w", err)
			}
			return writeStagedExistingFile(dirFD, base, outPath, inStat, &lst, writeFn)

		case hostunix.S_IFDIR:
			hostunix.Close(pathFD)
			return fmt.Errorf("error opening output: %w", hostunix.EISDIR)

		default:
			// Non-regular targets (such as /dev/null or FIFOs) cannot be replaced
			// via rename; open them directly with O_NOFOLLOW and without O_TRUNC.
			hostunix.Close(pathFD)
			return writeDirectOpenat(dirFD, base, hostunix.O_NOFOLLOW, outPath, inStat, true, writeFn)
		}
	}
	return fmt.Errorf("error resolving output: %w", hostunix.ELOOP)
}

func writeDirectOpenat(dirFD int, base string, extraFlags int, outPath string, inStat *hostunix.Stat_t, requireNonRegular bool, writeFn func(*os.File) error) error {
	outFD, err := openatEINTR(dirFD, base, hostunix.O_WRONLY|hostunix.O_CLOEXEC|extraFlags, 0)
	if err != nil {
		return fmt.Errorf("error opening output: %w", err)
	}
	var outStat hostunix.Stat_t
	if err := fstatEINTR(outFD, &outStat); err != nil {
		hostunix.Close(outFD)
		return fmt.Errorf("error statting output: %w", err)
	}
	if sameStat(inStat, &outStat) {
		hostunix.Close(outFD)
		return fmt.Errorf("error: input and output refer to the same file: %s", outPath)
	}
	if requireNonRegular && outStat.Mode&hostunix.S_IFMT == hostunix.S_IFREG {
		hostunix.Close(outFD)
		return fmt.Errorf("error: output changed file type during open: %s", outPath)
	}
	outFile := os.NewFile(uintptr(outFD), outPath)
	writeErr := writeFn(outFile)
	closeErr := outFile.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("error flushing output: %w", closeErr)
	}
	return nil
}

func createTempOutputAt(dirFD int, mode uint32) (*os.File, string, error) {
	for range 256 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		tmpName := ".statefile-" + hex.EncodeToString(rnd[:])
		fd, err := openatEINTR(dirFD, tmpName, hostunix.O_CREAT|hostunix.O_EXCL|hostunix.O_WRONLY|hostunix.O_NOFOLLOW|hostunix.O_CLOEXEC, mode)
		if errors.Is(err, hostunix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), tmpName), tmpName, nil
	}
	return nil, "", os.ErrExist
}

func writeStagedNewFile(dirFD int, base string, writeFn func(*os.File) error) error {
	// Pass 0644 to openat(O_CREAT|O_EXCL) so the kernel applies the process umask.
	tmpFile, tmpName, err := createTempOutputAt(dirFD, 0644)
	if err != nil {
		return fmt.Errorf("error creating temporary output: %w", err)
	}
	keepTemp := false
	defer func() {
		if !keepTemp {
			hostunix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	writeErr := writeFn(tmpFile)
	closeErr := tmpFile.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("error flushing output: %w", closeErr)
	}
	if err := commitNewFileNoReplace(dirFD, tmpName, base); err != nil {
		return fmt.Errorf("error renaming output: %w", err)
	}
	keepTemp = true
	return nil
}

func commitNewFileNoReplace(dirFD int, tmpName, base string) error {
	err := hostunix.Renameat2(dirFD, tmpName, dirFD, base, hostunix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if !errors.Is(err, hostunix.ENOSYS) && !errors.Is(err, hostunix.EINVAL) {
		return err
	}
	// Fall back to linkat (which never overwrites or follows symlinks at base)
	// followed by unlinkat of tmpName on filesystems without RENAME_NOREPLACE.
	if linkErr := hostunix.Linkat(dirFD, tmpName, dirFD, base, 0); linkErr == nil {
		hostunix.Unlinkat(dirFD, tmpName, 0)
		return nil
	} else if !errors.Is(linkErr, hostunix.EPERM) && !errors.Is(linkErr, hostunix.EOPNOTSUPP) && !errors.Is(linkErr, hostunix.EXDEV) {
		return linkErr
	}
	var st hostunix.Stat_t
	if statErr := fstatatEINTR(dirFD, base, &st, hostunix.AT_SYMLINK_NOFOLLOW); statErr == nil {
		return hostunix.EEXIST
	} else if !errors.Is(statErr, hostunix.ENOENT) {
		return statErr
	}
	return hostunix.Renameat(dirFD, tmpName, dirFD, base)
}

func writeStagedExistingFile(dirFD int, base, outPath string, inStat, origStat *hostunix.Stat_t, writeFn func(*os.File) error) error {
	// Open the existing regular file with O_WRONLY|O_CREAT|O_NOFOLLOW (without
	// O_TRUNC) so the kernel enforces DAC write permissions, LSM checks, and
	// fs.protected_regular before staging output.
	probeFD, err := openatEINTR(dirFD, base, hostunix.O_WRONLY|hostunix.O_CREAT|hostunix.O_NOFOLLOW|hostunix.O_CLOEXEC, 0644)
	if err != nil {
		return fmt.Errorf("error opening output: %w", err)
	}
	defer hostunix.Close(probeFD)

	var probeStat hostunix.Stat_t
	if err := fstatEINTR(probeFD, &probeStat); err != nil {
		return fmt.Errorf("error statting output: %w", err)
	}
	if probeStat.Mode&hostunix.S_IFMT != hostunix.S_IFREG || !sameStat(origStat, &probeStat) {
		return fmt.Errorf("error: output changed during open: %s", outPath)
	}
	if sameStat(inStat, &probeStat) {
		return fmt.Errorf("error: input and output refer to the same file: %s", outPath)
	}

	tmpFile, tmpName, err := createTempOutputAt(dirFD, 0600)
	if err != nil {
		return fmt.Errorf("error creating temporary output: %w", err)
	}
	keepTemp := false
	defer func() {
		if !keepTemp {
			hostunix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	if err := hostunix.Fchmod(int(tmpFile.Fd()), uint32(probeStat.Mode&0777)); err != nil {
		tmpFile.Close()
		return fmt.Errorf("error setting temporary output permissions: %w", err)
	}
	writeErr := writeFn(tmpFile)
	closeErr := tmpFile.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("error flushing output: %w", closeErr)
	}

	var curStat hostunix.Stat_t
	if err := fstatatEINTR(dirFD, base, &curStat, hostunix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("error verifying output before rename: %w", err)
	}
	if !sameStat(&probeStat, &curStat) {
		return fmt.Errorf("error: output changed before commit: %s", outPath)
	}
	if err := hostunix.Renameat(dirFD, tmpName, dirFD, base); err != nil {
		return fmt.Errorf("error renaming output: %w", err)
	}
	keepTemp = true
	return nil
}

func (s *Statefile) writeTo(output io.Writer, input *os.File) error {
	var key []byte
	if s.key != "" {
		key = []byte(s.key)
	}

	// Dump the full file?
	if !s.list && s.get == "" {
		rc, _, err := statefile.NewReader(input, key)
		if err != nil {
			return fmt.Errorf("error parsing statefile: %w", err)
		}
		defer rc.Close()
		if s.html {
			if _, err := fmt.Fprintf(output, "<html><body>\n"); err != nil {
				return fmt.Errorf("error writing output: %w", err)
			}
			if err := pretty.PrintHTML(output, rc); err != nil {
				return fmt.Errorf("error printing state: %w", err)
			}
			if err := rc.Verify(); err != nil {
				return fmt.Errorf("error verifying statefile: %w", err)
			}
			if _, err := fmt.Fprintf(output, "</body></html>\n"); err != nil {
				return fmt.Errorf("error writing output: %w", err)
			}
		} else {
			if err := pretty.PrintText(output, rc); err != nil {
				return fmt.Errorf("error printing state: %w", err)
			}
			if err := rc.Verify(); err != nil {
				return fmt.Errorf("error verifying statefile: %w", err)
			}
		}
		return nil
	}

	// Load just the metadata.
	metadata, err := statefile.Metadata(input, key)
	if err != nil {
		return fmt.Errorf("error reading metadata: %w", err)
	}

	// Is it a single key?
	if s.get != "" {
		val, ok := metadata[s.get]
		if !ok {
			return fmt.Errorf("metadata key %s: not found", s.get)
		}
		if s.bitmask {
			mask, err := cpuid.FeatureMaskStringFromNames(strings.Split(val, ","))
			if err != nil {
				return fmt.Errorf("error converting %s to bitmask: %w", s.get, err)
			}
			val = mask
		}
		if s.html {
			val = html.EscapeString(val)
			if _, err := fmt.Fprintf(output, "<html><body>\n"); err != nil {
				return fmt.Errorf("error writing output: %w", err)
			}
		}
		if _, err := fmt.Fprintf(output, "%s\n", val); err != nil {
			return fmt.Errorf("error writing output: %w", err)
		}
		if s.html {
			if _, err := fmt.Fprintf(output, "</body></html>\n"); err != nil {
				return fmt.Errorf("error writing output: %w", err)
			}
		}
		return nil
	}

	// List all keys.
	if s.html {
		if _, err := fmt.Fprintf(output, "<html><body>\n <ul>\n"); err != nil {
			return fmt.Errorf("error writing output: %w", err)
		}
	}
	for k := range metadata {
		var writeErr error
		if s.html {
			_, writeErr = fmt.Fprintf(output, "  <li>%s</li>\n", html.EscapeString(k))
		} else {
			_, writeErr = fmt.Fprintf(output, "%s\n", k)
		}
		if writeErr != nil {
			return fmt.Errorf("error writing output: %w", writeErr)
		}
	}
	if s.html {
		if _, err := fmt.Fprintf(output, " </ul>\n</body></html>\n"); err != nil {
			return fmt.Errorf("error writing output: %w", err)
		}
	}
	return nil
}
