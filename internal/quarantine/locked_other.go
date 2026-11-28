//go:build !windows

package quarantine

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type locked struct {
	f    *os.File
	path string
	fi   os.FileInfo
}

// openLocked opens path without following a link at the end and remembers
// which file it is, to check it's still the same one before deleting.
// (Unlike Windows, a parent folder can still be swapped between that check
// and the unlink: Windows is ABA's target, where deletion is by handle.)
func openLocked(path string) (*locked, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if lfi, lerr := os.Lstat(abs); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return nil, ErrRedirected
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, ErrRedirected
	}
	if real, err := filepath.EvalSymlinks(abs); err != nil || !samePath(real, systemResolved(abs)) {
		f.Close()
		return nil, ErrRedirected
	}
	return &locked{f: f, path: abs, fi: fi}, nil
}

func (l *locked) Size() int64 { return l.fi.Size() }

func (l *locked) ReadAll(max int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(l.f, max+1))
}

func (l *locked) Delete() error {
	now, err := os.Lstat(l.path)
	if err != nil || !os.SameFile(now, l.fi) {
		return ErrChanged
	}
	return os.Remove(l.path)
}

func (l *locked) Close() error { return l.f.Close() }

func checkCreated(f *os.File, want string) error {
	real, err := filepath.EvalSymlinks(want)
	if err != nil {
		return err
	}
	if !samePath(real, systemResolved(want)) {
		return ErrRedirected
	}
	return nil
}

// systemRoot is where system links live (tests point it elsewhere).
var systemRoot = "/"

// systemResolved follows only the links the system itself put there: a link
// directly under /, owned by root, in a root-owned / nobody else can write
// to (macOS's /var → /private/var, /tmp → /private/tmp, /etc). Those can't have been
// planted by the malware ABA is dealing with. Any other link is left as it
// is, so a path through it doesn't match its real location and is refused.
func systemResolved(p string) string { return resolveSystem(filepath.Clean(p), 0) }

func resolveSystem(p string, depth int) string {
	if depth > 40 {
		return p
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	for i := 0; i < len(parts); i++ {
		next := filepath.Join(cur, parts[i])
		fi, err := os.Lstat(next)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if cur != systemRoot || !rootOwned(fi) || !rootOnlyDir(cur) {
			return p
		}
		target, err := os.Readlink(next)
		if err != nil {
			return p
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(cur, target)
		}
		rest := filepath.Join(append([]string{target}, parts[i+1:]...)...)
		return resolveSystem(filepath.Clean(rest), depth+1)
	}
	return cur
}

func rootOwned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func rootOnlyDir(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && rootOwned(fi) && fi.Mode().Perm()&0o022 == 0
}

// createNew creates a file that must not exist yet.
func createNew(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func discardCreated(f *os.File, path string) {
	f.Close()
	os.Remove(path)
}
