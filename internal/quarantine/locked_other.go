//go:build !windows

package quarantine

import (
	"io"
	"os"
	"path/filepath"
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
	if real, err := filepath.EvalSymlinks(abs); err != nil || !samePath(real, abs) {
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
	if !samePath(real, want) {
		return ErrRedirected
	}
	return nil
}

func discardCreated(f *os.File, path string) {
	f.Close()
	os.Remove(path)
}
