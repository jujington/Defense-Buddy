//go:build !windows

package quarantine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Like macOS's /var → /private/var: a link owned by root, in a folder only
// root can write to, is the system's, so a file behind it can be
// quarantined. The same link in a folder anyone can write to, or owned by
// someone else, could have been planted: refused.
func TestSystemLinksFollowedPlantedOnesRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make root-owned links")
	}
	base := t.TempDir()
	os.Chmod(base, 0o755)
	systemRoot = base // the test's stand-in for /
	defer func() { systemRoot = "/" }()
	real := filepath.Join(base, "private")
	os.MkdirAll(real, 0o755)
	os.Symlink(real, filepath.Join(base, "var"))

	file := filepath.Join(base, "var", "x.exe")
	os.WriteFile(file, []byte("MZ test"), 0o644)
	l, err := openLocked(file)
	if err != nil {
		t.Fatalf("behind a system link: %v", err)
	}
	l.Close()

	os.Chmod(base, 0o777) // anyone could have put the link there
	if _, err := openLocked(file); !errors.Is(err, ErrRedirected) {
		t.Fatalf("link in a world-writable folder: %v", err)
	}
	os.Chmod(base, 0o755)
	deeper := filepath.Join(real, "sub")
	os.MkdirAll(filepath.Join(real, "realsub"), 0o755)
	os.Symlink(filepath.Join(real, "realsub"), deeper) // root's, but not at the top
	os.WriteFile(filepath.Join(real, "realsub", "y.exe"), []byte("MZ"), 0o644)
	if _, err := openLocked(filepath.Join(deeper, "y.exe")); !errors.Is(err, ErrRedirected) {
		t.Fatalf("a link below the top: %v", err)
	}
	os.Lchown(filepath.Join(base, "var"), 1000, 1000) // someone else's link
	if _, err := openLocked(file); !errors.Is(err, ErrRedirected) {
		t.Fatalf("link owned by a user: %v", err)
	}
}
