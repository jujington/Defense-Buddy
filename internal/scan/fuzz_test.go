package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Crafted files, as malware would make them: the scan must report every one,
// never crash or hang.
func FuzzFile(f *testing.F) {
	if b, err := os.ReadFile(filepath.Join(runtime.GOROOT(), "src", "debug", "pe", "testdata", "gcc-amd64-mingw-exec")); err == nil {
		f.Add(b[:min(len(b), 8192)], ".exe")
	}
	f.Add([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"), ".exe")
	f.Add([]byte("PK\x03\x04"), ".zip")
	f.Add([]byte("L\x00\x00\x00\x01\x14\x02\x00"), ".lnk")
	f.Add([]byte("iwr x | iex"), ".ps1")
	f.Fuzz(func(t *testing.T, b []byte, ext string) {
		if len(ext) > 6 || filepath.Base(ext) != ext || ext == "" || ext == "." || ext == ".." {
			return
		}
		p := filepath.Join(t.TempDir(), "f"+ext)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return
		}
		r := File(p, Options{})
		if r.Verdict == "" {
			t.Fatalf("no verdict for %q", p)
		}
	})
}
