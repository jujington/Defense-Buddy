package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// The attacks a quarantine run as administrator has to survive, from
// malware running as the user in a folder it controls.

// A link where the file was: following it would delete its target.
func TestRefusesALinkAtTheFile(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "important.dll")
	os.WriteFile(victim, []byte("system file"), 0o600)
	evil := t.TempDir()
	link := filepath.Join(evil, "evil.exe")
	if err := os.Symlink(victim, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	s := Store{Dir: t.TempDir()}
	if _, err := s.Put(link, "", "x", "", "", true); err == nil {
		t.Fatal("quarantined through a link")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("the link's target was deleted")
	}
}

// The folder swapped for a link (a junction, on Windows) to where the
// victim lives, under the same file name.
func TestRefusesALinkInTheFolderPath(t *testing.T) {
	system := t.TempDir()
	victim := filepath.Join(system, "evil.exe")
	os.WriteFile(victim, []byte("system file named like the malware"), 0o600)
	base := t.TempDir()
	if err := os.Symlink(system, filepath.Join(base, "Downloads")); err != nil {
		t.Skip("symlinks unavailable")
	}
	s := Store{Dir: t.TempDir()}
	_, err := s.Put(filepath.Join(base, "Downloads", "evil.exe"), "", "x", "", "", true)
	if !errors.Is(err, ErrRedirected) {
		t.Fatalf("want ErrRedirected, got %v", err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("the file behind the link was deleted")
	}
}

// The file replaced between the scan and the quarantine.
func TestRefusesAFileChangedSinceTheScan(t *testing.T) {
	p := filepath.Join(t.TempDir(), "evil.exe")
	os.WriteFile(p, []byte("malware"), 0o600)
	scanned := sha([]byte("malware"))
	os.WriteFile(p, []byte("now something else"), 0o600)
	s := Store{Dir: t.TempDir()}
	if _, err := s.Put(p, scanned, "x", "", "", true); !errors.Is(err, ErrChanged) {
		t.Fatalf("want ErrChanged, got %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "now something else" {
		t.Fatal("the changed file was removed")
	}
	if list, _ := s.List(); len(list) != 0 {
		t.Fatal("something was quarantined")
	}
	os.WriteFile(p, []byte("malware"), 0o600)
	if _, err := s.Put(p, scanned, "x", "", "", true); err != nil {
		t.Fatalf("the scanned file itself: %v", err)
	}
}

// Restoring into a folder that became a link would write elsewhere.
func TestRestoreRefusesARedirectedFolder(t *testing.T) {
	base := t.TempDir()
	dl := filepath.Join(base, "Downloads")
	os.Mkdir(dl, 0o700)
	p := filepath.Join(dl, "tool.exe")
	os.WriteFile(p, []byte("a tool"), 0o600)
	s := Store{Dir: t.TempDir()}
	it, err := s.Put(p, "", "x", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	os.Remove(dl)
	if err := os.Symlink(elsewhere, dl); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := s.Restore(it.ID, "", false); !errors.Is(err, ErrRedirected) {
		t.Fatalf("want ErrRedirected, got %v", err)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatal("a file was written through the link")
	}
	if _, err := s.Get(it.ID); err != nil {
		t.Fatal("the quarantined copy was lost after a refused restore")
	}
}

// Two quarantined files with the same name restore independently.
func TestDuplicateNames(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	var ids []string
	for _, content := range []string{"one", "two"} {
		d := t.TempDir()
		p := filepath.Join(d, "setup.exe")
		os.WriteFile(p, []byte(content), 0o600)
		it, err := s.Put(p, "", "x", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, it.ID)
	}
	out := t.TempDir()
	d1, err := s.Restore(ids[0], out, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(ids[1], out, false); !errors.Is(err, ErrExists) {
		t.Fatalf("second restore over the first: %v", err)
	}
	if b, _ := os.ReadFile(d1); string(b) != "one" {
		t.Fatal("wrong content")
	}
}

// A corrupt record (interrupted write) doesn't break listing the rest.
func TestCorruptEntryIsSkipped(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	p := filepath.Join(t.TempDir(), "a.exe")
	os.WriteFile(p, []byte("x"), 0o600)
	if _, err := s.Put(p, "", "x", "", "", false); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(s.Dir, "20260101-000000-deadbeef"), 0o700)
	os.WriteFile(filepath.Join(s.Dir, "20260101-000000-deadbeef", "item.json"), []byte("{not json"), 0o600)
	list, err := s.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %d %v", len(list), err)
	}
}
