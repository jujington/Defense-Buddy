package quarantine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	work := t.TempDir()
	s := Store{Dir: filepath.Join(t.TempDir(), "quarantine")}
	p := filepath.Join(work, "evil.exe")
	content := []byte("MZ pretend program")
	os.WriteFile(p, content, 0o700)

	it, err := s.Put(p, "", "known malware: LummaStealer", "LummaStealer", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("the original is still there")
	}
	raw, _ := os.ReadFile(filepath.Join(s.Dir, it.ID, "data.bin"))
	if bytes.Contains(raw, []byte("MZ pretend")) {
		t.Fatal("the quarantined copy isn't encrypted")
	}
	if err := s.Verify(it); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List()
	if len(list) != 1 || list[0].SHA256 != it.SHA256 || list[0].Path != p {
		t.Fatalf("list: %+v", list)
	}
	// Known malware isn't restored without force; nothing is overwritten.
	if _, err := s.Restore(it.ID, "", false); !errors.Is(err, ErrKnownBad) {
		t.Fatalf("restore known bad: %v", err)
	}
	os.WriteFile(p, []byte("something new"), 0o600)
	if _, err := s.Restore(it.ID[:10], "", true); !errors.Is(err, ErrExists) {
		t.Fatalf("restore over a file: %v", err)
	}
	os.Remove(p)
	dest, err := s.Restore(it.ID, "", true)
	if err != nil || dest != p {
		t.Fatalf("restore: %s %v", dest, err)
	}
	if b, _ := os.ReadFile(p); !bytes.Equal(b, content) {
		t.Fatal("restored content differs")
	}
	log, _ := s.Log()
	if len(log) != 2 || log[0].Action != "quarantine" || log[1].Action != "restore" {
		t.Fatalf("log: %+v", log)
	}
}

func TestDamagedCopyIsNotRestored(t *testing.T) {
	work := t.TempDir()
	s := Store{Dir: t.TempDir()}
	p := filepath.Join(work, "a.ps1")
	os.WriteFile(p, []byte("iwr x | iex"), 0o600)
	it, err := s.Put(p, "", "suspicious script", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(s.Dir, it.ID, "data.bin")
	b, _ := os.ReadFile(f)
	b[len(b)-1] ^= 0xFF
	os.WriteFile(f, b, 0o600)
	if err := s.Verify(it); !errors.Is(err, ErrDamaged) {
		t.Fatalf("verify: %v", err)
	}
	if _, err := s.Restore(it.ID, "", false); !errors.Is(err, ErrDamaged) {
		t.Fatalf("restore damaged: %v", err)
	}
	if _, err := s.Delete(it.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(); len(list) != 0 {
		t.Fatal("still listed after delete")
	}
	if _, err := s.Get("../etc"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a path outside the quarantine was accepted as an ID")
	}
}
