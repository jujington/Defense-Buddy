package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

func testVault(t *testing.T) (*vault.Vault, string) {
	vault.DefaultKDF.MemoryKiB, vault.DefaultKDF.Time = 1024, 1
	vault.MinMemoryKiB, vault.MinTime = 1024, 1
	p := filepath.Join(t.TempDir(), "vault.aba")
	v, err := vault.Create(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	v.Add(vault.Entry{URL: "https://forum.example", Username: "alex", Password: "password123"})
	v.Add(vault.Entry{URL: "https://mail.google.com", Username: "me@gmail.com", Password: "Summer2024!"})
	v.Add(vault.Entry{URL: "https://www.reddit.com", Username: "me", Password: "Summer2024!"})
	if err := v.Health(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	return v, p
}

func TestRotationSession(t *testing.T) {
	v, p := testVault(t)
	cand := v.Candidates()
	if len(cand) != 3 || cand[0].Site() != "mail.google.com" {
		var s []string
		for _, e := range cand {
			s = append(s, e.Site())
		}
		t.Fatalf("candidates (email first among equals): %v", s)
	}
	var opened, copied []string
	in := strings.Join([]string{
		"1,2",              // pick google and the next
		"y", "n", "d", "y", // google: open, copy new, done, confirmed
		"", "d", "n", "f", "it said error 500", // second: open (default yes), done-but-not-confirmed, then failed
	}, "\n") + "\n"
	var out bytes.Buffer
	r := &rotator{v: v, in: bufio.NewReader(strings.NewReader(in)), out: &out, idle: time.Minute, length: 20,
		open: func(u string) error { opened = append(opened, u); return nil },
		copy: func(s string) error { copied = append(copied, s); return nil }}
	if err := r.run(5); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 2 || opened[0] != "https://myaccount.google.com/signinoptions/password" {
		t.Fatalf("opened %v", opened)
	}
	v2, err := vault.Open(p, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	var g, second *vault.Entry
	for _, e := range v2.Entries() {
		switch e.Site() {
		case "mail.google.com":
			g = e
		case cand[1].Site():
			second = e
		}
	}
	if g.Password == "Summer2024!" || g.Pending != nil || len(copied) != 1 || copied[0] != g.Password {
		t.Fatalf("confirmed login: %+v (copied %d)", g, len(copied))
	}
	if second.Pending == nil || second.Pending.State != vault.StateFailed || second.Password == "" || second.Pending.Note != "it said error 500" {
		t.Fatalf("failed login: %+v", second)
	}
	text := out.String()
	for _, pw := range []string{g.Password, second.Pending.Password, "password123", "Summer2024!"} {
		if strings.Contains(text, pw) {
			t.Fatalf("a password was printed without being asked for:\n%s", text)
		}
	}
	for _, w := range []string{"Recorded as changed (confirmed by you)", "Not recorded as changed", "Kept as failed", "1 changed (confirmed by you) · 1 failed · 0 left"} {
		if !strings.Contains(text, w) {
			t.Errorf("output missing %q", w)
		}
	}
}

// Walking away mid-rotation locks the session, and the new password is
// already on disk.
func TestRotationIdleLock(t *testing.T) {
	v, p := testVault(t)
	pr, pw := io.Pipe() // a keyboard nobody touches: stays open, sends nothing more
	defer pw.Close()
	go pw.Write([]byte("1\nn\n")) // pick 1, don't open the page
	in := bufio.NewReader(pr)
	r := &rotator{v: v, in: in, out: &bytes.Buffer{}, idle: 50 * time.Millisecond, length: 20,
		open: func(string) error { return nil }, copy: func(string) error { return nil }}
	if err := r.run(5); !errors.Is(err, errIdle) {
		t.Fatalf("want the idle lock, got %v", err)
	}
	v2, _ := vault.Open(p, []byte("correct horse battery staple"))
	if len(v2.PendingEntries()) != 1 {
		t.Fatal("the new password wasn't saved before the session locked")
	}
	// Next session: the unfinished one comes first and reuses its password.
	before := v2.PendingEntries()[0].Pending.Password
	var out bytes.Buffer
	r = &rotator{v: v2, in: bufio.NewReader(strings.NewReader("\nn\nl\n")), out: &out, idle: time.Minute, length: 20,
		open: func(string) error { return nil }, copy: func(string) error { return nil }}
	if err := r.run(5); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "1 unfinished from before") || v2.PendingEntries()[0].Pending.Password != before {
		t.Fatalf("resume:\n%s", out.String())
	}
}

func TestPick(t *testing.T) {
	for in, want := range map[string][]int{"": nil, "all": {0, 1, 2, 3}, "1,3": {0, 2}, "2-4": {1, 2, 3}, "4, 1-2, 2": {0, 1, 3}} {
		got, err := pick(in, 4)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("pick(%q) = %v %v, want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"0", "5", "x", "3-1", "1-9"} {
		if _, err := pick(bad, 4); err == nil {
			t.Errorf("pick(%q) accepted", bad)
		}
	}
}

func TestRenderVaultShowsNoPassword(t *testing.T) {
	v, _ := testVault(t)
	out := renderVault(v)
	if strings.Contains(out, "Summer2024!") || strings.Contains(out, "password123") || !strings.Contains(out, "Change these first") {
		t.Fatalf("%s", out)
	}
}

func TestDashboardVaultLine(t *testing.T) {
	if l := ui.VaultLine(filepath.Join(t.TempDir(), "none.aba")); !strings.Contains(l, "aba vault init") {
		t.Errorf("no vault: %s", l)
	}
	v, p := testVault(t)
	e := v.Candidates()[0]
	v.Begin(e, 20)
	l := ui.VaultLine(p)
	if !strings.Contains(l, "vault: 3 logins") || !strings.Contains(l, "1 unfinished rotation") || !strings.Contains(l, "3 need a new password") {
		t.Errorf("line: %s", l)
	}
}
