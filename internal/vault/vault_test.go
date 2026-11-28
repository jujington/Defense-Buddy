package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
)

func TestMain(m *testing.M) {
	DefaultKDF.MemoryKiB, DefaultKDF.Time = 1024, 1 // fast in tests; real vaults use 64 MiB × 3
	MinMemoryKiB, MinTime = 1024, 1
	os.Setenv("XDG_CACHE_HOME", os.TempDir()+"/aba-vault-test-cache")
	os.Exit(m.Run())
}

var master = []byte("correct horse battery staple")

func newVault(t *testing.T) (*Vault, string) {
	p := filepath.Join(t.TempDir(), "vault.aba")
	v, err := Create(p, master)
	if err != nil {
		t.Fatal(err)
	}
	return v, p
}

func TestCreateOpenAndSecrecy(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://github.com/login", Username: "alex", Password: "Summer2024!"})
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	for _, secret := range []string{"Summer2024!", "github", "alex"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("%q is readable in the vault file", secret)
		}
	}
	if _, err := Open(p, []byte("wrong password entirely")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong master: %v", err)
	}
	v2, err := Open(p, master)
	if err != nil || len(v2.Entries()) != 1 || v2.Entries()[0].Password != "Summer2024!" {
		t.Fatalf("reopen: %v %+v", err, v2)
	}
	if _, err := Create(p, master); !errors.Is(err, ErrExists) {
		t.Fatal("a vault was overwritten by Create")
	}
	if _, err := Create(filepath.Join(t.TempDir(), "v"), []byte("short")); !errors.Is(err, ErrWeakMaster) {
		t.Fatal("a weak master password was accepted")
	}
	s, err := ReadSummary(p)
	if err != nil || s.Entries != 1 {
		t.Fatalf("summary: %+v %v", s, err)
	}
}

// The header (summary, settings) is bound to the encrypted body: editing it
// is detected, not silently trusted.
func TestTamperingIsDetected(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "a.example", Password: "x-password-1"})
	v.Save()
	var h map[string]any
	raw, _ := os.ReadFile(p)
	json.Unmarshal(raw, &h)
	h["summary"].(map[string]any)["entries"] = 99
	b, _ := json.Marshal(h)
	os.WriteFile(p, b, 0o600)
	if _, err := Open(p, master); err == nil {
		t.Fatal("an edited header was accepted")
	}
	os.WriteFile(p, []byte(`{"format":"aba-vault-1","kdf":{"alg":"argon2id","time":1,"memoryKiB":99999999,"threads":4}}`), 0o600)
	if _, err := Open(p, master); err == nil {
		t.Fatal("absurd key-derivation settings were followed")
	}
}

func TestSaveKeepsThePreviousCopy(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "a.example", Password: "first-password-1"})
	v.Save()
	v.Add(Entry{URL: "b.example", Password: "second-password-2"})
	v.Save()
	bak, err := Open(p+".bak", master)
	if err != nil || len(bak.Entries()) != 1 {
		t.Fatalf("backup: %v", err)
	}
	if _, err := os.Stat(p + ".new"); !os.IsNotExist(err) {
		t.Fatal("a temporary file was left behind")
	}
}

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := Generate(20)
		if err != nil || len(pw) != 20 || seen[pw] {
			t.Fatalf("%q %v", pw, err)
		}
		seen[pw] = true
		if !strings.ContainsAny(pw, lower) || !strings.ContainsAny(pw, upper) || !strings.ContainsAny(pw, digits) || !strings.ContainsAny(pw, symbols) || strings.ContainsAny(pw, "lIO01") {
			t.Fatalf("missing a class or has a look-alike: %q", pw)
		}
		if creds.Assess([]byte(pw)).Rating != creds.Strong {
			t.Fatalf("generated password rated %s: %q", creds.Assess([]byte(pw)).Rating, pw)
		}
	}
	if pw, _ := Generate(4); len(pw) != 12 {
		t.Fatal("shorter than 12")
	}
}

// The heart of it: a rotation can be interrupted at any step without the
// new password being lost or a second one replacing it.
func TestRotationTransactions(t *testing.T) {
	v, p := newVault(t)
	e, _ := v.Add(Entry{URL: "https://forum.example", Username: "alex", Password: "password123"})
	v.Save()

	pw1, resumed, err := v.Begin(e, 20)
	if err != nil || resumed || pw1 == "" {
		t.Fatal(err)
	}
	// Crash here: reopen from disk. The new password must be there.
	v2, _ := Open(p, master)
	e2, _ := v2.Get(e.ID)
	if e2.Pending == nil || e2.Pending.Password != pw1 || e2.Password != "password123" {
		t.Fatalf("after an interruption: %+v", e2)
	}
	// Resuming must reuse the same new password, not make another.
	pw2, resumed, _ := v2.Begin(e2, 20)
	if !resumed || pw2 != pw1 {
		t.Fatal("a resumed rotation generated a second new password")
	}
	// The site refused: old stays current, new kept as failed.
	v2.Fail(e2, "site said the current password was wrong")
	if e2.Password != "password123" || e2.Pending == nil || e2.Pending.State != StateFailed {
		t.Fatalf("after fail: %+v", e2)
	}
	if err := v2.Remove(e2.ID); err == nil {
		t.Fatal("a login with a rotation in progress was removed")
	}
	// Retry, confirm.
	if pw3, resumed, _ := v2.Begin(e2, 20); !resumed || pw3 != pw1 {
		t.Fatal("retry didn't reuse the pending password")
	}
	if err := v2.Confirm(e2); err != nil {
		t.Fatal(err)
	}
	v3, _ := Open(p, master)
	e3, _ := v3.Get(e.ID)
	if e3.Password != pw1 || e3.Pending != nil {
		t.Fatalf("after confirm: %+v", e3)
	}
	// The history says what happened, honestly, and never a password.
	var actions []string
	for _, h := range v3.History() {
		actions = append(actions, h.Action)
		if strings.Contains(h.Note+h.Site+h.Action, pw1) || strings.Contains(h.Note, "password123") {
			t.Fatal("a password in the history")
		}
	}
	got := strings.Join(actions, ",")
	if !strings.Contains(got, "rotation started,rotation failed,changed (confirmed by you)") {
		t.Fatalf("history: %s", got)
	}
	if strings.Contains(got, "verified") {
		t.Fatal("history claims verification ABA can't do")
	}
}

func TestImportFormats(t *testing.T) {
	v, _ := newVault(t)
	chrome := "name,url,username,password,note\nGitHub,https://github.com/login,alex,Summer2024!,\nforum,https://forum.example,alex,password123,\npasskey,https://pk.example,alex,,\n"
	res, err := v.Import(strings.NewReader(chrome))
	if err != nil || res.Added != 2 || res.NoPassword != 1 {
		t.Fatalf("chrome: %+v %v", res, err)
	}
	if e, _ := v.Get(v.Entries()[0].ID); e.Title != "GitHub" || Host(e.URL) != "github.com" || e.Category != CatAdmin {
		t.Fatalf("entry: %+v", e)
	}
	bitwarden := "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Gmail,,,0,https://accounts.google.com,me@gmail.com,hunter2hunter2,\n,,login,GitHub,,,0,https://github.com/login,alex,dup,\n"
	res, err = v.Import(strings.NewReader(bitwarden))
	if err != nil || res.Added != 1 || res.Duplicates != 1 {
		t.Fatalf("bitwarden: %+v %v", res, err)
	}
	firefox := "\ufeff\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://www.paypal.com\",\"me\",\"pp-pass-123\",\n"
	if res, err = v.Import(strings.NewReader(firefox)); err != nil || res.Added != 1 {
		t.Fatalf("firefox: %+v %v", res, err)
	}
	if _, err := v.Import(strings.NewReader("a,b\n1,2\n")); err == nil {
		t.Fatal("no password column accepted")
	}
}

func TestHealthAndPriority(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := creds.Hash([]byte("password123"))
		if strings.HasSuffix(r.URL.Path, h[:5]) {
			fmt.Fprintf(w, "%s:2254650\r\n", h[5:])
		}
	}))
	defer srv.Close()
	v, _ := newVault(t)
	v.Add(Entry{URL: "https://forum.example", Username: "a", Password: "password123"})
	v.Add(Entry{URL: "https://mail.google.com", Username: "me@gmail.com", Password: "Reused-Passw0rd!x"})
	v.Add(Entry{URL: "https://www.reddit.com", Username: "me", Password: "Reused-Passw0rd!x"})
	v.Add(Entry{URL: "https://www.canva.com", Username: "me", Password: "kT7#mQ2!vZ9@pW4$", Changed: time.Date(2018, 1, 1, 0, 0, 0, 0, time.UTC)})
	v.Add(Entry{URL: "https://bank.example", Username: "me", Password: "uN5^rB8&cX3*hJ6!"})
	err := v.Health(context.Background(), &creds.Pwned{BaseURL: srv.URL, Client: srv.Client()},
		[]BreachedSite{{Domain: "canva.com", Title: "Canva", Added: time.Date(2019, 8, 9, 0, 0, 0, 0, time.UTC)}})
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, e := range v.Candidates() {
		order = append(order, Host(e.URL))
	}
	want := "forum.example,canva.com,google.com,reddit.com"
	if strings.Join(order, ",") != strings.Replace(want, "google.com", "mail.google.com", 1) {
		t.Fatalf("order: %v", order)
	}
	if s := v.summarise(); s.AtRisk != 4 {
		t.Fatalf("at risk: %d", s.AtRisk)
	}
}

func TestChangeURLs(t *testing.T) {
	g := ChangeURLs(&Entry{URL: "https://mail.google.com/mail"})
	if g[0] != "https://myaccount.google.com/signinoptions/password" || g[1] != "https://mail.google.com/.well-known/change-password" {
		t.Fatalf("google: %v", g)
	}
	if u := ChangeURLs(&Entry{URL: "http://forum.example/login"}); u[0] != "https://forum.example/.well-known/change-password" {
		t.Fatalf("forum: %v", u)
	}
	if u := ChangeURLs(&Entry{Title: "no url"}); u != nil {
		t.Fatalf("no url: %v", u)
	}
}

func TestChangeMaster(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "a.example", Password: "pw-abcdefgh-1"})
	if err := v.ChangeMaster([]byte("a brand new master passphrase")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, master); !errors.Is(err, ErrWrongPassword) {
		t.Fatal("the old master still opens it")
	}
	if v2, err := Open(p, []byte("a brand new master passphrase")); err != nil || len(v2.Entries()) != 1 {
		t.Fatalf("new master: %v", err)
	}
}
