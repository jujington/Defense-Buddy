package vault

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two ABA windows on one vault: the second save must not silently erase
// what the first saved (a pending password the site may already have).
func TestConcurrentWindowsDontLoseAPendingPassword(t *testing.T) {
	v1, p := newVault(t)
	v1.Add(Entry{URL: "https://a.example", Password: "old-password-1"})
	v1.Save()
	w1, _ := Open(p, master)
	w2, _ := Open(p, master)
	e, _ := w1.Get(w1.Entries()[0].ID)
	newPW, _, err := w1.Begin(e, 20)
	if err != nil {
		t.Fatal(err)
	}
	w2.Add(Entry{URL: "https://b.example", Password: "another-password-2"})
	if err := w2.Save(); !errors.Is(err, ErrConflict) {
		t.Fatalf("the stale window's save: %v", err)
	}
	v, _ := Open(p, master)
	if got := v.Entries()[0].Pending; got == nil || got.Password != newPW {
		t.Fatal("the pending password was lost")
	}
}

func TestParallelSavesAreSerialised(t *testing.T) {
	_, p := newVault(t)
	var wg sync.WaitGroup
	ok := make(chan bool, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			v, err := Open(p, master)
			if err != nil {
				return
			}
			v.Add(Entry{URL: "https://s" + string(rune('a'+i)) + ".example", Password: "pw-123456789"})
			ok <- v.Save() == nil
		}(i)
	}
	wg.Wait()
	close(ok)
	saved := 0
	for b := range ok {
		if b {
			saved++
		}
	}
	v, err := Open(p, master)
	if err != nil || saved < 1 || len(v.Entries()) != saved {
		t.Fatalf("after parallel saves: %v, %d saved, %d entries", err, saved, len(v.Entries()))
	}
}

// An older copy put back (the backup, or an old file from a sync folder) is
// refused, not silently used; accepting it is explicit, and it then becomes
// the newest generation.
func TestRollbackIsDetected(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	old, _ := os.ReadFile(p)
	v.Add(Entry{URL: "https://b.example", Password: "second-1234567"})
	v.Save()
	v.Save() // several saves after the copy, not just one
	v.Save()
	os.WriteFile(p, old, 0o600)
	if _, err := Open(p, master); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("an older copy opened: %v", err)
	}
	o, err := OpenOlder(p, master)
	if err != nil || len(o.Entries()) != 1 {
		t.Fatal(err)
	}
	if err := o.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, master); err != nil {
		t.Fatalf("after accepting the older copy: %v", err)
	}
}

func TestBackupRestore(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	v.Add(Entry{URL: "https://b.example", Password: "second-1234567"})
	v.Save()
	genBefore := v.Generation()

	// A tampered backup is refused, and the current vault is untouched.
	good, _ := os.ReadFile(p + ".bak")
	bad := []byte(strings.Replace(string(good), `"generation": `, `"generation": 9`, 1))
	os.WriteFile(p+".bak", bad, 0o600)
	if _, _, err := RestoreBackup(p, master, false); err == nil {
		t.Fatal("a tampered backup was restored")
	}
	os.WriteFile(p+".bak", good, 0o600)

	r, kept, err := RestoreBackup(p, master, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries()) != 1 || r.Generation() <= genBefore {
		t.Fatalf("restored: %d entries, generation %d (was %d)", len(r.Entries()), r.Generation(), genBefore)
	}
	if k, err := OpenOlder(kept, master); err != nil || len(k.Entries()) != 2 {
		t.Fatal("the replaced vault wasn't kept")
	}
	if _, err := Open(p, master); err != nil {
		t.Fatalf("after restore: %v", err)
	}
}

// A save that crashed mid-way leaves a lock and a half-written file: the
// next save still works and the vault is intact.
func TestInterruptedSave(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	os.WriteFile(p+".new", []byte("{half a vau"), 0o600)
	os.WriteFile(p+".lock", []byte("999999"), 0o600)
	old := time.Now().Add(-time.Minute)
	os.Chtimes(p+".lock", old, old)
	if _, err := Open(p, master); err != nil {
		t.Fatalf("the vault after a crash: %v", err)
	}
	v.Add(Entry{URL: "https://b.example", Password: "second-1234567"})
	if err := v.Save(); err != nil {
		t.Fatalf("save after a crash: %v", err)
	}
}

func TestCorruptVaults(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	good, _ := os.ReadFile(p)
	for name, b := range map[string][]byte{
		"truncated": good[:len(good)/2],
		"empty":     {},
		"garbage":   []byte("\x00\x01\x02 not json"),
		"flipped":   []byte(strings.Replace(string(good), `"data": "`, `"data": "A`, 1)),
		"weak kdf":  []byte(strings.Replace(string(good), `"time": 1`, `"time": 0`, 1)),
	} {
		os.WriteFile(p, b, 0o600)
		if _, err := Open(p, master); err == nil {
			t.Errorf("%s vault opened", name)
		}
	}
}

func TestMalformedImports(t *testing.T) {
	v, _ := newVault(t)
	long := strings.Repeat("x", 3000)
	csv := "url,username,password\n" +
		"https://ok.example,me,fine-password-1\n" +
		"https://" + long + ".example,me,pw-1234567\n" +
		"https://x.example,me," + strings.Repeat("p", 2000) + "\n" +
		"\"https://nl.example\",\"a\nb\",pw-1234567\n" +
		"broken,\"unterminated\n"
	res, err := v.Import(strings.NewReader(csv))
	if res.Added != 1 || res.Invalid < 3 {
		t.Fatalf("import: %+v %v", res, err)
	}
	for _, bad := range []string{"", "\x00\x00\x00", "just text"} {
		if _, err := v.Import(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A first save into a folder that doesn't exist yet (a new profile).
func TestCreateInNewFolder(t *testing.T) {
	p := t.TempDir() + "/not/yet/there/vault.aba"
	if _, err := Create(p, master); err != nil {
		t.Fatal(err)
	}
}

// A vault made with less key-derivation work than the floor is refused,
// even with the right password (the header is authenticated, so this only
// matters for a vault built that way, not one edited afterwards).
func TestWeakKDFRefused(t *testing.T) {
	p := t.TempDir() + "/vault.aba"
	if _, err := Create(p, master); err != nil {
		t.Fatal(err)
	}
	MinTime = 2
	defer func() { MinTime = 1 }()
	if _, err := Open(p, master); err == nil || !strings.Contains(err.Error(), "safe limits") {
		t.Fatalf("a vault below the floor opened: %v", err)
	}
}

// Someone else's page on a shared domain (sites.google.com, x.github.io)
// must never be matched to your login for the main site.
func TestOffersOnlyReplaceTheSameHost(t *testing.T) {
	v, _ := newVault(t)
	g, _ := v.Add(Entry{URL: "https://accounts.google.com", Username: "me@gmail.com", Password: "real-google-pw1"})
	for _, u := range []string{"https://sites.google.com/view/evil/change", "https://evil.github.io/x"} {
		if m := v.Match(Offer{Kind: "change", URL: u, Username: "me@gmail.com", Password: "attacker-pw-123"}); m != nil {
			t.Fatalf("%s matched %s", u, m.URL)
		}
	}
	if m := v.Match(Offer{Kind: "change", URL: "https://www.accounts.google.com/x", Username: "me@gmail.com", Password: "x-12345678"}); m != g {
		t.Fatal("www. should match")
	}
	// A rotation in progress matches across subdomains, but only with the
	// exact new password ABA generated (myaccount.google.com).
	newPW, _, _ := v.Begin(g, 20)
	if m := v.Match(Offer{Kind: "change", URL: "https://myaccount.google.com/signinoptions/password", Username: "me@gmail.com", Password: newPW}); m != g {
		t.Fatal("the rotation's own change page didn't match")
	}
	if m := v.Match(Offer{Kind: "change", URL: "https://sites.google.com/x", Username: "me@gmail.com", Password: "attacker-pw-123"}); m != nil {
		t.Fatal("matched a different password across subdomains")
	}
}

// A replaced password is never thrown away.
func TestPreviousPasswordsKept(t *testing.T) {
	v, _ := newVault(t)
	e, _ := v.Add(Entry{URL: "https://a.example", Username: "me", Password: "first-pw-123"})
	res, err := v.ApplyOffer(Offer{Kind: "change", URL: "https://a.example/pw", Username: "me", Password: "second-pw-123", Browser: "chrome", Seen: time.Now()}, e)
	if err != nil || res != "updated" || len(e.Previous) != 1 || e.Previous[0].Password != "first-pw-123" {
		t.Fatal(res, err, e.Previous)
	}
	for i := 0; i < 10; i++ {
		e.SetPassword(fmt.Sprintf("pw-number-%d", i), "test")
	}
	if len(e.Previous) != MaxPrevious || e.Previous[0].Password != "pw-number-8" {
		t.Fatal(len(e.Previous), e.Previous[0])
	}
}

// An offer still being written isn't deleted as damaged.
func TestPartialOfferNotDeleted(t *testing.T) {
	v, p := newVault(t)
	v.Save()
	dir := InboxDir(p)
	os.MkdirAll(dir, 0o700)
	half := dir + "/0123456789abcdef0123456789abcdef.offer"
	os.WriteFile(half, []byte(`{"format":"aba-offer-1","eph":`), 0o600)
	v.Inbox()
	if _, err := os.Stat(half); err != nil {
		t.Fatal("a fresh, incomplete offer was deleted")
	}
	old := time.Now().Add(-2 * time.Minute)
	os.Chtimes(half, old, old)
	v.Inbox()
	if _, err := os.Stat(half); err == nil {
		t.Fatal("a damaged old offer was kept")
	}
}

// The lock is exclusive: never two holders, even when a crashed save left
// its lock file behind.
func TestLockIsExclusive(t *testing.T) {
	p := t.TempDir() + "/x.lock"
	os.WriteFile(p, []byte("left by a crash"), 0o600)
	var mu sync.Mutex
	holders, maxHolders, got := 0, 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := lockFile(p)
			if err != nil {
				return
			}
			mu.Lock()
			holders++
			got++
			maxHolders = max(maxHolders, holders)
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			holders--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if maxHolders != 1 || got != 8 {
		t.Fatalf("%d held the lock at once; %d of 8 got it", maxHolders, got)
	}
}

// A held lock makes a save wait, then refuse; it never saves anyway.
func TestHeldLockRefusesAfterWaiting(t *testing.T) {
	v, p := newVault(t)
	unlock, err := lockFile(p + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	lockWait = 300 * time.Millisecond
	defer func() { lockWait = 10 * time.Second }()
	v.Add(Entry{URL: "https://a.example", Password: "pw-1234567890"})
	if err := v.Save(); err == nil || !strings.Contains(err.Error(), "another ABA window") {
		t.Fatalf("saved while another held the lock: %v", err)
	}
}

// A damaged current vault: refused by default, restorable on purpose, and
// the damaged file is kept byte for byte.
func TestRestoreOverDamagedVault(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	v.Add(Entry{URL: "https://b.example", Password: "second-1234567"})
	v.Save()
	v.Save()
	good, _ := os.ReadFile(p)
	damaged := []byte(strings.Replace(string(good), `"data": "`, `"data": "A`, 1))
	os.WriteFile(p, damaged, 0o600)
	if _, _, err := RestoreBackup(p, master, false); !errors.Is(err, ErrCurrentUnreadable) {
		t.Fatal(err)
	}
	r, kept, err := RestoreBackup(p, master, true)
	if err != nil || len(r.Entries()) != 2 {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(kept); string(b) != string(damaged) {
		t.Fatal("the damaged file wasn't kept as it was")
	}
	o, err := Open(p, master)
	if err != nil || len(o.Entries()) != 2 {
		t.Fatalf("after restoring over a damaged vault: %v", err)
	}
}

func TestOversizedImportImportsNothing(t *testing.T) {
	v, _ := newVault(t)
	var b strings.Builder
	b.WriteString("url,username,password\n")
	for i := 0; i <= maxImportEntries; i++ {
		fmt.Fprintf(&b, "https://s%d.example,u,pw-%d-abcdefg\n", i, i)
	}
	_, err := v.Import(strings.NewReader(b.String()))
	if err == nil || !strings.Contains(err.Error(), "nothing was imported") {
		t.Fatal(err)
	}
}

// The largest import allowed: 50,000 logins, saved and reopened.
func TestLargestImport(t *testing.T) {
	v, p := newVault(t)
	var b strings.Builder
	b.WriteString("url,username,password\n")
	for i := 0; i < maxImportEntries; i++ {
		fmt.Fprintf(&b, "https://s%d.example,u,pw-%d-abcdefg\n", i, i)
	}
	start := time.Now()
	res, err := v.Import(strings.NewReader(b.String()))
	if err != nil || res.Added != maxImportEntries {
		t.Fatal(res, err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	o, err := Open(p, master)
	if err != nil || len(o.Entries()) != maxImportEntries {
		t.Fatal(err)
	}
	t.Logf("50,000 logins: import, save and reopen in %v", time.Since(start).Round(time.Millisecond))
}

// Same-length tampering, so only AES-GCM's authentication can notice: one
// ciphertext character, the nonce, and each authenticated header field.
func TestAuthenticatedTampering(t *testing.T) {
	v, p := newVault(t)
	v.Add(Entry{URL: "https://a.example", Password: "first-1234567"})
	v.Save()
	good, _ := os.ReadFile(p)
	flip := func(field string) []byte {
		i := strings.Index(string(good), `"`+field+`": `)
		if i < 0 {
			t.Fatalf("no %s field", field)
		}
		j := i + len(field) + 4
		for good[j] == '"' || good[j] == ' ' {
			j++
		}
		b := append([]byte(nil), good...)
		if b[j] == 'A' || b[j] == '1' {
			b[j]++
		} else if b[j] >= '0' && b[j] <= '9' {
			b[j] = '1'
		} else {
			b[j] = 'A'
		}
		return b
	}
	for _, f := range []string{"data", "nonce", "generation", "entries", "updated", "inboxPub"} {
		b := flip(f)
		if string(b) == string(good) {
			t.Fatalf("%s: no change made", f)
		}
		os.WriteFile(p, b, 0o600)
		if _, err := Open(p, master); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("%s changed: %v", f, err)
		}
	}
}
