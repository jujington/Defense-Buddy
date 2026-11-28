package vault

import (
	"strings"
	"testing"
	"time"
)

func TestDuplicates(t *testing.T) {
	v, _ := newVault(t)
	v.Add(Entry{URL: "https://accounts.google.com", Username: "Me@x.com", Password: "pw-aaaaaaaa1"})
	v.Add(Entry{URL: "https://mail.google.com", Username: "me@x.com", Password: "pw-aaaaaaaa1"})
	v.Add(Entry{URL: "https://google.com", Username: "other@x.com", Password: "pw-aaaaaaaa1"})
	v.Add(Entry{URL: "https://shop.example.co.uk", Username: "me", Password: "pw-bbbbbbbb1"})
	v.Add(Entry{URL: "https://www.example.co.uk", Username: "me", Password: "pw-cccccccc1"})
	v.Add(Entry{URL: "https://other.co.uk", Username: "me", Password: "pw-dddddddd1"})
	ds := v.Duplicates()
	if len(ds) != 2 || len(ds[0].Entries) != 2 || !strings.Contains(ds[0].Why, "same password") || strings.Contains(ds[1].Why, "same password") {
		for _, d := range ds {
			t.Log(d.Why, len(d.Entries))
		}
		t.Fatal("duplicates")
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{"mail.google.com": "google.com", "google.com": "google.com", "a.b.example.co.uk": "example.co.uk", "localhost": "localhost", "127.0.0.1": "127.0.0.1", "[::1]": "[::1]"} {
		if got := Registrable(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestGenerateFor(t *testing.T) {
	pw, err := GenerateFor(&Rules{Length: 16, NoSymbols: true}, 20)
	if err != nil || len(pw) != 16 || strings.ContainsAny(pw, symbols) {
		t.Fatal(pw, err)
	}
	pw, err = GenerateFor(&Rules{Symbols: "!_"}, 24)
	if err != nil || len(pw) != 24 || !strings.ContainsAny(pw, "!_") || strings.ContainsAny(pw, strings.NewReplacer("!", "", "_", "").Replace(symbols)) {
		t.Fatal(pw, err)
	}
	for _, r := range []Rules{{Length: 7}, {Length: 129}, {Symbols: "abc"}} {
		if _, err := GenerateFor(&r, 20); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	e := &Entry{URL: "https://a.example", Password: "old-password-1", Rules: &Rules{Length: 10, NoSymbols: true}}
	v, _ := newVault(t)
	v.Add(*e)
	got, _ := v.Get(v.Entries()[0].ID)
	newPW, _, _ := v.Begin(got, 20)
	if len(newPW) != 10 || strings.ContainsAny(newPW, symbols) {
		t.Fatal("rotation ignored the site's rules:", newPW)
	}
}

func TestSchedulesAndPriority(t *testing.T) {
	v, _ := newVault(t)
	old := time.Now().AddDate(0, 0, -100)
	a, _ := v.Add(Entry{URL: "https://a.example", Password: "pw-aaaaaaaa1"})
	b, _ := v.Add(Entry{URL: "https://b.example", Password: "pw-bbbbbbbb1", RotateDays: 30})
	c, _ := v.Add(Entry{URL: "https://c.example", Password: "pw-cccccccc1", RotateDays: 30, Unmonitored: true})
	a.Changed, b.Changed, c.Changed = old, old, old
	if len(v.Due(time.Now())) != 1 || v.Due(time.Now())[0] != b {
		t.Fatal("per-login schedule")
	}
	v.SetSettings(Settings{RotateDays: 90})
	if len(v.Due(time.Now())) != 2 {
		t.Fatal("vault default schedule")
	}
	if cs := v.Candidates(); len(cs) != 2 {
		t.Fatal("due logins aren't rotation candidates")
	}
	v.Save()
	if s := v.sum; s.DueNext.IsZero() || s.DueNext.After(time.Now()) {
		t.Fatal("next due date not in the summary:", s.DueNext)
	}
	// Priority moves a login up or down the rotation order.
	a.Risk, b.Risk = &Risk{Weak: true}, &Risk{Weak: true}
	a.Priority = "high"
	if v.Candidates()[0] != a {
		t.Fatal("high priority not first")
	}
	a.Priority = "low"
	if v.Candidates()[0] != b {
		t.Fatal("low priority not last")
	}
}

func TestRotationStates(t *testing.T) {
	v, _ := newVault(t)
	e, _ := v.Add(Entry{URL: "https://a.example", Password: "pw-aaaaaaaa1"})
	if err := v.Submit(e, "you"); err == nil {
		t.Fatal("submitted with nothing pending")
	}
	newPW, _, _ := v.Begin(e, 20)
	if e.Pending.State != StateGenerated {
		t.Fatal(e.Pending.State)
	}
	v.Submit(e, "you")
	if e.Pending.State != StateSubmitted || e.Password == newPW {
		t.Fatal("submitted must not be changed")
	}
	v.Confirm(e)
	if e.Pending != nil || e.Password != newPW {
		t.Fatal("confirm")
	}
	h := v.HistoryOf(e.ID)
	var acts []string
	for _, x := range h {
		acts = append(acts, x.Action)
	}
	all := strings.Join(acts, "|")
	if !strings.Contains(all, "submitted") || !strings.Contains(all, "confirmed by you") || strings.Contains(all, "verified") {
		t.Fatal("history:", all)
	}
}
