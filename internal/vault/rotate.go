package vault

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"time"
)

// ---- Generating passwords ----

const (
	lower   = "abcdefghijkmnopqrstuvwxyz" // no l: it reads like 1
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"  // no I, O
	digits  = "23456789"                  // no 0, 1
	symbols = "!#$%&*+-=?@^_~"            // ones almost every site accepts
)

// Generate makes a random password of n characters (at least 12) with every
// character class in it, from crypto/rand. Look-alike characters are left
// out, so it can be typed from a phone if it has to be.
func Generate(n int) (string, error) {
	if n < 12 {
		n = 12
	}
	return generate(n, symbols)
}

// GenerateFor makes a password that follows a site's rules (nil: the default).
func GenerateFor(r *Rules, fallback int) (string, error) {
	if r == nil {
		return Generate(fallback)
	}
	n := r.Length
	if n == 0 {
		n = fallback
	}
	if n < 8 || n > 128 {
		return "", errors.New("a password length must be between 8 and 128")
	}
	sym := symbols
	switch {
	case r.NoSymbols:
		sym = ""
	case r.Symbols != "":
		sym = ""
		for _, c := range r.Symbols {
			if c > 32 && c < 127 && !strings.ContainsRune(lower+upper+digits, c) && !strings.ContainsRune(sym, c) {
				sym += string(c)
			}
		}
		if sym == "" {
			return "", errors.New("no usable symbols in the rule")
		}
	}
	return generate(n, sym)
}

func generate(n int, sym string) (string, error) {
	all := lower + upper + digits + sym
	for {
		b := make([]byte, n)
		for i := range b {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
			if err != nil {
				return "", err
			}
			b[i] = all[k.Int64()]
		}
		s := string(b)
		if strings.ContainsAny(s, lower) && strings.ContainsAny(s, upper) && strings.ContainsAny(s, digits) && (sym == "" || strings.ContainsAny(s, sym)) {
			return s, nil
		}
	}
}

// ---- Rotation: one account at a time, never losing a password ----
//
// A rotation is a small transaction kept in the vault itself:
//
//  1. Begin: a new password is generated and SAVED (as Pending) before you
//     see it or the site gets it. If anything stops after this (a crash, a
//     closed window, a lost connection), the new password is in the vault.
//  2. You change it on the site (ABA opens the site's own change page).
//  3. Confirm, when the site said it changed: the new password becomes the
//     login's password; the old one is gone from the vault.
//     Fail, when the site refused: the new one is kept, marked failed (the
//     site may have taken it anyway), and the old one stays current.
//  4. A rotation left pending is shown first next time, with both passwords,
//     so whichever the site has can be found.
//
// ABA doesn't change passwords on websites itself (there's no standard way
// to, and automating sites' forms breaks and trips their security). So a
// confirmed rotation is recorded as confirmed by you, never as verified.

// ErrPending: a rotation is already in progress for this login.
var ErrPending = errors.New("a rotation is already in progress for this login")

// Begin starts (or resumes) a rotation, saving the new password at once.
// A login with a rotation already in progress keeps its pending password:
// the site might already have it, so a second new one would risk losing
// access.
func (v *Vault) Begin(e *Entry, length int) (newPassword string, resumed bool, err error) {
	if e.Pending != nil {
		return e.Pending.Password, true, nil
	}
	pw, err := GenerateFor(e.Rules, length)
	if err != nil {
		return "", false, err
	}
	e.Pending = &Pending{Password: pw, Created: time.Now(), State: StateGenerated}
	v.log(e.ID, e.Site(), "rotation started", "new password generated and saved; not changed on the site yet")
	if err := v.Save(); err != nil {
		e.Pending = nil
		return "", false, err
	}
	return pw, false, nil
}

// Confirm records that the site accepted the new password, as you said.
func (v *Vault) Confirm(e *Entry) error {
	if e.Pending == nil {
		return errors.New("no rotation in progress for this login")
	}
	e.SetPassword(e.Pending.Password, "rotated")
	e.Pending, e.Risk = nil, nil
	v.log(e.ID, e.Site(), "changed (confirmed by you)", "")
	return v.Save()
}

// Submit records that the new password was entered on the site (by you, or
// seen in a change form by the browser extension), not yet confirmed.
func (v *Vault) Submit(e *Entry, by string) error {
	if e.Pending == nil {
		return errors.New("no rotation in progress for this login")
	}
	e.Pending.State = StateSubmitted
	v.log(e.ID, e.Site(), "new password submitted", by)
	return v.Save()
}

// Fail records that the site didn't take the new password. The new password
// is kept (marked failed) in case it did after all; the old one stays the
// login's password.
func (v *Vault) Fail(e *Entry, note string) error {
	if e.Pending == nil {
		return errors.New("no rotation in progress for this login")
	}
	e.Pending.State, e.Pending.Note = StateFailed, note
	v.log(e.ID, e.Site(), "rotation failed", note)
	return v.Save()
}

// Discard drops a pending password: only when you're sure the site still
// has the old one (you just signed in with it).
func (v *Vault) Discard(e *Entry) error {
	if e.Pending == nil {
		return errors.New("no rotation in progress for this login")
	}
	e.Pending = nil
	v.log(e.ID, e.Site(), "rotation discarded", "you confirmed the old password still works")
	return v.Save()
}

// Pending lists logins with a rotation in progress.
func (v *Vault) PendingEntries() []*Entry {
	var out []*Entry
	for _, e := range v.b.Entries {
		if e.Pending != nil {
			out = append(out, e)
		}
	}
	return out
}

// MaxBatch is the most logins one rotation session takes before stopping to
// ask: changing dozens of passwords in one go is how mistakes compound.
const MaxBatch = 10
