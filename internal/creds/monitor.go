package creds

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Found is a breach found for an address for the first time.
type Found struct {
	Email  string
	Record config.BreachRecord
}

// Searcher is what Check asks: HIBP, or a fake in tests.
type Searcher interface {
	Breaches(ctx context.Context, email string) ([]Breach, error)
}

// CheckOptions tunes a check.
type CheckOptions struct {
	// Gap is the pause between two addresses (HIBP's plans allow a set number
	// of searches per minute). Sleep waits; tests make it instant.
	Gap   time.Duration
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time
}

func (o CheckOptions) sleep(ctx context.Context, d time.Duration) error {
	if o.Sleep != nil {
		return o.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Check searches every address in m and records what's new in m. It returns
// the breaches found for the first time. The very first check of an address
// records what it finds as known, not as news: an address that's been in ten
// breaches for years gets one summary, not ten alerts. Its records are still
// marked New, so `aba breaches` shows them as unread.
func Check(ctx context.Context, s Searcher, m *config.BreachMonitor, o CheckOptions) (news []Found, err error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if m.Found == nil {
		m.Found = map[string][]config.BreachRecord{}
	}
	var lastErr error
	for i, email := range m.Emails {
		if i > 0 && o.Gap > 0 {
			if err := o.sleep(ctx, o.Gap); err != nil {
				return news, err
			}
		}
		list, err := s.Breaches(ctx, email)
		var rl RateLimited
		if errors.As(err, &rl) {
			if err := o.sleep(ctx, rl.After); err != nil {
				return news, err
			}
			list, err = s.Breaches(ctx, email)
		}
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrBadKey) || errors.Is(err, ErrNoKey) {
				break // the same for every address
			}
			continue
		}
		_, known := m.Found[key(email)]
		seen := map[string]bool{}
		for _, r := range m.Found[key(email)] {
			seen[r.Name] = true
		}
		for _, b := range list {
			if seen[b.Name] {
				continue
			}
			rec := Record(b, now())
			m.Found[key(email)] = append(m.Found[key(email)], rec)
			if known {
				news = append(news, Found{Email: email, Record: rec})
			}
		}
		if !known && m.Found[key(email)] == nil {
			m.Found[key(email)] = []config.BreachRecord{} // checked: in none so far
		}
	}
	m.LastCheck = now()
	m.LastError = ""
	if lastErr != nil {
		m.LastError = lastErr.Error()
	}
	return news, lastErr
}

// Record turns HIBP's description into what ABA keeps.
func Record(b Breach, seen time.Time) config.BreachRecord {
	return config.BreachRecord{
		Name: b.Name, Title: b.Title, Domain: b.Domain, BreachDate: b.BreachDate, AddedDate: b.AddedDate,
		PwnCount: b.PwnCount, DataClasses: b.DataClasses, Verified: b.IsVerified, Fabricated: b.IsFabricated,
		Sensitive: b.IsSensitive, SpamList: b.IsSpamList, StealerLog: b.IsStealerLog, FirstSeen: seen, New: true,
	}
}

// MaxEmails bounds the watch (each address is one search a day).
const MaxEmails = 50

// Add adds an address to watch; it returns false if it was there already.
func Add(m *config.BreachMonitor, email string) (bool, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(email))
	if err != nil || strings.ContainsAny(a.Address, " <>") {
		return false, errors.New("not an email address: " + email)
	}
	for _, e := range m.Emails {
		if key(e) == key(a.Address) {
			return false, nil
		}
	}
	if len(m.Emails) >= MaxEmails {
		return false, fmt.Errorf("ABA watches at most %d addresses", MaxEmails)
	}
	m.Emails = append(m.Emails, a.Address)
	return true, nil
}

// Remove stops watching an address and forgets what was found for it.
func Remove(m *config.BreachMonitor, email string) bool {
	for i, e := range m.Emails {
		if key(e) == key(email) {
			m.Emails = append(m.Emails[:i], m.Emails[i+1:]...)
			delete(m.Found, key(e))
			return true
		}
	}
	return false
}

// MarkRead clears the New marks once the person has seen them.
func MarkRead(m *config.BreachMonitor) {
	for k, list := range m.Found {
		for i := range list {
			list[i].New = false
		}
		m.Found[k] = list
	}
}

func key(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Records returns an address's breaches, newest breach first.
func Records(m *config.BreachMonitor, email string) []config.BreachRecord {
	list := append([]config.BreachRecord(nil), m.Found[key(email)]...)
	sort.SliceStable(list, func(i, j int) bool { return list[i].BreachDate > list[j].BreachDate })
	return list
}

// Exposed says what a breach exposed that matters most, in words.
func Exposed(r config.BreachRecord) (passwords bool, words string) {
	var keep []string
	for _, d := range r.DataClasses {
		if strings.Contains(strings.ToLower(d), "password") {
			passwords = true
		}
		keep = append(keep, strings.ToLower(d))
	}
	return passwords, strings.Join(keep, ", ")
}

// Advice is what to do about one breach.
func Advice(r config.BreachRecord) []string {
	pw, _ := Exposed(r)
	var out []string
	switch {
	case r.StealerLog:
		out = append(out, "This came from malware on a device (a stealer log), not a website's breach: your logins on that device were taken. Change the passwords of the sites listed for you and sign out everywhere.")
	case pw:
		out = append(out, "Change your password on "+name(r)+", and anywhere else you used the same one.")
	}
	if r.SpamList {
		out = append(out, "A spam list: expect more spam and phishing to this address. Nothing to change.")
	}
	out = append(out, "Turn on two-factor sign-in on "+name(r)+" if you still use it.")
	if r.Sensitive {
		out = append(out, "HIBP marks this breach sensitive: it only shows it to the address's owner.")
	}
	if !r.Verified {
		out = append(out, "HIBP hasn't verified this breach: the data may not be genuine.")
	}
	return out
}

func name(r config.BreachRecord) string {
	if r.Domain != "" {
		return r.Domain
	}
	if r.Title != "" {
		return r.Title
	}
	return r.Name
}
