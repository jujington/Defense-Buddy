package service

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
)

// breachLoop checks the watched email addresses with Have I Been Pwned a
// while after start, then about once a day. It only does anything when the
// person set up `aba breaches` (an API key and at least one address).
func (s *server) breachLoop(ctx context.Context) {
	wait := 20*time.Minute + rand.N(40*time.Minute)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.safe("breach check", func() { s.checkBreaches(ctx) })
		wait = 24*time.Hour + rand.N(3*time.Hour)
	}
}

func (s *server) checkBreaches(ctx context.Context) {
	sec, err := config.LoadSecrets()
	if err != nil || sec.Breaches == nil {
		return
	}
	m := sec.Breaches
	if m.Paused || m.APIKey == "" || len(m.Emails) == 0 {
		return
	}
	// Not more than once a day, however often the service restarts.
	if !m.LastCheck.IsZero() && time.Since(m.LastCheck) < 20*time.Hour {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	news, cerr := creds.Check(cctx, creds.NewHIBP(m.APIKey), m, creds.CheckOptions{Gap: 7 * time.Second})
	cancel()

	// Save on top of what's there now: `aba breaches add/remove` may have run
	// meanwhile. Addresses removed since are dropped; new ones are kept.
	fresh, err := config.LoadSecrets()
	if err != nil {
		s.log.Printf("breach check: %v", err)
		return
	}
	if fresh.Breaches == nil {
		return // switched off meanwhile
	}
	merged := mergeChecked(fresh.Breaches, m)
	if err := config.SaveSecrets(fresh); err != nil {
		s.log.Printf("breach check: saving: %v", err)
		return
	}
	cs := merged.Counts()
	config.UpdateState(func(st *config.State) error { st.Creds = &cs; return nil })
	s.publish()
	if cerr != nil {
		s.log.Printf("breach check: %v", cerr)
	}
	s.log.Printf("breach check: %d addresses, %d new breaches", len(merged.Emails), len(news))
	if len(news) > 0 {
		s.notifyBreaches(news)
	}
}

// mergeChecked copies what a check found into fresh, for the addresses
// fresh still watches.
func mergeChecked(fresh, checked *config.BreachMonitor) *config.BreachMonitor {
	if fresh.Found == nil {
		fresh.Found = map[string][]config.BreachRecord{}
	}
	for _, e := range fresh.Emails {
		k := strings.ToLower(strings.TrimSpace(e))
		if list, ok := checked.Found[k]; ok {
			fresh.Found[k] = list
		}
	}
	fresh.LastCheck, fresh.LastError = checked.LastCheck, checked.LastError
	return fresh
}

// notifyBreaches tells the phone (if set up) about new breaches. It never
// names the address: a public ntfy topic can be read by anyone who knows it.
func (s *server) notifyBreaches(news []creds.Found) {
	s.mu.Lock()
	sec, dial := s.secrets, s.dial
	s.mu.Unlock()
	if sec == nil || !sec.Phone.Enabled() {
		return
	}
	var names []string
	pw := false
	for _, n := range news {
		names = append(names, n.Record.Title)
		if p, _ := creds.Exposed(n.Record); p {
			pw = true
		}
	}
	body := fmt.Sprintf("An email address you watch appears in a newly reported data breach: %s.", strings.Join(names, ", "))
	if pw {
		body += " Passwords were exposed: change them."
	}
	body += " Details: aba breaches"
	msg := notify.Message{Title: "New data breach", Body: body, Priority: 4}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := notify.NewSender(sec.Phone, dial).Send(ctx, msg); err != nil {
			s.log.Printf("breach notification: %v", err)
		}
	}()
}
