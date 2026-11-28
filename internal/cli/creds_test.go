package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

func TestRenderAuditShowsNoPassword(t *testing.T) {
	csv := "name,url,username,password\nx,https://a.example,me,Summer2024!\ny,https://b.example,me,Summer2024!\n"
	rep, err := creds.Audit(context.Background(), strings.NewReader(csv), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := renderAudit(rep)
	if strings.Contains(out, "Summer2024") {
		t.Fatalf("a password is on screen:\n%s", out)
	}
	for _, w := range []string{"2 saved logins", "not checked against Pwned Passwords", "a.example", "same password on 1 other login"} {
		if !strings.Contains(out, w) {
			t.Errorf("audit output missing %q:\n%s", w, out)
		}
	}
}

func TestRenderBreaches(t *testing.T) {
	m := &config.BreachMonitor{APIKey: "k", Emails: []string{"a@example.com", "b@example.com", "c@example.com"}, LastCheck: time.Now(),
		Found: map[string][]config.BreachRecord{
			"a@example.com": {creds.Record(creds.Breach{Name: "Adobe", Title: "Adobe", Domain: "adobe.com", BreachDate: "2013-10-04", AddedDate: "2013-12-04T00:00:00Z", DataClasses: []string{"Email addresses", "Passwords"}, IsVerified: true}, time.Now())},
			"b@example.com": {},
		}}
	out := renderBreaches(m)
	for _, w := range []string{"3 addresses", "checked daily", "NEW", "Adobe", "happened 2013-10-04", "published 2013-12-04", "passwords", "verified", "Change your password on adobe.com", "in no breach Have I Been Pwned knows of", "not checked yet"} {
		if !strings.Contains(out, w) {
			t.Errorf("breaches output missing %q:\n%s", w, out)
		}
	}
	if !strings.Contains(renderBreaches(&config.BreachMonitor{}), "aba breaches add") {
		t.Error("empty watch has no way to start")
	}
}

func TestDashboardCredsLine(t *testing.T) {
	if l := ui.CredsLine(nil); !strings.Contains(l, "aba breaches add") {
		t.Errorf("unset: %s", l)
	}
	st := config.NewState()
	st.Creds = &config.CredStatus{On: true, Monitored: 2, Breaches: 3, New: 1, LastCheck: time.Now()}
	if l := ui.CredsLine(st); !strings.Contains(l, "watching 2 addresses") || !strings.Contains(l, "1 new breach") || !strings.Contains(l, "aba breaches") {
		t.Errorf("set: %s", l)
	}
	st.Creds = &config.CredStatus{On: true, Monitored: 1, Failing: true}
	if l := ui.CredsLine(st); !strings.Contains(l, "last check failed") {
		t.Errorf("failing: %s", l)
	}
}
