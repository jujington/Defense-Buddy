package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A check and `aba breaches add/remove` at the same time: neither loses.
func TestMergeCheckedKeepsConcurrentEdits(t *testing.T) {
	now := time.Now()
	checked := &config.BreachMonitor{Emails: []string{"a@example.com", "gone@example.com"}, LastCheck: now,
		Found: map[string][]config.BreachRecord{"a@example.com": {{Name: "Adobe"}}, "gone@example.com": {{Name: "X"}}}}
	fresh := &config.BreachMonitor{Emails: []string{"a@example.com", "new@example.com"}, Found: map[string][]config.BreachRecord{}}
	m := mergeChecked(fresh, checked)
	if len(m.Found["a@example.com"]) != 1 || m.Found["gone@example.com"] != nil || !m.LastCheck.Equal(now) {
		t.Fatalf("merged: %+v", m)
	}
	if _, ok := m.Found["new@example.com"]; ok {
		t.Fatal("an address added meanwhile was marked as checked")
	}
}
