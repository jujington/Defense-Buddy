package creds

import (
	"context"
	"os"
	"testing"
	"time"
)

// Live tests against the real services: run with ABA_LIVE=1. They use HIBP's
// public test key and test accounts, and a password that's in every list.

func live(t *testing.T) {
	if os.Getenv("ABA_LIVE") == "" {
		t.Skip("set ABA_LIVE=1 to test against the real services")
	}
}

func TestLivePwnedPasswords(t *testing.T) {
	live(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if n, err := NewPwned().Count(ctx, []byte("password123")); err != nil || n < 1000 {
		t.Fatalf("password123: %d %v", n, err)
	}
}

func TestLiveHIBPTestAccounts(t *testing.T) {
	live(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	h := NewHIBP("00000000000000000000000000000000")
	check := func(email string, ok func([]Breach) bool) {
		b, err := h.Breaches(ctx, email)
		if err != nil || !ok(b) {
			t.Errorf("%s: %+v %v", email, b, err)
		}
		time.Sleep(2 * time.Second)
	}
	check("account-exists@hibp-integration-tests.com", func(b []Breach) bool { return len(b) > 0 && len(b[0].DataClasses) > 0 })
	check("spam-list-only@hibp-integration-tests.com", func(b []Breach) bool { return len(b) > 0 && b[0].IsSpamList })
	check("stealer-log@hibp-integration-tests.com", func(b []Breach) bool { return len(b) > 0 && b[0].IsStealerLog })
}
