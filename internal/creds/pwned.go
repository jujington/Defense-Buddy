// Package creds is ABA's credential security: whether a password is known
// to criminals (Have I Been Pwned's Pwned Passwords, with k-anonymity), how
// weak or reused passwords are in an export you made yourself, and whether
// email addresses you chose appear in known data breaches (HIBP's breach
// search, with your own API key).
//
// What it never does: read or decrypt a browser's saved passwords (that's
// what an infostealer does), send a password or its full hash anywhere,
// store or log a password. The person's own export is read once, in memory.
package creds

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// UserAgent is what ABA sends to these services (HIBP requires one).
var UserAgent = "A-Better-Antivirus"

// Pwned checks passwords against Pwned Passwords by range (k-anonymity):
// only the first 5 of the 40 hex characters of the password's SHA-1 leave
// this PC, and the service answers with every hash it knows in that range
// (padded with fake ones, so even the answer's size says nothing). The match
// happens here.
type Pwned struct {
	BaseURL string // default https://api.pwnedpasswords.com
	Client  *http.Client
	cache   map[string]map[string]int // prefix -> suffix -> count, for one audit
}

// NewPwned returns a client for the public service.
func NewPwned() *Pwned {
	return &Pwned{BaseURL: "https://api.pwnedpasswords.com", Client: &http.Client{Timeout: 20 * time.Second}}
}

// Hash is a password's SHA-1, as the service lists them (upper-case hex).
func Hash(password []byte) string {
	h := sha1.Sum(password)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// Count is how many times password appears in breaches Pwned Passwords
// knows of (0: not in it, which doesn't make it a good password).
func (p *Pwned) Count(ctx context.Context, password []byte) (int, error) {
	return p.CountHash(ctx, Hash(password))
}

// CountHash is Count for a hash already made (upper-case hex SHA-1).
func (p *Pwned) CountHash(ctx context.Context, hash string) (int, error) {
	if len(hash) != 40 {
		return 0, errors.New("not a SHA-1 hash")
	}
	prefix, suffix := hash[:5], hash[5:]
	if m, ok := p.cache[prefix]; ok {
		return m[suffix], nil
	}
	m, err := p.fetch(ctx, prefix)
	if err != nil {
		return 0, err
	}
	if p.cache != nil {
		p.cache[prefix] = m
	}
	return m[suffix], nil
}

// Cached keeps each range it fetches, so an audit of many passwords asks
// for each prefix once. Forget drops them.
func (p *Pwned) Cached() *Pwned { p.cache = map[string]map[string]int{}; return p }

// Forget drops what Cached kept.
func (p *Pwned) Forget() { p.cache = nil }

func (p *Pwned) fetch(ctx context.Context, prefix string) (map[string]int, error) {
	base := strings.TrimSuffix(p.BaseURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/range/"+prefix, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Add-Padding", "true")
	c := p.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Pwned Passwords: %w", stripURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Pwned Passwords: HTTP %d", resp.StatusCode)
	}
	m := map[string]int{}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 4<<20))
	for sc.Scan() {
		suf, n, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || len(suf) != 35 {
			continue
		}
		c, err := strconv.Atoi(n)
		if err != nil || c == 0 {
			continue // padding entries have a count of 0
		}
		m[strings.ToUpper(suf)] = c
	}
	return m, sc.Err()
}

// Wipe overwrites a password held in memory once it's no longer needed.
// (Go may have copied it while it was in use; this is a best effort, which is
// why passwords are kept in byte slices, not strings, wherever ABA can.)
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
