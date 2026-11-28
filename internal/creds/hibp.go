package creds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HIBP searches Have I Been Pwned's breaches for an email address. It needs
// the person's own subscription key (HIBP requires one for any search by
// email); the address itself is sent to HIBP, over https, and nowhere else.
type HIBP struct {
	BaseURL string // default https://haveibeenpwned.com/api/v3
	Key     string
	Client  *http.Client
}

// NewHIBP returns a client for the public service with key.
func NewHIBP(key string) *HIBP {
	return &HIBP{BaseURL: "https://haveibeenpwned.com/api/v3", Key: key, Client: &http.Client{Timeout: 20 * time.Second}}
}

// Breach is one breach as HIBP describes it (the fields ABA uses).
type Breach struct {
	Name         string   `json:"Name"`
	Title        string   `json:"Title"`
	Domain       string   `json:"Domain"`
	BreachDate   string   `json:"BreachDate"`
	AddedDate    string   `json:"AddedDate"`
	PwnCount     int64    `json:"PwnCount"`
	DataClasses  []string `json:"DataClasses"`
	IsVerified   bool     `json:"IsVerified"`
	IsFabricated bool     `json:"IsFabricated"`
	IsSensitive  bool     `json:"IsSensitive"`
	IsSpamList   bool     `json:"IsSpamList"`
	IsMalware    bool     `json:"IsMalware"`
	IsStealerLog bool     `json:"IsStealerLog"`
}

// Errors a person can act on.
var (
	ErrBadKey    = errors.New("Have I Been Pwned refused the API key (check it with `aba breaches key`)")
	ErrNoKey     = errors.New("no Have I Been Pwned API key yet: get one at haveibeenpwned.com/API/Key, then `aba breaches key`")
	ErrForbidden = errors.New("Have I Been Pwned refused the request (403): it may need a different User-Agent or plan")
)

// RateLimited is HIBP asking ABA to wait.
type RateLimited struct{ After time.Duration }

func (e RateLimited) Error() string {
	return fmt.Sprintf("Have I Been Pwned asked to wait %s (plan's searches per minute)", e.After)
}

// MaxWait is the longest a rate limit is waited out; a longer one fails the
// check instead of stalling it.
const MaxWait = 2 * time.Minute

// stripURL drops the request URL from a transport error.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Breaches lists the breaches email is in (nil when it's in none).
// Unverified breaches and spam lists are included: they're labelled, not
// hidden.
func (h *HIBP) Breaches(ctx context.Context, email string) ([]Breach, error) {
	if strings.TrimSpace(h.Key) == "" {
		return nil, ErrNoKey
	}
	base := strings.TrimSuffix(h.BaseURL, "/")
	u := base + "/breachedaccount/" + url.PathEscape(strings.TrimSpace(email)) + "?truncateResponse=false&includeUnverified=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("hibp-api-key", h.Key)
	req.Header.Set("User-Agent", UserAgent)
	c := h.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		// The address is in the URL, and Go's error repeats the URL: keep only
		// what went wrong, so no address ends up in a log.
		return nil, fmt.Errorf("Have I Been Pwned: %w", stripURL(err))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		var out []Breach
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
			return nil, fmt.Errorf("Have I Been Pwned: unreadable answer: %w", err)
		}
		return out, nil
	case http.StatusNotFound:
		return nil, nil // in no breach HIBP knows of
	case http.StatusUnauthorized:
		return nil, ErrBadKey
	case http.StatusForbidden:
		return nil, ErrForbidden
	case http.StatusTooManyRequests:
		after := 10 * time.Second
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			after = time.Duration(s) * time.Second
		}
		if after > MaxWait {
			return nil, fmt.Errorf("Have I Been Pwned asked to wait %s, longer than ABA waits: try again later", after)
		}
		return nil, RateLimited{After: after}
	}
	return nil, fmt.Errorf("Have I Been Pwned: HTTP %d", resp.StatusCode)
}
