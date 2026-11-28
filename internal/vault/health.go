package vault

import (
	"context"
	"crypto/sha256"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
)

// Risk is what a health check found about a login (no secrets).
type Risk struct {
	Pwned   int       `json:"pwned"`            // times in Pwned Passwords; -1 not checked
	Reused  int       `json:"reused"`           // other logins with the same password
	Weak    bool      `json:"weak"`             // creds.Assess rated it weak
	Why     string    `json:"why,omitempty"`    // the first weakness found
	Breach  string    `json:"breach,omitempty"` // a breach of this site after the password was set
	Checked time.Time `json:"checked"`
}

// Any is whether it needs changing.
func (r *Risk) Any() bool {
	return r != nil && (r.Pwned > 0 || r.Reused > 0 || r.Weak || r.Breach != "")
}

// Score orders logins: what to change first. Known breached passwords, then
// breached sites, reused, weak; and within those, what controls other
// accounts (email, password managers) before banks, admin, social, the rest.
func (e *Entry) Score() int {
	s := 0
	if e.Risk != nil {
		if e.Risk.Pwned > 0 {
			s += 1000
		}
		if e.Risk.Breach != "" {
			s += 800
		}
		if e.Risk.Reused > 0 {
			s += 500
		}
		if e.Risk.Weak {
			s += 300
		}
	}
	switch e.Priority {
	case "high":
		s += 250
	case "low":
		s -= 250
	}
	return s + 10*(len(categoryOrder)-categoryRank(e.Category))
}

// BreachedSite is a breach (from `aba breaches`) to match against logins.
type BreachedSite struct {
	Domain string
	Title  string
	Added  time.Time // when it was published
}

// Health checks every login: weak, reused, in Pwned Passwords (unless pw is
// nil: offline), and whether a breach of its site was published after its
// password was set. It records what it finds in each entry and saves.
func (v *Vault) Health(ctx context.Context, pw *creds.Pwned, breaches []BreachedSite) error {
	groups := map[[32]byte]int{}
	for _, e := range v.b.Entries {
		groups[sha256.Sum256([]byte(e.Password))]++
	}
	if pw != nil {
		pw.Cached()
		defer pw.Forget()
	}
	var checkErr error
	now := time.Now()
	for _, e := range v.b.Entries {
		st := creds.Assess([]byte(e.Password))
		r := &Risk{Pwned: -1, Reused: groups[sha256.Sum256([]byte(e.Password))] - 1, Weak: st.Rating == creds.Weak, Checked: now}
		if r.Weak && len(st.Reasons) > 0 {
			r.Why = st.Reasons[0]
		}
		if pw != nil && checkErr == nil {
			n, err := pw.Count(ctx, []byte(e.Password))
			if err != nil {
				checkErr = err
			} else {
				r.Pwned = n
			}
		}
		h := Host(e.URL)
		for _, b := range breaches {
			if h != "" && b.Domain != "" && (h == b.Domain || strings.HasSuffix(h, "."+b.Domain)) && b.Added.After(e.Changed) {
				r.Breach = b.Title
			}
		}
		e.Risk = r
	}
	if err := v.Save(); err != nil {
		return err
	}
	return checkErr
}

// Candidates are the logins worth rotating (at risk, or due on their
// schedule), most urgent first. Unmonitored logins are left out.
func (v *Vault) Candidates() []*Entry {
	var out []*Entry
	now := time.Now()
	for _, e := range v.b.Entries {
		due := v.DueAt(e)
		if e.Pending == nil && !e.Unmonitored && (e.Risk.Any() || (!due.IsZero() && !due.After(now))) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score() > out[j].Score() })
	return out
}

// ---- Categories: what to change first ----

const (
	CatEmail   = "email"
	CatManager = "password manager"
	CatBank    = "money"
	CatAdmin   = "admin"
	CatSocial  = "social"
	CatOther   = "other"
)

var categoryOrder = []string{CatEmail, CatManager, CatBank, CatAdmin, CatSocial, CatOther}

func categoryRank(c string) int {
	for i, x := range categoryOrder {
		if x == c {
			return i
		}
	}
	return len(categoryOrder) - 1
}

var catHosts = map[string][]string{
	CatEmail:   {"google.com", "gmail.com", "outlook.com", "live.com", "hotmail.com", "microsoft.com", "yahoo.com", "proton.me", "protonmail.com", "icloud.com", "apple.com", "zoho.com", "gmx.com", "gmx.net", "aol.com", "fastmail.com", "tutanota.com", "tuta.com"},
	CatManager: {"1password.com", "bitwarden.com", "lastpass.com", "dashlane.com", "keepersecurity.com", "nordpass.com", "roboform.com", "pass.proton.me", "enpass.io"},
	CatBank:    {"paypal.com", "revolut.com", "monzo.com", "starlingbank.com", "wise.com", "barclays.co.uk", "hsbc.co.uk", "lloydsbank.com", "natwest.com", "santander.co.uk", "chase.com", "bankofamerica.com", "wellsfargo.com", "capitalone.com", "americanexpress.com", "coinbase.com", "binance.com", "kraken.com", "stripe.com", "klarna.com"},
	CatAdmin:   {"aws.amazon.com", "console.aws.amazon.com", "portal.azure.com", "cloud.google.com", "github.com", "gitlab.com", "cloudflare.com", "godaddy.com", "namecheap.com", "digitalocean.com"},
	CatSocial:  {"facebook.com", "instagram.com", "x.com", "twitter.com", "tiktok.com", "discord.com", "reddit.com", "snapchat.com", "linkedin.com", "twitch.tv", "steamcommunity.com", "steampowered.com", "roblox.com", "epicgames.com", "threads.net", "bsky.app", "whatsapp.com", "telegram.org"},
}

// Categorise guesses what kind of account a login is, for ordering.
func Categorise(rawURL, title string) string {
	h := Host(rawURL)
	if h == "" {
		h = strings.ToLower(title)
	}
	for _, c := range categoryOrder[:len(categoryOrder)-1] {
		for _, d := range catHosts[c] {
			if h == d || strings.HasSuffix(h, "."+d) {
				return c
			}
		}
	}
	switch {
	case strings.Contains(h, "bank") || strings.Contains(h, "credit") || strings.Contains(h, "pay"):
		return CatBank
	case strings.HasPrefix(h, "192.168.") || strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "admin.") || strings.Contains(h, "router"):
		return CatAdmin
	}
	return CatOther
}

// Host is a URL's host name, lower case, without "www.".
func Host(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// ---- Where to change a password ----

// known are official change-password pages for accounts that control
// others, where the well-known address isn't the way in.
var known = map[string]string{
	"google.com":    "https://myaccount.google.com/signinoptions/password",
	"gmail.com":     "https://myaccount.google.com/signinoptions/password",
	"microsoft.com": "https://account.live.com/password/Change",
	"live.com":      "https://account.live.com/password/Change",
	"outlook.com":   "https://account.live.com/password/Change",
	"hotmail.com":   "https://account.live.com/password/Change",
	"apple.com":     "https://account.apple.com",
	"icloud.com":    "https://account.apple.com",
}

// ChangeURLs are where to change a login's password: the site's own page,
// best first. For most sites that's the W3C "well-known URL for changing
// passwords" (https://site/.well-known/change-password), which sites that
// support it redirect to their change page; the site's home page is the
// fallback. Only https addresses are ever returned.
func ChangeURLs(e *Entry) []string {
	h := Host(e.URL)
	if h == "" || strings.ContainsAny(h, " /\\") {
		return nil
	}
	var out []string
	for d, u := range known {
		if h == d || strings.HasSuffix(h, "."+d) {
			out = append(out, u)
			break
		}
	}
	return append(out, "https://"+h+"/.well-known/change-password", "https://"+h+"/")
}

// Categories are the category names, in priority order.
func Categories() []string { return append([]string(nil), categoryOrder...) }
