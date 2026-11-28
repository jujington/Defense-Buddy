package creds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// fakePwned serves ranges like the real service and records what it was asked.
func fakePwned(t *testing.T, known map[string]int) (*Pwned, *[]string) {
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path+" padding="+r.Header.Get("Add-Padding"))
		mu.Unlock()
		prefix := strings.TrimPrefix(r.URL.Path, "/range/")
		for pw, n := range known {
			h := Hash([]byte(pw))
			if h[:5] == prefix {
				fmt.Fprintf(w, "%s:%d\r\n", h[5:], n)
			}
		}
		fmt.Fprintf(w, "%s:0\r\n", strings.Repeat("F", 35)) // padding
	}))
	t.Cleanup(srv.Close)
	return &Pwned{BaseURL: srv.URL, Client: srv.Client()}, &asked
}

func TestPwnedSendsOnlyThePrefix(t *testing.T) {
	p, asked := fakePwned(t, map[string]int{"password123": 2254650})
	n, err := p.Count(context.Background(), []byte("password123"))
	if err != nil || n != 2254650 {
		t.Fatalf("Count = %d, %v", n, err)
	}
	h := Hash([]byte("password123"))
	if len(*asked) != 1 || (*asked)[0] != "/range/"+h[:5]+" padding=true" {
		t.Fatalf("asked %q, want only the 5-character prefix with padding", *asked)
	}
	if strings.Contains(strings.Join(*asked, ""), h[5:]) || strings.Contains(strings.Join(*asked, ""), "password123") {
		t.Fatal("more than the prefix left the PC")
	}
	if n, _ := p.Count(context.Background(), []byte("correct horse battery staple ζ")); n != 0 {
		t.Fatalf("unknown password counted %d (padding entries must not count)", n)
	}
}

func TestStrength(t *testing.T) {
	for pw, want := range map[string]string{
		"password":                     Weak,
		"P@ssw0rd!":                    Weak,
		"Summer2024!":                  Weak,
		"qwerty1234":                   Weak,
		"aaaaaaaaaaaa":                 Weak,
		"12345678901234":               Weak,
		"Tr0ub4dor&3":                  Fair,
		"correct horse battery staple": Strong,
		"vX7#qL2!mZ9@wR4$":             Strong,
	} {
		if got := Assess([]byte(pw)); got.Rating != want {
			t.Errorf("Assess(%q) = %s %v (%v bits), want %s", pw, got.Rating, got.Reasons, got.Bits, want)
		}
	}
}

const chromeCSV = "name,url,username,password,note\n" +
	"github.com,https://github.com/login,alex,Summer2024!,\n" +
	"accounts.google.com,https://accounts.google.com/signin,alex@example.com,Summer2024!,\n" +
	"bank,https://www.mybank.example/login,alex99,vX7#qL2!mZ9@wR4$,\n" +
	"passkey-only,https://passkeys.example,alex,,\n" +
	"forum,https://forum.example,alex,password123,\n"

func TestAuditChromeExport(t *testing.T) {
	p, asked := fakePwned(t, map[string]int{"password123": 2254650})
	rep, err := Audit(context.Background(), strings.NewReader(chromeCSV), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Entries) != 4 || rep.Skipped != 1 || !rep.Checked {
		t.Fatalf("report: %+v", rep)
	}
	if e := rep.Entries[0]; e.Site != "forum.example" || e.Pwned != 2254650 {
		t.Fatalf("a known-breached password must come first: %+v", e)
	}
	pwned, reused, weak := rep.Counts()
	if pwned != 1 || reused != 2 || weak != 3 {
		t.Fatalf("counts pwned %d reused %d weak %d", pwned, reused, weak)
	}
	out, _ := json.Marshal(rep)
	for _, secret := range []string{"Summer2024!", "password123", "vX7#qL2"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("the report holds a password: %s", out)
		}
	}
	if strings.Contains(strings.Join(*asked, ""), "Summer") {
		t.Fatal("a password was sent")
	}
	if len(*asked) != 3 {
		t.Fatalf("each distinct prefix should be fetched once: %q", *asked)
	}
}

func TestAuditFirefoxExportOffline(t *testing.T) {
	csv := "\ufeff\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n" +
		"\"https://www.example.com\",\"me\",\"hunter2\",,\"https://www.example.com\",\"{1}\",\"1\",\"1\",\"1\"\n"
	rep, err := Audit(context.Background(), strings.NewReader(csv), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Entries) != 1 || rep.Entries[0].Site != "example.com" || rep.Entries[0].Pwned != -1 || rep.Checked {
		t.Fatalf("offline Firefox audit: %+v", rep)
	}
	if _, err := Audit(context.Background(), strings.NewReader("a,b\n1,2\n"), nil); err == nil {
		t.Fatal("a CSV without a password column was accepted")
	}
}

func TestShred(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwords.csv")
	os.WriteFile(p, []byte(chromeCSV), 0o600)
	if err := Shred(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("export still there")
	}
}

type fakeHIBP struct {
	data  map[string][]Breach
	calls int
	limit int // answer 429 this many times first
	err   error
}

func (f *fakeHIBP) Breaches(_ context.Context, email string) ([]Breach, error) {
	f.calls++
	if f.limit > 0 {
		f.limit--
		return nil, RateLimited{After: 2 * time.Second}
	}
	if f.err != nil {
		return nil, f.err
	}
	return f.data[strings.ToLower(email)], nil
}

func TestCheckReportsOnlyNewBreaches(t *testing.T) {
	adobe := Breach{Name: "Adobe", Title: "Adobe", Domain: "adobe.com", BreachDate: "2013-10-04", DataClasses: []string{"Email addresses", "Password hints", "Passwords"}, IsVerified: true}
	f := &fakeHIBP{data: map[string][]Breach{"a@example.com": {adobe}}}
	m := &config.BreachMonitor{APIKey: "k"}
	if ok, _ := Add(m, "A@example.com"); !ok {
		t.Fatal("add")
	}
	if ok, _ := Add(m, "a@EXAMPLE.com"); ok {
		t.Fatal("the same address added twice")
	}
	Add(m, "b@example.com")
	slept := time.Duration(0)
	o := CheckOptions{Gap: time.Second, Sleep: func(_ context.Context, d time.Duration) error { slept += d; return nil }}

	// First check: what's there is recorded, not announced.
	news, err := Check(context.Background(), f, m, o)
	if err != nil || len(news) != 0 || len(m.Found["a@example.com"]) != 1 || !m.Found["a@example.com"][0].New {
		t.Fatalf("first check: news %v err %v found %+v", news, err, m.Found)
	}
	if slept != time.Second {
		t.Fatalf("pause between addresses: %v", slept)
	}
	// A new breach appears for an address already checked: announced once.
	f.data["a@example.com"] = append(f.data["a@example.com"], Breach{Name: "Canva", Domain: "canva.com", DataClasses: []string{"Passwords"}, IsVerified: true})
	f.data["b@example.com"] = []Breach{{Name: "Spam", IsSpamList: true}}
	news, _ = Check(context.Background(), f, m, o)
	if len(news) != 2 || news[0].Record.Name != "Canva" || news[1].Record.Name != "Spam" {
		t.Fatalf("second check: %+v", news)
	}
	if news, _ = Check(context.Background(), f, m, o); len(news) != 0 {
		t.Fatalf("the same breach announced twice: %+v", news)
	}
	cs := m.Counts()
	if !cs.On || cs.Monitored != 2 || cs.Breaches != 3 || cs.New != 3 {
		t.Fatalf("counts %+v", cs)
	}
	MarkRead(m)
	if m.Counts().New != 0 {
		t.Fatal("MarkRead left new marks")
	}
	if !Remove(m, "A@EXAMPLE.COM") || m.Found["a@example.com"] != nil || len(m.Emails) != 1 {
		t.Fatalf("remove: %+v", m)
	}
}

func TestCheckWaitsWhenRateLimitedAndStopsOnABadKey(t *testing.T) {
	f := &fakeHIBP{limit: 1, data: map[string][]Breach{}}
	m := &config.BreachMonitor{APIKey: "k", Emails: []string{"a@example.com"}}
	var waited time.Duration
	_, err := Check(context.Background(), f, m, CheckOptions{Sleep: func(_ context.Context, d time.Duration) error { waited += d; return nil }})
	if err != nil || waited != 2*time.Second || f.calls != 2 {
		t.Fatalf("rate limit: err %v waited %v calls %d", err, waited, f.calls)
	}
	f = &fakeHIBP{err: ErrBadKey}
	m.Emails = []string{"a@example.com", "b@example.com"}
	if _, err := Check(context.Background(), f, m, CheckOptions{}); !errors.Is(err, ErrBadKey) || f.calls != 1 || m.LastError == "" {
		t.Fatalf("bad key: err %v calls %d lastError %q", err, f.calls, m.LastError)
	}
}

func TestHIBPClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("User-Agent") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "nobody"):
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, "busy"):
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			if r.URL.Query().Get("truncateResponse") != "false" {
				t.Errorf("full breach details not asked for: %s", r.URL)
			}
			w.Write([]byte(`[{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","DataClasses":["Passwords"],"IsVerified":true}]`))
		}
	}))
	defer srv.Close()
	h := &HIBP{BaseURL: srv.URL, Key: "good", Client: srv.Client()}
	ctx := context.Background()
	if b, err := h.Breaches(ctx, "someone+tag@example.com"); err != nil || len(b) != 1 || b[0].Domain != "adobe.com" {
		t.Fatalf("200: %+v %v", b, err)
	}
	if b, err := h.Breaches(ctx, "nobody@example.com"); err != nil || b != nil {
		t.Fatalf("404: %+v %v", b, err)
	}
	var rl RateLimited
	if _, err := h.Breaches(ctx, "busy@example.com"); !errors.As(err, &rl) || rl.After != 3*time.Second {
		t.Fatalf("429: %v", err)
	}
	h.Key = "bad"
	if _, err := h.Breaches(ctx, "x@example.com"); !errors.Is(err, ErrBadKey) {
		t.Fatalf("401: %v", err)
	}
	h.Key = ""
	if _, err := h.Breaches(ctx, "x@example.com"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
}

func TestAdvice(t *testing.T) {
	r := Record(Breach{Name: "Adobe", Domain: "adobe.com", DataClasses: []string{"Passwords"}, IsVerified: true}, time.Now())
	if a := strings.Join(Advice(r), " "); !strings.Contains(a, "Change your password on adobe.com") {
		t.Fatalf("advice: %s", a)
	}
	r = Record(Breach{Name: "Logs", IsStealerLog: true, IsVerified: false}, time.Now())
	if a := strings.Join(Advice(r), " "); !strings.Contains(a, "stealer log") || !strings.Contains(a, "hasn't verified") {
		t.Fatalf("advice: %s", a)
	}
}

// A failed connection must not put the address in an error (it's logged).
func TestErrorsNeverHoldTheAddress(t *testing.T) {
	h := &HIBP{BaseURL: "http://127.0.0.1:1", Key: "k", Client: &http.Client{Timeout: time.Second}}
	_, err := h.Breaches(context.Background(), "private.person@example.com")
	if err == nil || strings.Contains(err.Error(), "private.person") || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("error: %v", err)
	}
}

func TestHugeRetryAfterFailsInsteadOfStalling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "99999999")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	h := &HIBP{BaseURL: srv.URL, Key: "k", Client: srv.Client()}
	_, err := h.Breaches(context.Background(), "a@example.com")
	var rl RateLimited
	if err == nil || errors.As(err, &rl) {
		t.Fatalf("want a plain error, got %v", err)
	}
}

func TestAddressLimit(t *testing.T) {
	m := &config.BreachMonitor{}
	for i := 0; i < MaxEmails; i++ {
		if _, err := Add(m, fmt.Sprintf("a%d@example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Add(m, "one-more@example.com"); err == nil {
		t.Fatal("no limit")
	}
}
