package companion

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

var master = []byte("correct horse battery staple")

func TestMain(m *testing.M) {
	vault.DefaultKDF.MemoryKiB, vault.DefaultKDF.Time = 1024, 1
	vault.MinMemoryKiB, vault.MinTime = 1024, 1
	os.Setenv("XDG_CACHE_HOME", os.TempDir()+"/aba-companion-test-cache")
	os.Exit(m.Run())
}

func setup(t *testing.T) (*Host, *vault.Vault) {
	dir := t.TempDir()
	vp := filepath.Join(dir, "vault.aba")
	v, err := vault.Create(vp, master)
	if err != nil {
		t.Fatal(err)
	}
	st := &Store{Path: filepath.Join(dir, "companion.json")}
	st.Update(func(s *State) error { s.Allowed = []string{ChromiumID, FirefoxID}; return nil })
	return &Host{Caller: ChromiumID, Store: st, VaultPath: vp}, v
}

// talk sends messages the way the browser does and returns the replies.
func talk(t *testing.T, h *Host, msgs ...any) []Reply {
	var in bytes.Buffer
	for _, m := range msgs {
		if err := WriteMsg(&in, m); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	h.Serve(&in, &out)
	var reps []Reply
	for out.Len() > 0 {
		b, err := ReadMsg(&out)
		if err != nil {
			t.Fatal(err)
		}
		var r Reply
		json.Unmarshal(b, &r)
		reps = append(reps, r)
	}
	return reps
}

func pairOK(t *testing.T, h *Host) []byte {
	code, err := h.Store.NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	r := talk(t, h, request{Type: "pair", Code: strings.ToLower(code)})[0]
	if !r.OK || len(r.Key) != 64 {
		t.Fatalf("pairing: %+v", r)
	}
	k := make([]byte, 32)
	for i := range k {
		var x byte
		for _, c := range r.Key[2*i : 2*i+2] {
			x = x<<4 | byte(strings.IndexRune("0123456789abcdef", c))
		}
		k[i] = x
	}
	return k
}

func offerMsg(key []byte, id string, ts time.Time, body string) request {
	return request{Type: "offer", ID: id, TS: ts.UnixMilli(), Body: body, MAC: MAC(key, id, ts.UnixMilli(), body)}
}

const body = `{"kind":"new","url":"https://shop.example/signup","username":"me@example.com","password":"Xq7-very-new-pass","browser":"chrome"}`

func TestCaller(t *testing.T) {
	for _, c := range []struct {
		args []string
		id   string
		ok   bool
	}{
		{[]string{"chrome-extension://" + ChromiumID + "/", "--parent-window=0"}, ChromiumID, true},
		{[]string{`C:\Users\a\AppData\Roaming\A Better Antivirus\companion\` + HostName + `.firefox.json`, FirefoxID}, FirefoxID, true},
		{[]string{"vault", "list"}, "", false},
		{[]string{"chrome-extension://bad id;rm/"}, "", false},
		{[]string{"notes.json", "x"}, "", false},
		{nil, "", false},
	} {
		id, ok := Caller(c.args)
		if ok != c.ok || (ok && id != c.id) {
			t.Errorf("%v: %q %v", c.args, id, ok)
		}
	}
}

func TestFraming(t *testing.T) {
	var b bytes.Buffer
	binary.Write(&b, binary.NativeEndian, uint32(MaxMessage+1))
	if _, err := ReadMsg(&b); err == nil {
		t.Fatal("an oversized frame was read")
	}
	b.Reset()
	binary.Write(&b, binary.NativeEndian, uint32(10))
	b.WriteString("short")
	if _, err := ReadMsg(&b); err == nil {
		t.Fatal("a truncated frame was read")
	}
	h, _ := setup(t)
	var in, out bytes.Buffer
	binary.Write(&in, binary.NativeEndian, uint32(4))
	in.WriteString("nope")
	h.Serve(&in, &out)
	m, _ := ReadMsg(&out)
	if !strings.Contains(string(m), "not a valid message") {
		t.Fatalf("garbage: %s", m)
	}
}

func TestUnknownExtensionRefused(t *testing.T) {
	h, _ := setup(t)
	h.Caller = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if r := talk(t, h, request{Type: "hello"})[0]; r.OK {
		t.Fatal("an unlisted extension was answered")
	}
}

func TestPairing(t *testing.T) {
	h, _ := setup(t)
	if r := talk(t, h, request{Type: "hello"})[0]; !r.OK || r.Paired || !r.Vault {
		t.Fatalf("hello: %+v", r)
	}
	if r := talk(t, h, request{Type: "pair", Code: "AAAA-BBBB-CCCC"})[0]; r.OK {
		t.Fatal("paired with no code issued")
	}
	code, _ := h.Store.NewPairCode()
	for i := 0; i < codeTries; i++ {
		if r := talk(t, h, request{Type: "pair", Code: "WRNG-WRNG-WRNG"})[0]; r.OK {
			t.Fatal("a wrong code paired")
		}
	}
	if r := talk(t, h, request{Type: "pair", Code: code})[0]; r.OK {
		t.Fatal("the right code worked after too many wrong tries")
	}
	code, _ = h.Store.NewPairCode()
	h.Now = func() time.Time { return time.Now().Add(codeLife + time.Second) }
	if r := talk(t, h, request{Type: "pair", Code: code})[0]; r.OK {
		t.Fatal("an expired code worked")
	}
	h.Now = nil
	pairOK(t, h)
	if r := talk(t, h, request{Type: "pair", Code: code})[0]; r.OK {
		t.Fatal("a code worked twice")
	}
	if r := talk(t, h, request{Type: "hello"})[0]; !r.Paired {
		t.Fatal("not paired after pairing")
	}
}

func TestOfferAuthentication(t *testing.T) {
	h, _ := setup(t)
	if r := talk(t, h, offerMsg(make([]byte, 32), "00112233445566778899aabbccddeeff", time.Now(), body))[0]; r.OK {
		t.Fatal("an offer before pairing was accepted")
	}
	key := pairOK(t, h)
	other := append([]byte(nil), key...)
	other[0] ^= 1
	id := "00112233445566778899aabbccddeeff"
	tampered := offerMsg(key, id, time.Now(), body)
	tampered.Body = strings.Replace(body, "shop.example", "evil.example", 1)
	for name, m := range map[string]request{
		"wrong key": offerMsg(other, id, time.Now(), body),
		"tampered":  tampered,
		"stale":     offerMsg(key, id, time.Now().Add(-5*time.Minute), body),
		"future":    offerMsg(key, id, time.Now().Add(5*time.Minute), body),
		"bad id":    offerMsg(key, "../../etc/passwd0000", time.Now(), body),
		"not web":   offerMsg(key, id, time.Now(), strings.Replace(body, "https://", "file://", 1)),
	} {
		if r := talk(t, h, m)[0]; r.OK {
			t.Errorf("%s offer accepted", name)
		}
	}
	if vault.InboxCount(h.VaultPath) != 0 {
		t.Fatal("a refused offer reached the inbox")
	}
	good := offerMsg(key, id, time.Now(), body)
	if r := talk(t, h, good)[0]; !r.OK || r.Waiting != 1 {
		t.Fatalf("a good offer: %+v", r)
	}
	if r := talk(t, h, good)[0]; r.OK {
		t.Fatal("a replayed offer was stored twice")
	}
	// The inbox file holds no plaintext.
	des, _ := os.ReadDir(vault.InboxDir(h.VaultPath))
	raw, _ := os.ReadFile(filepath.Join(vault.InboxDir(h.VaultPath), des[0].Name()))
	if bytes.Contains(raw, []byte("very-new-pass")) || bytes.Contains(raw, []byte("shop.example")) {
		t.Fatal("the offer is readable without the vault")
	}
}

// An offer goes all the way: sealed by the host, opened by the vault,
// saved only when applied, and a change form for a rotation in progress
// makes it "submitted", never "changed".
func TestOfferToVault(t *testing.T) {
	h, v := setup(t)
	key := pairOK(t, h)
	talk(t, h, offerMsg(key, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1", time.Now(), body))
	v, _ = vault.Open(h.VaultPath, master)
	offers, err := v.Inbox()
	if err != nil || len(offers) != 1 || offers[0].Password != "Xq7-very-new-pass" {
		t.Fatalf("inbox: %v %+v", err, offers)
	}
	if len(v.Entries()) != 0 {
		t.Fatal("an offer was saved without approval")
	}
	res, err := v.ApplyOffer(offers[0], v.Match(offers[0]))
	if err != nil || res != "added" {
		t.Fatal(res, err)
	}
	vault.DropOffer(offers[0])
	v.Save()
	e := v.Entries()[0]
	if e.Source != "extension: chrome" || e.Synced.IsZero() {
		t.Fatalf("entry: %+v", e)
	}
	newPW, _, _ := v.Begin(e, 20)
	change := `{"kind":"change","url":"https://www.shop.example/account/password","username":"me@example.com","password":"` + newPW + `","browser":"chrome"}`
	talk(t, h, offerMsg(key, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2", time.Now(), change))
	offers, _ = v.Inbox()
	into := v.Match(offers[0])
	if into == nil || into.ID != e.ID {
		t.Fatal("the change wasn't matched to the login (subdomain)")
	}
	res, _ = v.ApplyOffer(offers[0], into)
	if res != "submitted" || into.Pending == nil || into.Pending.State != vault.StateSubmitted || into.Password == newPW {
		t.Fatalf("a seen change form was treated as confirmed: %s %+v", res, into.Pending)
	}
}

func TestManifest(t *testing.T) {
	ids := []string{ChromiumID, FirefoxID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	c := ManifestFor(`C:\aba\aba.exe`, false, ids)
	f := ManifestFor(`C:\aba\aba.exe`, true, ids)
	if len(c.AllowedOrigins) != 2 || c.AllowedOrigins[0] != "chrome-extension://"+ChromiumID+"/" || c.AllowedExtensions != nil {
		t.Fatalf("chromium: %+v", c)
	}
	if len(f.AllowedExtensions) != 1 || f.AllowedExtensions[0] != FirefoxID || f.AllowedOrigins != nil {
		t.Fatalf("firefox: %+v", f)
	}
	if c.Name != HostName || c.Type != "stdio" {
		t.Fatal(c)
	}
}

// A signed offer replayed after the first copy was approved (and its inbox
// file deleted) is still refused.
func TestReplayAfterApproval(t *testing.T) {
	h, _ := setup(t)
	key := pairOK(t, h)
	m := offerMsg(key, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1", time.Now(), body)
	if r := talk(t, h, m)[0]; !r.OK {
		t.Fatal(r)
	}
	v, _ := vault.Open(h.VaultPath, master)
	offers, _ := v.Inbox()
	vault.DropOffer(offers[0])
	if r := talk(t, h, m)[0]; r.OK {
		t.Fatal("replayed after approval")
	}
}

// The browser runs a host per message: parallel hosts must not lose failed
// pairing tries to each other (which would allow more than 5 guesses).
func TestParallelPairingTriesAllCount(t *testing.T) {
	h, _ := setup(t)
	h.Store.NewPairCode()
	done := make(chan bool)
	for i := 0; i < 12; i++ {
		go func() {
			other := &Host{Caller: h.Caller, Store: &Store{Path: h.Store.Path}, VaultPath: h.VaultPath}
			talk(t, other, request{Type: "pair", Code: "WRNG-WRNG-WRNG"})
			done <- true
		}()
	}
	for i := 0; i < 12; i++ {
		<-done
	}
	st, _ := h.Store.Load()
	if st.Pair != nil && st.Pair.Tries < codeTries {
		t.Fatalf("only %d of 12 failed tries were counted", st.Pair.Tries)
	}
}
