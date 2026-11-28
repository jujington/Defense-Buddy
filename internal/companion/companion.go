// Package companion is the native-messaging host for ABA's browser
// companion extension (Chrome, Edge, Firefox). The browser starts it and
// talks to it over stdin/stdout; nothing listens on the network.
//
// What it can do is deliberately small: it can't read the vault (it never
// has the master password). It accepts a login the extension saw you
// create or change, after you clicked "Save to ABA" on that page, seals it
// to the vault's inbox key and leaves it for you to approve in ABA.
//
// Who may talk to it: the browser only starts it for the extension IDs in
// its manifest (allowed_origins / allowed_extensions), and passes the
// caller's origin, which is checked again here. On top of that, an
// extension must be paired once (a one-time code shown by ABA, typed into
// the extension) and every offer carries an HMAC with the pairing key, a
// fresh timestamp and a unique id.
package companion

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

// HostName is the native-messaging host's registered name.
const HostName = "com.abetterantivirus.companion"

// The extension's IDs. Chrome and Edge derive the ID from the public key in
// the extension's manifest ("key"), so an unpacked copy always has this ID;
// Firefox uses the gecko id. Others can be allowed with --extension-id.
const (
	ChromiumID  = "dhjimklfagfilddnnjcpbnblljggbaci"
	ChromiumKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqdjrSnLBpKRqx5SSrSKUyYsI1jbeFmgcqAm/NcXJy4EjvQ/VMNyQTQsWjmQ46+hZ9SNb04teOF4tI86IUVYK9tJj2xbz0iIevVWZzP1R5cireDYZiANznrGCoINRB4Ngi3ri8G0GURqiDeGVUaoRJlzOwVzEVsJDQQHknsNM+3dzjocMmPeanOcZSwuWJd3mxMfGqzNTzo6gc9/cuPtlXFSptXHb8TdwQwjcZ9IG+akHKxx5gBuc4gfYwQqxp+3CplB4+FyoKYGSYbsy8vf+zgA0AKkfDDIELUXS9H6ayBJuUVpJ4Nz66oz4WXBWk3sSFY3b5TkD6oT8zIWalX1N8QIDAQAB"
	FirefoxID   = "companion@a-better-antivirus"
)

const (
	MaxMessage = 64 << 10 // the extension never sends more
	maxSkew    = 2 * time.Minute
	codeLife   = 5 * time.Minute
	codeTries  = 5
	seenFor    = 10 * time.Minute
)

// ReadMsg reads one native-messaging frame: a 32-bit length in the
// machine's byte order, then that much JSON.
func ReadMsg(r io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.NativeEndian, &n); err != nil {
		return nil, err
	}
	if n == 0 || n > MaxMessage {
		return nil, fmt.Errorf("message of %d bytes refused", n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// WriteMsg writes one frame.
func WriteMsg(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := binary.Write(w, binary.NativeEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Caller works out who started the host from its arguments: Chrome and
// Edge pass the caller's origin ("chrome-extension://<id>/"), Firefox the
// manifest's path and the extension's id. ok is false for anything else.
func Caller(args []string) (id string, ok bool) {
	if len(args) >= 1 && strings.HasPrefix(args[0], "chrome-extension://") {
		id = strings.TrimSuffix(strings.TrimPrefix(args[0], "chrome-extension://"), "/")
		return id, validID(id)
	}
	if len(args) >= 2 && strings.HasSuffix(strings.ToLower(args[0]), ".json") && strings.Contains(filepath.Base(args[0]), HostName) {
		return args[1], validID(args[1])
	}
	return "", false
}

func validID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '@' || c == '.' || c == '-' || c == '_' || c == '{' || c == '}') {
			return false
		}
	}
	return true
}

// IsHostInvocation tells main to run the host rather than the CLI: the
// browser can't pass a subcommand.
func IsHostInvocation(args []string) bool { _, ok := Caller(args); return ok }

// State is the host's settings, in ABA's config folder.
type State struct {
	Allowed []string          `json:"allowed"` // extension ids allowed to pair
	Keys    map[string]string `json:"keys"`    // extension id → pairing key (hex)
	Pair    *pairCode         `json:"pair,omitempty"`
	// Seen are the ids of offers already accepted, kept 10 minutes (longer
	// than an offer's 2-minute validity), so a signed message replayed after
	// its offer was approved and deleted is still refused.
	Seen map[string]time.Time `json:"seen,omitempty"`
}

type pairCode struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
	Tries   int       `json:"tries"`
}

// Store reads and writes State.
type Store struct {
	Path string
	mu   sync.Mutex
}

// DefaultStore is the store in ABA's per-user config folder.
func DefaultStore() *Store {
	return &Store{Path: filepath.Join(filepath.Dir(vault.Path()), "companion.json")}
}

func (s *Store) load() (*State, error) {
	b, err := os.ReadFile(s.Path)
	st := &State{Keys: map[string]string{}}
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, errors.New("the companion settings are damaged: run aba vault extension install again")
	}
	if st.Keys == nil {
		st.Keys = map[string]string{}
	}
	return st, nil
}

func (s *Store) save(st *State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	os.MkdirAll(filepath.Dir(s.Path), 0o700)
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return vault.ReplaceFile(tmp, s.Path)
}

// Update changes the state under a lock held across processes: the browser
// starts a separate host for each message, so two can run at once (and must
// not lose a failed pairing try, or a seen offer id, to each other).
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	os.MkdirAll(filepath.Dir(s.Path), 0o700)
	unlock, err := vault.LockFile(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	st, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(st); err != nil {
		return err
	}
	return s.save(st)
}

// Load reads the state.
func (s *Store) Load() (*State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// NewPairCode makes a one-time code (valid for 5 minutes, 5 tries) for the
// extension's pairing box, and remembers only its hash.
func (s *Store) NewPairCode() (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var code strings.Builder
	for i, x := range b {
		if i > 0 && i%4 == 0 {
			code.WriteByte('-')
		}
		code.WriteByte(alphabet[int(x)%len(alphabet)])
	}
	c := code.String()
	return c, s.Update(func(st *State) error {
		st.Pair = &pairCode{Hash: hashCode(c), Expires: time.Now().Add(codeLife)}
		return nil
	})
}

func hashCode(c string) string {
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
	h := sha256.Sum256([]byte("aba pair\x00" + c))
	return hex.EncodeToString(h[:])
}

// MAC is what the extension computes for an offer.
func MAC(key []byte, id string, ts int64, body string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("aba-offer\n" + id + "\n" + strconv.FormatInt(ts, 10) + "\n" + body))
	return hex.EncodeToString(m.Sum(nil))
}

type request struct {
	Type string `json:"type"`
	Code string `json:"code,omitempty"`
	ID   string `json:"id,omitempty"`
	TS   int64  `json:"ts,omitempty"` // unix milliseconds
	MAC  string `json:"mac,omitempty"`
	Body string `json:"body,omitempty"` // the offer, as JSON text (what the MAC covers)
}

type offerBody struct {
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
	Browser  string `json:"browser"`
}

// Reply is what the host answers.
type Reply struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Paired  bool   `json:"paired,omitempty"`
	Vault   bool   `json:"vault,omitempty"`
	Key     string `json:"key,omitempty"`
	Waiting int    `json:"waiting,omitempty"`
}

// Host serves one browser connection until it closes stdin.
type Host struct {
	Caller    string // extension id, from Caller
	Store     *Store
	VaultPath string
	Now       func() time.Time
}

// Serve answers messages until EOF.
func (h *Host) Serve(r io.Reader, w io.Writer) error {
	if h.Now == nil {
		h.Now = time.Now
	}
	for {
		b, err := ReadMsg(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			WriteMsg(w, Reply{Error: err.Error()})
			return err
		}
		rep := h.handle(b)
		if err := WriteMsg(w, rep); err != nil {
			return err
		}
	}
}

func (h *Host) handle(b []byte) Reply {
	var req request
	if err := json.Unmarshal(b, &req); err != nil {
		return Reply{Error: "not a valid message"}
	}
	st, err := h.Store.Load()
	if err != nil {
		return Reply{Error: err.Error()}
	}
	allowed := false
	for _, a := range st.Allowed {
		allowed = allowed || a == h.Caller
	}
	if !allowed {
		return Reply{Error: "this extension isn't allowed: run aba vault extension install"}
	}
	switch req.Type {
	case "hello":
		_, err := vault.InboxPublicKey(h.VaultPath)
		return Reply{OK: true, Paired: st.Keys[h.Caller] != "", Vault: err == nil, Waiting: vault.InboxCount(h.VaultPath)}
	case "pair":
		return h.pair(req.Code)
	case "offer":
		return h.offer(st, req)
	}
	return Reply{Error: "unknown request"}
}

func (h *Host) pair(code string) Reply {
	var key string
	err := h.Store.Update(func(st *State) error {
		p := st.Pair
		if p == nil || h.Now().After(p.Expires) || p.Tries >= codeTries {
			st.Pair = nil
			return errors.New("no pairing code is waiting: run aba vault extension pair and type the code it shows")
		}
		if subtle.ConstantTimeCompare([]byte(hashCode(code)), []byte(p.Hash)) != 1 {
			p.Tries++
			return nil // saved with the failed try counted
		}
		k := make([]byte, 32)
		rand.Read(k)
		key = hex.EncodeToString(k)
		st.Keys[h.Caller] = key
		st.Pair = nil
		return nil
	})
	if err != nil {
		return Reply{Error: err.Error()}
	}
	if key == "" {
		return Reply{Error: "that code isn't right"}
	}
	return Reply{OK: true, Paired: true, Key: key}
}

func (h *Host) offer(st *State, req request) Reply {
	if len(req.ID) != 32 || strings.Trim(req.ID, "0123456789abcdef") != "" {
		return Reply{Error: "bad offer id"}
	}
	kh := st.Keys[h.Caller]
	if kh == "" {
		return Reply{Error: "not paired: run aba vault extension pair"}
	}
	key, _ := hex.DecodeString(kh)
	if len(req.Body) > MaxMessage || !hmac.Equal([]byte(MAC(key, req.ID, req.TS, req.Body)), []byte(req.MAC)) {
		return Reply{Error: "the message isn't signed with this extension's pairing key"}
	}
	if d := h.Now().Sub(time.UnixMilli(req.TS)); d > maxSkew || d < -maxSkew {
		return Reply{Error: "the message is too old (or the clock is off)"}
	}
	var ob offerBody
	if err := json.Unmarshal([]byte(req.Body), &ob); err != nil {
		return Reply{Error: "not a valid offer"}
	}
	browser := ob.Browser
	if browser != "chrome" && browser != "edge" && browser != "firefox" {
		browser = "browser"
	}
	o := vault.Offer{Kind: ob.Kind, URL: ob.URL, Username: ob.Username, Password: ob.Password, Browser: browser, Seen: time.UnixMilli(req.TS)}
	pub, err := vault.InboxPublicKey(h.VaultPath)
	if err != nil {
		return Reply{Error: err.Error()}
	}
	if err := vault.CheckOffer(o); err != nil {
		return Reply{Error: err.Error()}
	}
	sealed, err := vault.SealOffer(pub, o)
	if err != nil {
		return Reply{Error: err.Error()}
	}
	// Claim the id first (refusing one seen in the last 10 minutes), then
	// store the offer under it.
	err = h.Store.Update(func(st *State) error {
		if st.Seen == nil {
			st.Seen = map[string]time.Time{}
		}
		for id, t := range st.Seen {
			if h.Now().Sub(t) > seenFor {
				delete(st.Seen, id)
			}
		}
		if _, dup := st.Seen[req.ID]; dup {
			return errors.New("already received (replayed message)")
		}
		if len(st.Seen) >= 5000 {
			return errors.New("too many offers in the last 10 minutes")
		}
		st.Seen[req.ID] = h.Now()
		return nil
	})
	if err != nil {
		return Reply{Error: err.Error()}
	}
	if err := vault.WriteOffer(h.VaultPath, req.ID, sealed); err != nil {
		return Reply{Error: err.Error()}
	}
	return Reply{OK: true, Waiting: vault.InboxCount(h.VaultPath)}
}
