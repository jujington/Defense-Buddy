// Package vault is ABA's password vault: your logins, encrypted on this PC
// under a master password only you know, and the bookkeeping that lets you
// replace weak, reused and breached passwords without ever locking yourself
// out.
//
// The file (vault.aba, in your own profile) is a small JSON header (format,
// key-derivation settings, salt, and a summary of counts with no names in it)
// and the encrypted body. The key comes from the master password through
// Argon2id; the body is AES-256-GCM with the header as additional data, so
// changing either is detected. Every save writes a new file and keeps the
// previous one as vault.aba.bak.
//
// What it never does: read a browser's password store, send a password
// anywhere (health checks use Pwned Passwords' 5-character range), or write a
// password to a log, the history or the summary.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const format = "aba-vault-1"

// KDF are the Argon2id settings a vault was made with. They're stored in
// it, so a vault opens with the settings it was made with even after the
// defaults change.
type KDF struct {
	Alg       string `json:"alg"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Salt      []byte `json:"salt"`
}

// DefaultKDF is what new vaults use: Argon2id, 3 passes over 64 MiB, the
// parameters OWASP recommends for interactive use. Tests lower it.
var DefaultKDF = KDF{Alg: "argon2id", Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Summary is what's readable without the master password: counts, for the
// dashboard. Never a name, site or password.
type Summary struct {
	// DueNext is when the earliest scheduled rotation falls due (zero: none),
	// so the dashboard can remind without the master password.
	DueNext time.Time `json:"dueNext,omitzero"`
	Entries int       `json:"entries"`
	AtRisk  int       `json:"atRisk"`  // weak, reused or known breached, at the last health check
	Pending int       `json:"pending"` // rotations started and not finished
	Updated time.Time `json:"updated"`
}

type header struct {
	Format string `json:"format"`
	// Generation counts saves. It's in the authenticated data: it can't be
	// changed without the master password, so an older copy put back shows
	// an older number (see the freshness record in fresh.go).
	Generation uint64  `json:"generation"`
	KDF        KDF     `json:"kdf"`
	Nonce      []byte  `json:"nonce"`
	Data       []byte  `json:"data"`
	Summary    Summary `json:"summary"`
	// InboxPub is the public half of the vault's inbox key: the browser
	// companion seals what it offers to it, so offers wait encrypted until
	// you open the vault (inbox.go). Authenticated with the rest.
	InboxPub []byte `json:"inboxPub,omitempty"`
}

// Entry is one login.
type Entry struct {
	ID       string    `json:"id"`
	Title    string    `json:"title,omitempty"`
	URL      string    `json:"url,omitempty"`
	Username string    `json:"username,omitempty"`
	Password string    `json:"password"`
	Category string    `json:"category,omitempty"` // see Categorise
	Created  time.Time `json:"created"`
	Changed  time.Time `json:"changed"` // when this password was set (or imported)

	Email    string    `json:"email,omitempty"`
	LoginURL string    `json:"loginUrl,omitempty"` // the sign-in page, if not the site's address
	Source   string    `json:"source,omitempty"`   // where it came from: "manual", "import: …", "extension: chrome"
	Updated  time.Time `json:"updated,omitzero"`   // last edit of any field
	Synced   time.Time `json:"synced,omitzero"`    // last time a browser or import confirmed it
	// Monitoring settings, per login.
	Unmonitored bool     `json:"unmonitored,omitempty"` // left out of health checks and rotation
	Priority    string   `json:"priority,omitempty"`    // "high", "low" or "" (normal)
	RotateDays  int      `json:"rotateDays,omitempty"`  // rotate every N days (0: the vault's default, if any)
	Rules       *Rules   `json:"rules,omitempty"`       // the site's own password rules, for generating
	Pending     *Pending `json:"pending,omitempty"`
	// Previous are the passwords this login had before (newest first, at
	// most MaxPrevious): a replaced password is never simply thrown away,
	// in case the replacement turns out to be wrong.
	Previous []Previous `json:"previous,omitempty"`
	// Risk is what the last health check found (no secrets).
	Risk *Risk `json:"risk,omitempty"`
}

// Pending is a rotation in progress: a new password generated and saved
// before you were shown it, so it's never lost, whether or not the site
// ended up taking it.
type Pending struct {
	Password string    `json:"password"`
	Created  time.Time `json:"created"`
	State    string    `json:"state"` // StateGenerated, StateFailed
	Note     string    `json:"note,omitempty"`
}

// Rotation states, in order. There's no "verified": ABA has no way to check a
// password with a site independently, so it never says so.
const (
	StateGenerated = "generated" // new password made and saved; not given to the site yet
	StateSubmitted = "submitted" // you (or the browser extension) entered it on the site; not confirmed yet
	StateFailed    = "failed"    // you said the site didn't take it (it may still have: try both)
	// A confirmed rotation isn't pending any more: the history line says
	// "changed (confirmed by you)".
)

// Previous is a password a login used to have.
type Previous struct {
	Password string    `json:"password"`
	Until    time.Time `json:"until"`
	Why      string    `json:"why,omitempty"`
}

// MaxPrevious is how many earlier passwords a login keeps.
const MaxPrevious = 5

// SetPassword replaces a login's password, keeping the old one in Previous.
func (e *Entry) SetPassword(pw, why string) {
	if e.Password != "" && e.Password != pw {
		e.Previous = append([]Previous{{Password: e.Password, Until: time.Now(), Why: why}}, e.Previous...)
		if len(e.Previous) > MaxPrevious {
			e.Previous = e.Previous[:MaxPrevious]
		}
	}
	e.Password = pw
	e.Changed = time.Now()
}

// Rules are a site's own password rules, when it rejects ABA's default.
type Rules struct {
	Length    int    `json:"length,omitempty"`    // 8 to 128 (default 20)
	NoSymbols bool   `json:"noSymbols,omitempty"` // letters and digits only
	Symbols   string `json:"symbols,omitempty"`   // only these symbols
}

// Settings are the vault's own defaults.
type Settings struct {
	RotateDays int `json:"rotateDays,omitempty"` // rotate every login every N days (0: only when at risk)
	Batch      int `json:"batch,omitempty"`      // logins per rotation session (default 5)
}

// Event is one line of the history. No passwords, ever.
type Event struct {
	Time    time.Time `json:"time"`
	EntryID string    `json:"entryId,omitempty"`
	Site    string    `json:"site,omitempty"`
	Action  string    `json:"action"`
	Note    string    `json:"note,omitempty"`
}

type body struct {
	Entries  []*Entry `json:"entries"`
	History  []Event  `json:"history"`
	Settings Settings `json:"settings"`
	InboxKey []byte   `json:"inboxKey,omitempty"` // X25519 private key for browser offers (inbox.go)
}

// Vault is an open vault.
type Vault struct {
	path string
	gen  uint64 // generation as loaded (or last saved)
	// floor: the highest generation seen for this vault (an older one
	// accepted on purpose saves above it, so it's the newest afterwards).
	floor uint64
	idx   map[string]bool // host+user of every entry (nil: rebuild)
	kdf   KDF
	key   []byte
	b     body
	sum   Summary
}

// Errors.
var (
	ErrWrongPassword = errors.New("wrong master password (or the vault file was altered)")
	ErrExists        = errors.New("a vault already exists here")
	ErrNoVault       = errors.New("no vault yet: create one with `aba vault init`")
	ErrWeakMaster    = errors.New("that master password is too weak: use at least 12 characters, ideally 4+ random words")
	// ErrConflict: another ABA window saved the vault since this one opened it.
	ErrConflict = errors.New("the vault was changed by another ABA window since this one opened it: nothing was saved here, so nothing was lost; run the command again")
	// ErrRolledBack: the vault is older than one ABA has already seen.
	ErrRolledBack = errors.New("this vault is OLDER than one ABA has already saved here: an older copy may have been put back. If you restored a backup on purpose, run `aba vault accept-older`")
)

// Minimum key-derivation work a vault may ask for (OWASP's floor for
// Argon2id). Tests lower it.
var (
	MinMemoryKiB uint32 = 19 * 1024
	MinTime      uint32 = 2
)

// Path is where the current user's vault lives.
func Path() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "A Better Antivirus", "vault.aba")
}

// Create makes a new, empty vault at path.
func Create(path string, master []byte) (*Vault, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, ErrExists
	}
	if len([]rune(string(master))) < 12 {
		return nil, ErrWeakMaster
	}
	k := DefaultKDF
	k.Salt = make([]byte, 16)
	if _, err := rand.Read(k.Salt); err != nil {
		return nil, err
	}
	v := &Vault{path: path, kdf: k, key: derive(master, k)}
	v.log("", "", "vault created", "")
	return v, v.Save()
}

func derive(master []byte, k KDF) []byte {
	return argon2.IDKey(master, k.Salt, k.Time, k.MemoryKiB, k.Threads, 32)
}

// ReadSummary reads the counts without the master password.
func ReadSummary(path string) (Summary, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Summary{}, err
	}
	var h header
	if err := json.Unmarshal(b, &h); err != nil {
		return Summary{}, err
	}
	return h.Summary, nil
}

// Open unlocks the vault at path. A vault older than one already saved here
// is refused (ErrRolledBack); OpenOlder accepts it on purpose.
func Open(path string, master []byte) (*Vault, error) { return open(path, master, false) }

// OpenOlder opens a vault even if it's older than one ABA saw before (after
// restoring a backup on purpose). The next save makes it the newest.
func OpenOlder(path string, master []byte) (*Vault, error) { return open(path, master, true) }

func open(path string, master []byte, allowOlder bool) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoVault
	}
	if err != nil {
		return nil, err
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil || h.Format != format || h.KDF.Alg != "argon2id" {
		return nil, errors.New("not an ABA vault, or a damaged one (the previous copy is vault.aba.bak)")
	}
	if h.KDF.MemoryKiB > 4<<20 || h.KDF.Time > 64 || h.KDF.Threads == 0 || h.KDF.MemoryKiB < MinMemoryKiB || h.KDF.Time < MinTime || len(h.KDF.Salt) < 16 {
		return nil, errors.New("the vault asks for key-derivation settings outside safe limits: refused")
	}
	key := derive(master, h.KDF)
	plain, err := openGCM(key, h.Nonce, h.Data, aad(h))
	if err != nil {
		return nil, ErrWrongPassword
	}
	v := &Vault{path: path, kdf: h.KDF, key: key, gen: h.Generation, sum: h.Summary}
	if err := json.Unmarshal(plain, &v.b); err != nil {
		return nil, errors.New("the vault decrypted but its contents are damaged (the previous copy is vault.aba.bak)")
	}
	wipe(plain)
	if seen, ok := v.readFresh(); ok && seen > v.gen {
		if !allowOlder {
			v.Lock()
			return nil, ErrRolledBack
		}
		v.floor = seen
	}
	return v, nil
}

// aad binds the header to the encrypted body: format, settings and summary.
func aad(h header) []byte {
	b, _ := json.Marshal(struct {
		F string
		G uint64
		K KDF
		S Summary
		I []byte
	}{h.Format, h.Generation, h.KDF, h.Summary, h.InboxPub})
	return b
}

// Save writes the vault: a new file beside the old one, flushed to disk, then
// swapped in, with the previous kept as vault.aba.bak. A crash at any point
// leaves a complete vault (the new one or the previous one).
func (v *Vault) Save() error {
	if v.key == nil {
		return errors.New("the vault is locked")
	}
	unlock, err := lockFile(v.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if onDisk, err := readGeneration(v.path); err == nil && onDisk != v.gen {
		return ErrConflict
	}
	pub, err := v.ensureInboxKey()
	if err != nil {
		return err
	}
	v.sum = v.summarise()
	plain, err := json.Marshal(v.b)
	if err != nil {
		return err
	}
	h := header{Format: format, Generation: max(v.gen, v.floor) + 1, KDF: v.kdf, Summary: v.sum, InboxPub: pub}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	data, err := sealGCM(v.key, nonce, plain, aad(h))
	wipe(plain)
	if err != nil {
		return err
	}
	h.Nonce, h.Data = nonce, data
	out, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(v.path), 0o700); err != nil {
		return err
	}
	tmp := v.path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if _, err := os.Stat(v.path); err == nil {
		bak := v.path + ".bak"
		os.Remove(bak)
		if err := os.Link(v.path, bak); err != nil {
			// No hard links (FAT, some shares): copy instead.
			if b, rerr := os.ReadFile(v.path); rerr == nil {
				os.WriteFile(bak, b, 0o600)
			}
		}
	}
	if err := ReplaceFile(tmp, v.path); err != nil {
		return err
	}
	v.gen = h.Generation
	v.writeFresh()
	return nil
}

// readGeneration reads a vault file's generation without decrypting it.
func readGeneration(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var h header
	if err := json.Unmarshal(b, &h); err != nil {
		return 0, err
	}
	return h.Generation, nil
}

func (v *Vault) summarise() Summary {
	s := Summary{Entries: len(v.b.Entries), Updated: time.Now()}
	for _, e := range v.b.Entries {
		if e.Pending != nil {
			s.Pending++
		}
		if e.Risk != nil && e.Risk.Any() && !e.Unmonitored {
			s.AtRisk++
		}
		if d := v.DueAt(e); !d.IsZero() && (s.DueNext.IsZero() || d.Before(s.DueNext)) {
			s.DueNext = d
		}
	}
	return s
}

// Lock forgets the key; the vault can't be read or saved until reopened.
func (v *Vault) Lock() {
	wipe(v.key)
	v.key = nil
	v.b = body{}
}

// ChangeMaster re-encrypts the vault under a new master password (new salt).
func (v *Vault) ChangeMaster(master []byte) error {
	if len([]rune(string(master))) < 12 {
		return ErrWeakMaster
	}
	k := DefaultKDF
	k.Salt = make([]byte, 16)
	if _, err := rand.Read(k.Salt); err != nil {
		return err
	}
	old, oldKDF := v.key, v.kdf
	v.kdf, v.key = k, derive(master, k)
	if err := v.Save(); err != nil {
		v.kdf, v.key = oldKDF, old
		return err
	}
	wipe(old)
	v.log("", "", "master password changed", "")
	return v.Save()
}

// Entries are the logins, in the order they were added.
func (v *Vault) Entries() []*Entry { return v.b.Entries }

// History is every event, oldest first.
func (v *Vault) History() []Event { return v.b.History }

// Get finds an entry by ID or a unique start of it.
func (v *Vault) Get(id string) (*Entry, error) {
	var found *Entry
	for _, e := range v.b.Entries {
		if e.ID == id {
			return e, nil
		}
		if id != "" && strings.HasPrefix(e.ID, id) {
			if found != nil {
				return nil, fmt.Errorf("%q matches more than one login", id)
			}
			found = e
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no login %q", id)
	}
	return found, nil
}

// Add stores a login. Duplicates (same site and user name) are refused.
func (v *Vault) Add(e Entry) (*Entry, error) {
	if e.Password == "" {
		return nil, errors.New("no password")
	}
	// An index, not a scan: a 50,000-login import would otherwise compare
	// every login with every other (over a billion address parses).
	if v.idx == nil {
		v.idx = make(map[string]bool, len(v.b.Entries))
		for _, x := range v.b.Entries {
			v.idx[dupKey(x)] = true
		}
	}
	k := dupKey(&e)
	if Host(e.URL) != "" && v.idx[k] {
		return nil, fmt.Errorf("already have %s for %s", e.Username, Host(e.URL))
	}
	v.idx[k] = true
	now := time.Now()
	e.ID = newID(e.URL + "\x00" + e.Username)
	if e.Created.IsZero() {
		e.Created = now
	}
	if e.Changed.IsZero() {
		e.Changed = now
	}
	if e.Category == "" {
		e.Category = Categorise(e.URL, e.Title)
	}
	if e.Source == "" {
		e.Source = "manual"
	}
	e.Updated = now
	n := e
	v.b.Entries = append(v.b.Entries, &n)
	v.log(n.ID, n.Site(), "added", "")
	return &n, nil
}

// Remove deletes a login (its history lines stay, without secrets).
func (v *Vault) Remove(id string) error {
	for i, e := range v.b.Entries {
		if e.ID == id {
			if e.Pending != nil {
				return errors.New("this login has a rotation in progress: finish or discard it first")
			}
			v.b.Entries = append(v.b.Entries[:i], v.b.Entries[i+1:]...)
			v.idx = nil
			v.log(id, e.Site(), "removed", "")
			return nil
		}
	}
	return fmt.Errorf("no login %q", id)
}

func (v *Vault) log(id, site, action, note string) {
	v.b.History = append(v.b.History, Event{Time: time.Now(), EntryID: id, Site: site, Action: action, Note: note})
	if len(v.b.History) > 5000 {
		v.b.History = v.b.History[len(v.b.History)-5000:]
	}
}

// Site is how an entry is named to a person.
func (e *Entry) Site() string {
	if h := Host(e.URL); h != "" {
		return h
	}
	if e.Title != "" {
		return e.Title
	}
	return "(no site)"
}

func newID(seed string) string {
	r := make([]byte, 8)
	rand.Read(r)
	h := sha256.Sum256(append(r, seed...))
	return hex.EncodeToString(h[:5])
}

func sealGCM(key, nonce, plain, ad []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nonce, plain, ad), nil
}

func openGCM(key, nonce, data, ad []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	if err != nil {
		return nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, errors.New("bad nonce")
	}
	return g.Open(nil, nonce, data, ad)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Settings are the vault's defaults; SetSettings changes them (Save after).
func (v *Vault) Settings() Settings     { return v.b.Settings }
func (v *Vault) SetSettings(s Settings) { v.b.Settings = s }

// DueAt is when a login's scheduled rotation falls due (zero: no schedule).
func (v *Vault) DueAt(e *Entry) time.Time {
	days := e.RotateDays
	if days == 0 {
		days = v.b.Settings.RotateDays
	}
	if days <= 0 || e.Unmonitored {
		return time.Time{}
	}
	return e.Changed.AddDate(0, 0, days)
}

// Due lists logins whose scheduled rotation has fallen due.
func (v *Vault) Due(now time.Time) []*Entry {
	var out []*Entry
	for _, e := range v.b.Entries {
		if d := v.DueAt(e); !d.IsZero() && !d.After(now) && e.Pending == nil {
			out = append(out, e)
		}
	}
	return out
}

// Touch records an edit (call after changing an entry's fields; Save after).
func (v *Vault) Touch(e *Entry, what string) {
	v.idx = nil // the address or user name may have changed
	e.Updated = time.Now()
	if e.Category == "" {
		e.Category = Categorise(e.URL, e.Title)
	}
	v.log(e.ID, e.Site(), "edited", what)
}

// HistoryOf is one login's history.
func (v *Vault) HistoryOf(id string) []Event {
	var out []Event
	for _, h := range v.b.History {
		if h.EntryID == id {
			out = append(out, h)
		}
	}
	return out
}

// Duplicate is a group of logins that look like the same account.
type Duplicate struct {
	Why     string
	Entries []*Entry
}

// Duplicates finds logins that look like the same account: the same user
// name on the same site (or its subdomains: accounts.google.com and
// mail.google.com), or the same password and user name on the same site.
func (v *Vault) Duplicates() []Duplicate {
	groups := map[string][]*Entry{}
	var keys []string
	for _, e := range v.b.Entries {
		k := Registrable(Host(e.URL)) + "\x00" + strings.ToLower(strings.TrimSpace(e.Username))
		if Registrable(Host(e.URL)) == "" {
			continue
		}
		if groups[k] == nil {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}
	var out []Duplicate
	for _, k := range keys {
		if g := groups[k]; len(g) > 1 {
			why := "same user name on " + Registrable(Host(g[0].URL))
			same := true
			for _, e := range g[1:] {
				same = same && e.Password == g[0].Password
			}
			if same {
				why += ", same password"
			}
			out = append(out, Duplicate{Why: why, Entries: g})
		}
	}
	return out
}

// Registrable is a host's site name without subdomains (mail.google.com →
// google.com; forum.example.co.uk → example.co.uk, for common two-part
// endings).
func Registrable(h string) string {
	if net.ParseIP(strings.Trim(h, "[]")) != nil {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	n := 2
	if two := parts[len(parts)-2] + "." + parts[len(parts)-1]; twoPart[two] {
		n = 3
	}
	if len(parts) < n {
		return h
	}
	return strings.Join(parts[len(parts)-n:], ".")
}

var twoPart = map[string]bool{"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "com.au": true, "net.au": true, "co.nz": true, "co.jp": true, "com.br": true, "co.in": true, "co.za": true, "com.mx": true, "com.tr": true}

// Updated is when the vault was last saved.
func (v *Vault) Updated() time.Time { return v.sum.Updated }

// Note adds a line to the history (Save after).
func (v *Vault) Note(action, note string) { v.log("", "", action, note) }

func dupKey(e *Entry) string {
	return strings.ToLower(Host(e.URL)) + "\x00" + strings.ToLower(e.Username)
}
