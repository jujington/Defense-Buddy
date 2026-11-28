package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The inbox: where the browser companion leaves logins it saw you create or
// change, for you to approve the next time you open the vault. The companion
// never has the master password, so it can't read or change the vault; it
// seals each offer to the vault's inbox public key (X25519 + HKDF-SHA256 +
// AES-256-GCM, a fresh key pair per offer), and only the vault can open it.
// An offer is nothing until you approve it.

const (
	offerFormat   = "aba-offer-1"
	MaxInbox      = 200      // offers waiting at once
	maxOfferBytes = 64 << 10 // one sealed offer
	OfferLifetime = 14 * 24 * time.Hour
)

// Offer is what the companion saw (decrypted only inside the vault).
type Offer struct {
	Kind     string    `json:"kind"` // "new" (a sign-up form) or "change" (a change-password form)
	URL      string    `json:"url"`  // the page's address, as the browser reported it
	Username string    `json:"username,omitempty"`
	Password string    `json:"password"` // the new password typed into the form
	Browser  string    `json:"browser"`  // "chrome", "edge", "firefox"
	Seen     time.Time `json:"seen"`     // when the form was submitted
	File     string    `json:"-"`
}

type sealed struct {
	Format string `json:"format"`
	Eph    []byte `json:"eph"`
	Nonce  []byte `json:"nonce"`
	Data   []byte `json:"data"`
}

// InboxDir is where sealed offers wait.
func InboxDir(vaultPath string) string { return filepath.Join(filepath.Dir(vaultPath), "inbox") }

func (v *Vault) ensureInboxKey() ([]byte, error) {
	if len(v.b.InboxKey) == 0 {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		v.b.InboxKey = k.Bytes()
	}
	k, err := ecdh.X25519().NewPrivateKey(v.b.InboxKey)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// InboxPublicKey reads the vault's inbox key from its header, without the
// master password (the companion uses it). A vault saved before the inbox
// existed has none until it's next saved.
func InboxPublicKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h header
	if err := json.Unmarshal(b, &h); err != nil || h.Format != format {
		return nil, errors.New("not an ABA vault")
	}
	if len(h.InboxPub) != 32 {
		return nil, errors.New("the vault has no inbox yet: open it once with ABA (aba vault)")
	}
	return h.InboxPub, nil
}

func offerKey(shared, eph, pub []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, append(append([]byte(nil), eph...), pub...), "aba inbox offer", 32)
}

// SealOffer encrypts an offer to the vault's inbox public key.
func SealOffer(pub []byte, o Offer) ([]byte, error) {
	rp, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(rp)
	if err != nil {
		return nil, err
	}
	key, err := offerKey(shared, eph.PublicKey().Bytes(), pub)
	if err != nil {
		return nil, err
	}
	plain, _ := json.Marshal(o)
	defer wipe(plain)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	s := sealed{Format: offerFormat, Eph: eph.PublicKey().Bytes(), Nonce: nonce}
	s.Data = gcm.Seal(nil, nonce, plain, []byte(offerFormat))
	return json.Marshal(s)
}

func (v *Vault) unseal(b []byte) (Offer, error) {
	var o Offer
	var s sealed
	if len(b) > maxOfferBytes || json.Unmarshal(b, &s) != nil || s.Format != offerFormat {
		return o, errors.New("not an offer")
	}
	priv, err := ecdh.X25519().NewPrivateKey(v.b.InboxKey)
	if err != nil {
		return o, err
	}
	ep, err := ecdh.X25519().NewPublicKey(s.Eph)
	if err != nil {
		return o, err
	}
	shared, err := priv.ECDH(ep)
	if err != nil {
		return o, err
	}
	key, err := offerKey(shared, s.Eph, priv.PublicKey().Bytes())
	if err != nil {
		return o, err
	}
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	if len(s.Nonce) != gcm.NonceSize() {
		return o, errors.New("damaged offer")
	}
	plain, err := gcm.Open(nil, s.Nonce, s.Data, []byte(offerFormat))
	if err != nil {
		return o, errors.New("the offer doesn't open with this vault's key (damaged, or made for another vault)")
	}
	defer wipe(plain)
	if err := json.Unmarshal(plain, &o); err != nil {
		return o, err
	}
	return o, validOffer(o)
}

func validOffer(o Offer) error {
	switch {
	case o.Kind != "new" && o.Kind != "change":
		return errors.New("unknown kind of offer")
	case !strings.HasPrefix(o.URL, "https://") && !strings.HasPrefix(o.URL, "http://"):
		return errors.New("an offer must come from a web page")
	case o.Password == "" || len(o.Password) > maxPasswordLen || len(o.URL) > maxURLLen || len(o.Username) > maxNameLen:
		return errors.New("an offer with a missing or oversized field")
	case strings.ContainsAny(o.URL+o.Username, "\x00\r\n"):
		return errors.New("an offer with line breaks in it")
	}
	return nil
}

// Inbox opens the waiting offers, oldest first. Ones that don't open, or are
// older than OfferLifetime, are deleted (they can't be approved anyway).
func (v *Vault) Inbox() ([]Offer, error) {
	dir := InboxDir(v.path)
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Offer
	for _, d := range des {
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".offer") {
			continue
		}
		p := filepath.Join(dir, d.Name())
		b, err := os.ReadFile(p)
		o, uerr := v.unseal(b)
		if err != nil || uerr != nil || time.Since(o.Seen) > OfferLifetime {
			// Only delete what's really dead: unreadable for a minute, or expired.
			if fi, serr := d.Info(); uerr == nil || (serr == nil && time.Since(fi.ModTime()) > time.Minute) {
				os.Remove(p)
			}
			continue
		}
		o.File = p
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seen.Before(out[j].Seen) })
	return out, nil
}

// DropOffer deletes an offer (approved or rejected).
func DropOffer(o Offer) error {
	if o.File == "" {
		return nil
	}
	return os.Remove(o.File)
}

// Match finds the login an offer is about: the same site and user name.
// "The same site" is the same host (www. ignored), or for a login with a
// rotation in progress, any host of the same registrable name (you change a
// Google password on myaccount.google.com, not on accounts.google.com).
// Other subdomains don't match: sites.google.com or someone.github.io are
// other people's pages, and must never replace your Google or GitHub
// password. With no user name, a lone login on that host.
func (v *Vault) Match(o Offer) *Entry {
	host := strings.TrimPrefix(Host(o.URL), "www.")
	site := Registrable(Host(o.URL))
	var bySite []*Entry
	for _, e := range v.b.Entries {
		same := strings.TrimPrefix(Host(e.URL), "www.") == host
		if !same && !(e.Pending != nil && Registrable(Host(e.URL)) == site && o.Kind == "change" && e.Pending.Password == o.Password) {
			continue
		}
		if o.Username != "" && (strings.EqualFold(e.Username, o.Username) || strings.EqualFold(e.Email, o.Username)) {
			return e
		}
		bySite = append(bySite, e)
	}
	if o.Username == "" && len(bySite) == 1 {
		return bySite[0]
	}
	return nil
}

// ApplyOffer saves an offer you approved. For a login with a rotation in
// progress whose new password is the one the form had, the rotation becomes
// "submitted" (the browser saw it typed into the site's change form; the
// site hasn't been seen to accept it). Otherwise a new login is added, or an
// existing one gets the password as changed outside ABA. Save after.
func (v *Vault) ApplyOffer(o Offer, into *Entry) (string, error) {
	if err := validOffer(o); err != nil {
		return "", err
	}
	src := "extension: " + o.Browser
	if into == nil {
		e, err := v.Add(Entry{URL: o.URL, Username: o.Username, Password: o.Password, Source: src})
		if err != nil {
			return "", err
		}
		e.Synced = time.Now()
		v.log(e.ID, e.Site(), "added from the browser", "approved by you")
		return "added", nil
	}
	into.Synced = time.Now()
	switch {
	case into.Password == o.Password:
		v.log(into.ID, into.Site(), "seen in the browser", "same password")
		return "unchanged", nil
	case into.Pending != nil && into.Pending.Password == o.Password:
		into.Pending.State = StateSubmitted
		v.log(into.ID, into.Site(), "new password submitted", "seen by the browser extension in "+o.Browser+"; not confirmed by the site")
		return "submitted", nil
	case into.Pending != nil:
		return "", fmt.Errorf("%s has a rotation in progress with a different new password: finish it with aba vault rotate first", into.Site())
	}
	into.SetPassword(o.Password, "replaced from the browser")
	into.Changed = o.Seen
	into.Risk = nil
	into.Source = src
	into.Updated = time.Now()
	v.log(into.ID, into.Site(), "password updated from the browser", "approved by you; changed on the site outside ABA")
	return "updated", nil
}

// WriteOffer stores a sealed offer under a unique name (the companion's
// message id, so a replayed message can't be stored twice).
func WriteOffer(vaultPath, id string, b []byte) error {
	if len(b) > maxOfferBytes {
		return errors.New("offer too large")
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return errors.New("bad offer id")
		}
	}
	if len(id) < 16 || len(id) > 64 {
		return errors.New("bad offer id")
	}
	dir := InboxDir(vaultPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if des, _ := os.ReadDir(dir); len(des) >= MaxInbox {
		return fmt.Errorf("the inbox is full (%d waiting): review it with aba vault inbox", MaxInbox)
	}
	// Written under a temporary name and renamed when complete, so the vault
	// never sees (and deletes as damaged) an offer still being written.
	final := filepath.Join(dir, id+".offer")
	if _, err := os.Lstat(final); err == nil {
		return errors.New("already received (replayed message)")
	}
	tmp := filepath.Join(dir, id+".partial")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("already received (replayed message)")
		}
		return err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Link(tmp, final) // fails if it exists: never overwrites
		if werr != nil && !errors.Is(werr, os.ErrExist) {
			// A file system without hard links (FAT): check, then rename.
			if _, err := os.Lstat(final); err == nil {
				werr = os.ErrExist
			} else {
				werr = os.Rename(tmp, final)
			}
		}
	}
	os.Remove(tmp)
	if errors.Is(werr, os.ErrExist) {
		return errors.New("already received (replayed message)")
	}
	return werr
}

// InboxCount is how many offers are waiting (without opening them).
func InboxCount(vaultPath string) int {
	des, _ := os.ReadDir(InboxDir(vaultPath))
	n := 0
	for _, d := range des {
		if strings.HasSuffix(d.Name(), ".offer") {
			n++
		}
	}
	return n
}

// CheckOffer validates an offer's fields (the companion checks before sealing).
func CheckOffer(o Offer) error { return validOffer(o) }
