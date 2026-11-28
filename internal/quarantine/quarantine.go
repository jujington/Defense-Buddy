// Package quarantine takes files out of harm's way and can put them back.
//
// A quarantined file is moved into ABA's admin-only data folder, encrypted
// (AES-256-GCM, a fresh key per file) so it can't be run, opened by
// accident or picked up again by another antivirus, with a record of where
// it was, its fingerprint, size and times, and why. Restoring decrypts it,
// checks the fingerprint matches, and refuses to overwrite anything or to
// restore known malware unless told to. Every action is logged.
package quarantine

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxSize is the largest file quarantine takes: it's held in memory twice
// (plain and encrypted) while quarantined, so this bounds that to ~512 MB.
// Anything larger is better handled by hand.
const MaxSize = 256 << 20

// Item is one quarantined file.
type Item struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"` // where it was
	SHA256   string    `json:"sha256"`
	Size     int64     `json:"size"`
	Mode     uint32    `json:"mode"`
	ModTime  time.Time `json:"modTime"`
	When     time.Time `json:"when"`             // quarantined
	Reason   string    `json:"reason"`           // why, in words
	Family   string    `json:"family,omitempty"` // known malware family, if any
	Known    bool      `json:"known,omitempty"`  // its fingerprint is known malware
	AlertID  string    `json:"alertId,omitempty"`
	Key      string    `json:"key"` // hex AES key (the folder is admin-only; this defangs, it doesn't hide)
	Restored time.Time `json:"restored,omitzero"`
}

// Store is a quarantine folder.
type Store struct{ Dir string }

// Errors a person can act on.
var (
	ErrExists   = errors.New("a file is already at the original place: restore it somewhere else (--to)")
	ErrKnownBad = errors.New("this file's fingerprint is known malware: restoring it needs --force")
	ErrDamaged  = errors.New("the quarantined copy doesn't match its fingerprint: it was damaged, and won't be restored")
	ErrNotFound = errors.New("no such quarantined file")
)

// Put quarantines path. expectSHA, when set, is the fingerprint the file had
// when it was scanned: a file that changed since is refused. The file is
// opened once, locked, and deleted through that handle only after its
// encrypted copy is written and verified (see openLocked).
func (s Store) Put(path, expectSHA, reason, family, alertID string, known bool) (*Item, error) {
	meta, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !meta.Mode().IsRegular() {
		return nil, fmt.Errorf("%s isn't a regular file (a link or folder): refused", path)
	}
	l, err := openLocked(path)
	if err != nil {
		if errors.Is(err, ErrRedirected) {
			return nil, err
		}
		return nil, fmt.Errorf("couldn't open %s for quarantine (is it running? end it first with aba kill): %w", path, err)
	}
	defer l.Close()
	if l.Size() > MaxSize {
		return nil, fmt.Errorf("%s is larger than quarantine takes (%d MB): delete it by hand", path, MaxSize>>20)
	}
	data, err := l.ReadAll(MaxSize)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxSize {
		return nil, fmt.Errorf("%s grew past what quarantine takes: refused", path)
	}
	sum := sha256.Sum256(data)
	if expectSHA != "" && !strings.EqualFold(hex.EncodeToString(sum[:]), expectSHA) {
		return nil, ErrChanged
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	sealed, err := seal(key, data)
	if err != nil {
		return nil, err
	}
	abs, _ := filepath.Abs(path)
	it := &Item{ID: newID(), Path: abs, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)), Mode: uint32(meta.Mode().Perm()),
		ModTime: meta.ModTime(), When: time.Now(), Reason: reason, Family: family, Known: known, AlertID: alertID, Key: hex.EncodeToString(key)}
	dir := filepath.Join(s.Dir, it.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), sealed, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	// Verify the copy before the original goes.
	if back, err := s.open(it); err != nil || !bytes.Equal(back, data) {
		os.RemoveAll(dir)
		return nil, errors.New("the quarantined copy didn't verify: the original was left where it is")
	}
	if err := writeJSON(filepath.Join(dir, "item.json"), it); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if err := l.Delete(); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("couldn't remove %s (is it running? end it first): %w", path, err)
	}
	s.log("quarantine", it, "")
	return it, nil
}

// List returns every quarantined file, newest first.
func (s Store) List() ([]*Item, error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Item
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if it, err := s.Get(e.Name()); err == nil {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].When.After(out[j].When) })
	return out, nil
}

// Get finds an item by its ID (or a unique start of it).
func (s Store) Get(id string) (*Item, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, `/\.`) {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, id, "item.json"))
	if err != nil {
		ents, _ := os.ReadDir(s.Dir)
		var match string
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), id) {
				if match != "" {
					return nil, fmt.Errorf("%q matches more than one quarantined file", id)
				}
				match = e.Name()
			}
		}
		if match == "" {
			return nil, ErrNotFound
		}
		return s.Get(match)
	}
	var it Item
	if err := json.Unmarshal(b, &it); err != nil {
		return nil, err
	}
	return &it, nil
}

// Verify checks that a quarantined copy still decrypts to its fingerprint.
func (s Store) Verify(it *Item) error {
	data, err := s.open(it)
	if err != nil {
		return ErrDamaged
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != it.SHA256 {
		return ErrDamaged
	}
	return nil
}

// Restore puts a file back where it was (or at to). It never overwrites,
// and needs force for known malware.
func (s Store) Restore(id, to string, force bool) (string, error) {
	it, err := s.Get(id)
	if err != nil {
		return "", err
	}
	if it.Known && !force {
		return "", ErrKnownBad
	}
	dest := it.Path
	if to != "" {
		dest = to
		if fi, err := os.Stat(to); err == nil && fi.IsDir() {
			dest = filepath.Join(to, filepath.Base(it.Path))
		}
	}
	if _, err := os.Lstat(dest); err == nil {
		return "", ErrExists
	}
	data, err := s.open(it)
	if err != nil {
		return "", ErrDamaged
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != it.SHA256 {
		return "", ErrDamaged
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(it.Mode)|0o600)
	if err != nil {
		return "", err
	}
	// A junction in the folder path would send the write elsewhere: check
	// where it landed before writing anything into it.
	if err := checkCreated(f, dest); err != nil {
		discardCreated(f, dest)
		return "", ErrRedirected
	}
	if _, err := f.Write(data); err != nil {
		discardCreated(f, dest)
		return "", err
	}
	f.Close()
	os.Chtimes(dest, it.ModTime, it.ModTime)
	os.RemoveAll(filepath.Join(s.Dir, it.ID))
	it.Restored = time.Now()
	s.log("restore", it, dest)
	return dest, nil
}

// Delete removes a quarantined file for good.
func (s Store) Delete(id string) (*Item, error) {
	it, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if err := os.RemoveAll(filepath.Join(s.Dir, it.ID)); err != nil {
		return nil, err
	}
	s.log("delete", it, "")
	return it, nil
}

func (s Store) open(it *Item) ([]byte, error) {
	key, err := hex.DecodeString(it.Key)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, it.ID, "data.bin"))
	if err != nil {
		return nil, err
	}
	return unseal(key, b)
}

func seal(key, data []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, data, nil), nil
}

func unseal(key, b []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(b) < g.NonceSize() {
		return nil, errors.New("too short")
	}
	return g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], nil)
}

func gcm(key []byte) (cipher.AEAD, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

func newID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

// LogEntry is one line of the quarantine's log (log.jsonl): every action,
// kept even after the file is restored or deleted.
type LogEntry struct {
	Time   time.Time `json:"time"`
	Action string    `json:"action"` // quarantine | restore | delete
	ID     string    `json:"id"`
	Path   string    `json:"path"`
	SHA256 string    `json:"sha256"`
	Reason string    `json:"reason,omitempty"`
	To     string    `json:"to,omitempty"`
}

func (s Store) log(action string, it *Item, to string) {
	os.MkdirAll(s.Dir, 0o700)
	f, err := os.OpenFile(filepath.Join(s.Dir, "log.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(LogEntry{Time: time.Now(), Action: action, ID: it.ID, Path: it.Path, SHA256: it.SHA256, Reason: it.Reason, To: to})
	f.Write(append(b, '\n'))
}

// Log returns the log, oldest first.
func (s Store) Log() ([]LogEntry, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, "log.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []LogEntry
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e LogEntry
		if json.Unmarshal([]byte(l), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
