// Package intel is ABA's local threat intelligence: SHA-256 fingerprints of
// known malware, with the family name when the source gives one. It's kept
// on this PC (in ABA's admin-only data folder) and looked up there: a scan
// never sends a file, or its hash, anywhere.
//
// Sources: abuse.ch MalwareBazaar's exports (the recent one is fetched with
// the person's free abuse.ch Auth-Key; a full dump can be imported by
// hand), or any list of SHA-256 hashes. Every source records when it was
// last updated, and every match says which source and how fresh it was.
package intel

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// record is one fingerprint: the hash and an index into the family names.
type record struct {
	hash   [32]byte
	family uint16
}

const recSize = 34

// DB is the local database.
type DB struct {
	dir      string
	recs     []record // sorted by hash
	Families []string `json:"families"`
	Meta     Meta     `json:"-"`
}

// Meta describes what's in the database and how fresh it is.
type Meta struct {
	Total   int       `json:"total"`
	Sources []Source  `json:"sources"`
	Updated time.Time `json:"updated,omitzero"`
}

// Source is one place fingerprints came from.
type Source struct {
	Name    string    `json:"name"`
	Added   int       `json:"added"` // fingerprints it contributed (new ones)
	Updated time.Time `json:"updated"`
	Note    string    `json:"note,omitempty"`
}

// Hit is a match.
type Hit struct {
	SHA256  string    `json:"sha256"`
	Family  string    `json:"family,omitempty"`
	Updated time.Time `json:"updated"` // how fresh the database was
}

// Open loads the database in dir (an empty one if there's none yet).
func Open(dir string) (*DB, error) {
	db := &DB{dir: dir}
	if b, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		json.Unmarshal(b, &db.Meta)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "families.json")); err == nil {
		json.Unmarshal(b, &db.Families)
	}
	b, err := os.ReadFile(filepath.Join(dir, "sha256.bin"))
	if errors.Is(err, os.ErrNotExist) {
		return db, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b)%recSize != 0 {
		return nil, errors.New("the threat intelligence database is damaged: run `aba intel update` or import it again")
	}
	db.recs = make([]record, len(b)/recSize)
	for i := range db.recs {
		copy(db.recs[i].hash[:], b[i*recSize:])
		db.recs[i].family = binary.LittleEndian.Uint16(b[i*recSize+32:])
	}
	return db, nil
}

// Len is how many fingerprints it holds.
func (db *DB) Len() int { return len(db.recs) }

// Lookup finds a SHA-256 (hex).
func (db *DB) Lookup(sha string) (Hit, bool) {
	var h [32]byte
	if b, err := hex.DecodeString(strings.TrimSpace(sha)); err != nil || len(b) != 32 {
		return Hit{}, false
	} else {
		copy(h[:], b)
	}
	i := sort.Search(len(db.recs), func(i int) bool { return bytes.Compare(db.recs[i].hash[:], h[:]) >= 0 })
	if i == len(db.recs) || db.recs[i].hash != h {
		return Hit{}, false
	}
	hit := Hit{SHA256: strings.ToLower(sha), Updated: db.Meta.Updated}
	if f := int(db.recs[i].family); f > 0 && f <= len(db.Families) {
		hit.Family = db.Families[f-1]
	}
	return hit, true
}

// Entry is one fingerprint to add.
type Entry struct {
	SHA256 string
	Family string
}

// Add merges entries from source into the database (in memory; Save writes
// it). It returns how many were new.
func (db *DB) Add(source string, entries []Entry, at time.Time) int {
	fam := map[string]uint16{}
	for i, f := range db.Families {
		fam[f] = uint16(i + 1)
	}
	have := make(map[[32]byte]int, len(db.recs))
	for i, r := range db.recs {
		have[r.hash] = i
	}
	added := 0
	for _, e := range entries {
		b, err := hex.DecodeString(strings.TrimSpace(e.SHA256))
		if err != nil || len(b) != 32 {
			continue
		}
		var h [32]byte
		copy(h[:], b)
		var fi uint16
		if f := cleanFamily(e.Family); f != "" {
			if fi = fam[f]; fi == 0 && len(db.Families) < 65000 {
				db.Families = append(db.Families, f)
				fi = uint16(len(db.Families))
				fam[f] = fi
			}
		}
		if i, ok := have[h]; ok {
			if db.recs[i].family == 0 {
				db.recs[i].family = fi // a name for one that had none
			}
			continue
		}
		have[h] = len(db.recs)
		db.recs = append(db.recs, record{hash: h, family: fi})
		added++
	}
	sort.Slice(db.recs, func(i, j int) bool { return bytes.Compare(db.recs[i].hash[:], db.recs[j].hash[:]) < 0 })
	found := false
	for i := range db.Meta.Sources {
		if db.Meta.Sources[i].Name == source {
			db.Meta.Sources[i].Added += added
			db.Meta.Sources[i].Updated = at
			found = true
		}
	}
	if !found {
		db.Meta.Sources = append(db.Meta.Sources, Source{Name: source, Added: added, Updated: at})
	}
	db.Meta.Total, db.Meta.Updated = len(db.recs), at
	return added
}

func cleanFamily(f string) string {
	f = strings.TrimSpace(strings.Trim(f, `"`))
	if f == "" || strings.EqualFold(f, "n/a") || len(f) > 64 {
		return ""
	}
	return f
}

// Save writes the database atomically.
func (db *DB) Save() error {
	if err := os.MkdirAll(db.dir, 0o700); err != nil {
		return err
	}
	b := make([]byte, len(db.recs)*recSize)
	for i, r := range db.recs {
		copy(b[i*recSize:], r.hash[:])
		binary.LittleEndian.PutUint16(b[i*recSize+32:], r.family)
	}
	// Families first: the list only ever grows, so if writing stops half-way,
	// the fingerprints on disk still point at the right names.
	fj, _ := json.Marshal(db.Families)
	if err := writeAtomic(filepath.Join(db.dir, "families.json"), fj); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(db.dir, "sha256.bin"), b); err != nil {
		return err
	}
	mj, _ := json.MarshalIndent(db.Meta, "", "  ")
	return writeAtomic(filepath.Join(db.dir, "meta.json"), mj)
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Parse reads fingerprints from r: a MalwareBazaar CSV export (comment
// lines start with #, one names the columns) or a plain list of SHA-256
// hashes (one per line, anything after the hash ignored).
func Parse(r io.Reader) ([]Entry, error) {
	br := bufio.NewReader(r)
	var out []Entry
	shaCol, famCol := -1, -1
	var lines []string
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if h := strings.TrimSpace(strings.TrimPrefix(line, "#")); strings.Contains(h, "sha256_hash") {
				cols, err := csv.NewReader(strings.NewReader(h)).Read()
				if err == nil {
					for i, c := range cols {
						switch strings.TrimSpace(c) {
						case "sha256_hash":
							shaCol = i
						case "signature":
							famCol = i
						}
					}
				}
			}
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, line := range lines {
		if shaCol >= 0 {
			cr := csv.NewReader(strings.NewReader(line))
			cr.LazyQuotes = true
			rec, err := cr.Read()
			if err != nil || shaCol >= len(rec) {
				continue
			}
			e := Entry{SHA256: strings.TrimSpace(rec[shaCol])}
			if famCol >= 0 && famCol < len(rec) {
				e.Family = rec[famCol]
			}
			out = append(out, e)
			continue
		}
		f := strings.FieldsFunc(line, func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\t' || c == '"' })
		if len(f) > 0 && len(f[0]) == 64 {
			e := Entry{SHA256: f[0]}
			if len(f) > 1 {
				e.Family = f[1]
			}
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no SHA-256 fingerprints found (expected a MalwareBazaar CSV export or one hash per line)")
	}
	return out, nil
}

// Age says how old the database is, in words, for every place that shows a
// result from it.
func (m Meta) Age(now time.Time) string {
	if m.Updated.IsZero() {
		return "never updated"
	}
	d := now.Sub(m.Updated)
	switch {
	case d < time.Hour:
		return "updated less than an hour ago"
	case d < 48*time.Hour:
		return fmt.Sprintf("updated %d hours ago", int(d.Hours()))
	}
	return fmt.Sprintf("updated %d days ago", int(d.Hours()/24))
}

// Stale: older than a week, when new malware outnumbers what it knows.
func (m Meta) Stale(now time.Time) bool {
	return m.Updated.IsZero() || now.Sub(m.Updated) > 7*24*time.Hour
}

// WithLock runs fn while holding the database's lock, so the service's
// update and a manual import never write at the same time. A lock older
// than 10 minutes is a crashed writer's and is taken over.
func WithLock(dir string, fn func() error) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock := filepath.Join(dir, "update.lock")
	deadline := time.Now().Add(2 * time.Minute)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			defer os.Remove(lock)
			return fn()
		}
		if fi, serr := os.Stat(lock); serr == nil && time.Since(fi.ModTime()) > 10*time.Minute {
			os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("another update of the threat intelligence is running: try again in a minute")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
