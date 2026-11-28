package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	h1 = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"
	h2 = "a3f5b0e1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9"
	h3 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

// The shape of MalwareBazaar's CSV exports.
const bazaarCSV = `################################################################
# MalwareBazaar full data dump (CSV)                           #
################################################################
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
"2026-11-26 10:00:01","` + h1 + `","md5","sha1","abuse_ch","setup.exe","exe","application/x-dosexec","LummaStealer","n/a","62.1","imphash","ssdeep","tlsh"
"2026-11-26 10:00:02","` + h2 + `","md5","sha1","someone","doc.zip","zip","application/zip","n/a","n/a","n/a","n/a","n/a","n/a"
# end
`

func TestParseImportLookup(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil || db.Len() != 0 {
		t.Fatalf("empty open: %v %d", err, db.Len())
	}
	entries, err := Parse(strings.NewReader(bazaarCSV))
	if err != nil || len(entries) != 2 || entries[0].Family != "LummaStealer" {
		t.Fatalf("parse: %+v %v", entries, err)
	}
	now := time.Now()
	if n := db.Add(SourceBazaar, entries, now); n != 2 {
		t.Fatalf("added %d", n)
	}
	// A plain list adds one new, and doesn't duplicate.
	list, _ := Parse(strings.NewReader("# my list\n" + strings.ToUpper(h1) + "\n" + h3 + " ;Vidar\n"))
	if n := db.Add("my list", list, now); n != 1 {
		t.Fatalf("added %d from the list", n)
	}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(dir)
	if err != nil || db2.Len() != 3 || db2.Meta.Total != 3 || len(db2.Meta.Sources) != 2 {
		t.Fatalf("reopen: %v %d %+v", err, db2.Len(), db2.Meta)
	}
	if hit, ok := db2.Lookup(strings.ToUpper(h1)); !ok || hit.Family != "LummaStealer" {
		t.Fatalf("lookup h1: %+v %v", hit, ok)
	}
	if hit, ok := db2.Lookup(h3); !ok || hit.Family != "Vidar" {
		t.Fatalf("lookup h3: %+v %v", hit, ok)
	}
	if hit, ok := db2.Lookup(h2); !ok || hit.Family != "" {
		t.Fatalf("lookup h2 (n/a family): %+v %v", hit, ok)
	}
	if _, ok := db2.Lookup("0000000000000000000000000000000000000000000000000000000000000000"); ok {
		t.Fatal("unknown hash found")
	}
	if _, ok := db2.Lookup("not a hash"); ok {
		t.Fatal("garbage found")
	}
	if _, err := Parse(strings.NewReader("hello\nworld\n")); err == nil {
		t.Fatal("a file with no hashes was accepted")
	}
}

func TestAge(t *testing.T) {
	now := time.Now()
	if (Meta{}).Age(now) != "never updated" || !(Meta{}).Stale(now) {
		t.Fatal("empty")
	}
	m := Meta{Updated: now.Add(-3 * time.Hour)}
	if m.Age(now) != "updated 3 hours ago" || m.Stale(now) {
		t.Fatalf("%s", m.Age(now))
	}
	m.Updated = now.Add(-10 * 24 * time.Hour)
	if m.Age(now) != "updated 10 days ago" || !m.Stale(now) {
		t.Fatalf("%s", m.Age(now))
	}
}

func TestFetchRecentNeverLeaksTheKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/good-key/recent.csv") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(bazaarCSV))
	}))
	defer srv.Close()
	old := BazaarRecent
	BazaarRecent = srv.URL + "/v2/files/exports/%s/recent.csv"
	defer func() { BazaarRecent = old }()
	if e, err := FetchRecent(context.Background(), srv.Client(), "good-key"); err != nil || len(e) != 2 {
		t.Fatalf("fetch: %d %v", len(e), err)
	}
	if _, err := FetchRecent(context.Background(), srv.Client(), "bad-key"); err == nil || strings.Contains(err.Error(), "bad-key") {
		t.Fatalf("bad key: %v", err)
	}
	if _, err := FetchRecent(context.Background(), srv.Client(), ""); err != ErrNoKey {
		t.Fatalf("no key: %v", err)
	}
	BazaarRecent = "http://127.0.0.1:1/%s"
	if _, err := FetchRecent(context.Background(), srv.Client(), "secret-key-123"); err == nil || strings.Contains(err.Error(), "secret-key-123") {
		t.Fatalf("connection error leaks the key: %v", err)
	}
}

func TestConcurrentWritersDontCorrupt(t *testing.T) {
	dir := t.TempDir()
	done := make(chan error, 8)
	for w := 0; w < 8; w++ {
		go func(w int) {
			done <- WithLock(dir, func() error {
				db, err := Open(dir)
				if err != nil {
					return err
				}
				var e []Entry
				for i := 0; i < 200; i++ {
					e = append(e, Entry{SHA256: fmt.Sprintf("%02x%062x", w, i), Family: fmt.Sprintf("Fam%d", w)})
				}
				db.Add(fmt.Sprint("w", w), e, time.Now())
				return db.Save()
			})
		}(w)
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	db, err := Open(dir)
	if err != nil || db.Len() != 1600 {
		t.Fatalf("after 8 concurrent writers: %d entries, %v", db.Len(), err)
	}
	for w := 0; w < 8; w++ {
		if h, ok := db.Lookup(fmt.Sprintf("%02x%062x", w, 7)); !ok || h.Family != fmt.Sprintf("Fam%d", w) {
			t.Fatalf("writer %d: %+v %v", w, h, ok)
		}
	}
}

func TestDamagedDatabase(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "sha256.bin"), []byte("not a multiple of 34"), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("a damaged database opened")
	}
}
