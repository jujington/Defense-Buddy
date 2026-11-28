package creds

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

// An audit reads a passwords export the person made themselves (Chrome,
// Edge, Brave, Opera, Firefox, Bitwarden, 1Password and most password managers
// export CSV), checks every password here, and reports by site and user name.
// No password is ever printed, stored, logged or sent: at most the first 5
// characters of its SHA-1, for the range check.

// Entry is one saved login's result.
type Entry struct {
	Site     string   `json:"site"`
	Username string   `json:"username"`
	Strength Strength `json:"strength"`
	// Reused is how many other entries in the export use the same password.
	Reused int `json:"reused"`
	// Pwned is how many times the password appears in Pwned Passwords; -1
	// when it wasn't checked (offline, or the check failed).
	Pwned int `json:"pwned"`
}

// Urgent: known to criminals, or reused somewhere else too.
func (e Entry) Urgent() bool { return e.Pwned > 0 }

// Report is a whole audit.
type Report struct {
	Entries []Entry `json:"entries"`
	Skipped int     `json:"skipped"` // rows with no password (passkeys, notes)
	// Checked: the Pwned Passwords check ran for every password; CheckErr
	// says why not, when it didn't.
	Checked  bool   `json:"checked"`
	CheckErr string `json:"checkErr,omitempty"`
}

// Counts summarises a report.
func (r Report) Counts() (pwned, reused, weak int) {
	for _, e := range r.Entries {
		if e.Pwned > 0 {
			pwned++
		}
		if e.Reused > 0 {
			reused++
		}
		if e.Strength.Rating == Weak {
			weak++
		}
	}
	return
}

// column names exports use, lower case.
var (
	siteCols = []string{"url", "origin_url", "login_uri", "website", "web site", "address", "uri", "hostname", "name", "title"}
	userCols = []string{"username", "login_username", "user", "user name", "login", "email", "e-mail", "account"}
	passCols = []string{"password", "login_password", "pass", "passwd"}
)

// Audit reads a CSV export from r. With pw nil, the Pwned Passwords check is
// skipped (everything else is offline anyway).
func Audit(ctx context.Context, r io.Reader, pw *Pwned) (Report, error) {
	br := bufio.NewReader(r)
	if b, err := br.Peek(3); err == nil && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		br.Discard(3) // Firefox's export starts with a byte order mark
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	head, err := cr.Read()
	if err != nil {
		return Report{}, fmt.Errorf("not a readable CSV export: %w", err)
	}
	si, ui, pi := Columns(head)
	if pi < 0 {
		return Report{}, errors.New("no password column in this file: export your passwords from the browser or password manager as CSV")
	}
	type row struct {
		e    Entry
		same [32]byte
		sha1 string
	}
	var rows []row
	var rep Report
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Report{}, fmt.Errorf("reading the export: %w", err)
		}
		if pi >= len(rec) || rec[pi] == "" {
			rep.Skipped++
			continue
		}
		p := []byte(rec[pi])
		rec[pi] = ""
		e := Entry{Site: site(field(rec, si)), Username: field(rec, ui), Strength: Assess(p), Pwned: -1}
		rows = append(rows, row{e: e, same: sha256.Sum256(p), sha1: Hash(p)})
		Wipe(p)
	}
	// Reuse: the same password on more than one entry.
	groups := map[[32]byte]int{}
	for _, r := range rows {
		groups[r.same]++
	}
	rep.Checked = pw != nil
	if pw != nil {
		pw.Cached()
		defer pw.Forget()
	}
	for i := range rows {
		rows[i].e.Reused = groups[rows[i].same] - 1
		if pw != nil && rep.CheckErr == "" {
			n, err := pw.CountHash(ctx, rows[i].sha1)
			if err != nil {
				rep.Checked, rep.CheckErr = false, err.Error()
			} else {
				rows[i].e.Pwned = n
			}
		}
		rows[i].sha1 = ""
		rep.Entries = append(rep.Entries, rows[i].e)
	}
	sort.SliceStable(rep.Entries, func(i, j int) bool { return rank(rep.Entries[i]) < rank(rep.Entries[j]) })
	return rep, nil
}

func rank(e Entry) int {
	switch {
	case e.Pwned > 0:
		return 0
	case e.Reused > 0 && e.Strength.Rating == Weak:
		return 1
	case e.Reused > 0:
		return 2
	case e.Strength.Rating == Weak:
		return 3
	case e.Strength.Rating == Fair:
		return 4
	}
	return 5
}

func field(rec []string, i int) string {
	if i < 0 || i >= len(rec) {
		return ""
	}
	return strings.TrimSpace(rec[i])
}

// site shortens a URL to its host ("https://accounts.google.com/signin" ->
// accounts.google.com); anything else is kept as written.
func site(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return strings.TrimPrefix(u.Hostname(), "www.")
	}
	return s
}

// Shred overwrites a file with zeros, then deletes it: the export holds every
// password in plain text. On an SSD, in a synced folder (OneDrive) or in a
// backup, copies may remain that this can't reach; the caller says so.
func Shred(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	zero := make([]byte, 64<<10)
	for left := fi.Size(); left > 0; {
		n := int64(len(zero))
		if left < n {
			n = left
		}
		if _, err := f.Write(zero[:n]); err != nil {
			f.Close()
			return err
		}
		left -= n
	}
	f.Sync()
	f.Close()
	return os.Remove(path)
}

// Columns finds the site, user name and password columns of an export's
// header (-1 when absent). Exports name them differently: Chrome "url",
// Firefox "url", Bitwarden "login_uri", 1Password "Url"…
func Columns(head []string) (site, user, pass int) {
	idx := func(names []string) int {
		for _, n := range names {
			for i, h := range head {
				if strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")), n) {
					return i
				}
			}
		}
		return -1
	}
	return idx(siteCols), idx(userCols), idx(passCols)
}

// TitleColumn finds an export's name/title column (-1 when absent).
func TitleColumn(head []string) int {
	for i, h := range head {
		if n := strings.ToLower(strings.TrimSpace(h)); n == "name" || n == "title" {
			return i
		}
	}
	return -1
}
