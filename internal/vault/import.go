package vault

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
)

// ImportResult says what an import did.
type ImportResult struct {
	Added, Duplicates, NoPassword, Invalid int
}

// Import reads a CSV export made by a browser or password manager (Chrome,
// Edge, Brave, Opera, Firefox, Bitwarden, 1Password and most others) into the
// vault, and saves. It reads only the file it's given.
// Import limits: an export larger than this isn't a password export.
const (
	maxImportBytes   = 64 << 20
	maxImportEntries = 50000
	maxURLLen        = 2048
	maxNameLen       = 512
	maxPasswordLen   = 1024
)

func (v *Vault) Import(r io.Reader) (ImportResult, error) {
	lr := &io.LimitedReader{R: r, N: maxImportBytes + 1}
	br := bufio.NewReader(lr)
	if b, err := br.Peek(3); err == nil && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		br.Discard(3)
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord, cr.LazyQuotes = -1, true
	head, err := cr.Read()
	if err != nil {
		return ImportResult{}, fmt.Errorf("not a readable CSV export: %w", err)
	}
	si, ui, pi := creds.Columns(head)
	ti := creds.TitleColumn(head)
	if pi < 0 {
		return ImportResult{}, errors.New("no password column in this file: export your passwords as CSV")
	}
	if si == ti {
		si = -1 // "name" matched as the site: keep it as the title only
		for i, h := range head {
			if n := strings.ToLower(strings.TrimSpace(h)); n == "url" || n == "login_uri" || n == "website" || n == "origin_url" {
				si = i
			}
		}
	}
	var res ImportResult
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, fmt.Errorf("reading the export: %w", err)
		}
		get := func(i int) string {
			if i < 0 || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		if lr.N <= 0 {
			return res, fmt.Errorf("the file is larger than %d MB: not a password export (nothing was imported)", maxImportBytes>>20)
		}
		if get(pi) == "" {
			res.NoPassword++
			continue
		}
		if len(rec[pi]) > maxPasswordLen || len(get(si)) > maxURLLen || len(get(ui)) > maxNameLen || len(get(ti)) > maxNameLen ||
			strings.ContainsAny(get(si)+get(ui)+get(ti), "\x00\r\n") {
			res.Invalid++
			continue
		}
		if res.Added >= maxImportEntries {
			return res, fmt.Errorf("more than %d logins in one file: nothing was imported (split the export into smaller files)", maxImportEntries)
		}
		if _, err := v.Add(Entry{Title: get(ti), URL: get(si), Username: get(ui), Password: rec[pi], Source: "import"}); err != nil {
			res.Duplicates++
			continue
		}
		res.Added++
	}
	v.log("", "", "imported", fmt.Sprintf("%d logins added from an export", res.Added))
	return res, v.Save()
}
