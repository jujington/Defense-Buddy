package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BazaarRecent is MalwareBazaar's export of the last 48 hours of samples.
// Since 21 October 2026 abuse.ch exports need a (free) Auth-Key, which goes
// in the address. abuse.ch asks that it's not fetched more than every 5
// minutes; ABA fetches it at most twice a day.
var BazaarRecent = "https://mb-api.abuse.ch/v2/files/exports/%s/recent.csv"

// SourceBazaar is the source name the recent export is recorded under.
const SourceBazaar = "MalwareBazaar (abuse.ch), recent additions"

// ErrNoKey: no abuse.ch Auth-Key yet.
var ErrNoKey = errors.New("no abuse.ch Auth-Key yet: get a free one at https://auth.abuse.ch/, then `aba intel key`")

// FetchRecent downloads and parses MalwareBazaar's recent export.
func FetchRecent(ctx context.Context, c *http.Client, key string) ([]Entry, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, ErrNoKey
	}
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(BazaarRecent, url.PathEscape(key)), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "A-Better-Antivirus")
	resp, err := c.Do(req)
	if err != nil {
		// The key is in the address: never let it into a message.
		return nil, errors.New("MalwareBazaar: couldn't connect: " + strings.ReplaceAll(err.Error(), key, "<key>"))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errors.New("MalwareBazaar refused the Auth-Key: check it at https://auth.abuse.ch/ and set it again with `aba intel key`")
	default:
		return nil, fmt.Errorf("MalwareBazaar: HTTP %d", resp.StatusCode)
	}
	return Parse(io.LimitReader(resp.Body, 256<<20))
}

// UpdateRecent fetches MalwareBazaar's recent export into the database in
// dir. It returns how many fingerprints were new and how many there are.
func UpdateRecent(ctx context.Context, dir, key string) (added, total int, err error) {
	entries, err := FetchRecent(ctx, nil, key)
	if err != nil {
		return 0, 0, err
	}
	err = WithLock(dir, func() error {
		db, err := Open(dir)
		if err != nil {
			return err
		}
		added = db.Add(SourceBazaar, entries, time.Now())
		total = db.Len()
		return db.Save()
	})
	return added, total, err
}
