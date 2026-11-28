package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The freshness record: the highest generation ABA has saved for a vault,
// kept apart from it (in the user's cache folder) and authenticated with a
// key derived from the vault key, so it can't be forged without the master
// password. It turns "an older copy was put back" into an error instead of
// a silent rollback. What it can't do: stop someone with your user rights
// who deletes the record as well (then nothing is known to be newer); that
// needs storage your own account can't write, which a per-user vault doesn't
// have. It's defence against the common cases: a restored backup, a synced
// folder bringing back an old file, a careless copy.

type freshRecord struct {
	Generation uint64 `json:"generation"`
	MAC        string `json:"mac"`
}

func (v *Vault) freshPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	h := sha256.Sum256([]byte(filepath.Clean(v.path)))
	return filepath.Join(dir, "A Better Antivirus", "vault-"+hex.EncodeToString(h[:8])+".fresh")
}

func (v *Vault) freshMAC(gen uint64) string {
	k := sha256.Sum256(append(append([]byte(nil), v.key...), "aba vault freshness"...))
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte(filepath.Clean(v.path) + "\x00" + strconv.FormatUint(gen, 10)))
	return hex.EncodeToString(m.Sum(nil))
}

// readFresh returns the recorded generation, if a valid record exists.
func (v *Vault) readFresh() (uint64, bool) {
	b, err := os.ReadFile(v.freshPath())
	if err != nil {
		return 0, false
	}
	var r freshRecord
	if json.Unmarshal(b, &r) != nil || !hmac.Equal([]byte(r.MAC), []byte(v.freshMAC(r.Generation))) {
		return 0, false // damaged or forged: not trusted, and not fatal
	}
	return r.Generation, true
}

func (v *Vault) writeFresh() {
	if seen, ok := v.readFresh(); ok && seen > v.gen {
		return
	}
	b, _ := json.Marshal(freshRecord{Generation: v.gen, MAC: v.freshMAC(v.gen)})
	p := v.freshPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if os.WriteFile(p+".tmp", b, 0o600) == nil {
		ReplaceFile(p+".tmp", p)
	}
}

// Generation is how many times this vault has been saved.
func (v *Vault) Generation() uint64 { return v.gen }

// ErrCurrentUnreadable: restore-backup found the current vault doesn't open.
var ErrCurrentUnreadable = errors.New("the current vault doesn't open with this password (it's damaged, or uses a different master password)")

// LockFile takes the same kind of lock for other files (the companion's
// settings): exclusive across processes, released if the process dies.
func LockFile(p string) (func(), error) { return lockFile(p) }

// RestoreBackup puts vault.aba.bak back, deliberately: it must open with the
// master password (so it's genuine and untampered), the current vault is
// kept beside it as vault.aba.replaced-<time>, and the restored one is saved
// as a NEW generation, so nothing looks older than it is afterwards.
//
// If the current vault doesn't open (damaged, or under another master
// password: the two can't be told apart), it's refused unless evenIfDamaged
// is set; then its file is still kept aside, byte for byte, never deleted.
func RestoreBackup(path string, master []byte, evenIfDamaged bool) (*Vault, string, error) {
	bak, err := OpenOlder(path+".bak", master)
	if err != nil {
		return nil, "", fmt.Errorf("the backup can't be used: %w", err)
	}
	cur, err := OpenOlder(path, master)
	if err != nil {
		if !evenIfDamaged {
			bak.Lock()
			return nil, "", ErrCurrentUnreadable
		}
		// Take the backup over as this vault: above any generation seen, and
		// replacing whatever generation the damaged file claims.
		cur = bak
		cur.path = path
		cur.gen, _ = readGeneration(path)
		if seen, ok := cur.readFresh(); ok {
			cur.floor = max(cur.floor, seen)
		}
	}
	kept := fmt.Sprintf("%s.replaced-%s", path, time.Now().Format("20060102-150405"))
	b, err := os.ReadFile(path)
	if err == nil {
		err = os.WriteFile(kept, b, 0o600)
	}
	if err != nil {
		bak.Lock()
		cur.Lock()
		return nil, "", fmt.Errorf("couldn't keep the current vault aside, so nothing was restored: %w", err)
	}
	// Save the backup's contents as the next generation of this vault.
	if cur != bak {
		cur.b, cur.kdf, cur.key = bak.b, bak.kdf, bak.key
		bak.key = nil
	}
	cur.log("", "", "backup restored", "previous vault kept as "+filepath.Base(kept))
	if err := cur.Save(); err != nil {
		return nil, "", err
	}
	return cur, kept, nil
}
