package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// lockFile takes an exclusive lock for a save, using the operating system's
// own file locking (flock on Linux and macOS, LockFileEx on Windows) on a
// lock file that stays in place. Two processes can never hold it at once,
// and a process that crashes mid-save releases it with its handles: there's
// no "stale lock" to judge or take over. It waits up to 10 s (a save takes
// milliseconds).
func lockFile(p string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
		if err == nil {
			if err = tryLock(f); err == nil {
				return func() { unlock(f); f.Close() }, nil
			}
			f.Close()
		}
		if !errors.Is(err, errBusy) && !sharingViolation(err) {
			return nil, fmt.Errorf("can't lock the vault for saving: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, errors.New("another ABA window is saving the vault: try again")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

var lockWait = 10 * time.Second

// errBusy: someone else holds the lock.
var errBusy = errors.New("locked by another process")
