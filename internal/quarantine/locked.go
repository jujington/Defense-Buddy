package quarantine

import (
	"errors"
	"path/filepath"
	"strings"
)

// A file that malware controls can be swapped between the moment ABA checks
// it and the moment ABA, running as administrator, deletes it: replaced by a
// link, or its folder by a junction into C:\Windows. Deleting "the same
// path" would then delete whatever the link points at. So quarantine opens
// the file once (openLocked), refuses links, checks the handle really is the
// file at that path, reads and fingerprints it through the handle, and
// deletes it through the same handle. On Windows nobody else can open it
// meanwhile.

// ErrRedirected: the path leads somewhere else than it says.
var ErrRedirected = errors.New("the path goes through a link or junction to somewhere else: refused (a file can't be swapped under ABA)")

// ErrChanged: the file isn't the one that was scanned.
var ErrChanged = errors.New("the file changed since it was scanned: refused (scan it again)")

// samePath compares the path a handle really has with the one asked for.
func samePath(final, want string) bool {
	norm := func(p string) string {
		p = strings.TrimPrefix(strings.TrimPrefix(p, `\\?\`), `\??\`)
		return strings.ToLower(filepath.Clean(p))
	}
	return norm(final) == norm(want)
}
