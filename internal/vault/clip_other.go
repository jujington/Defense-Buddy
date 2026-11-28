//go:build !windows

package vault

// Copy puts s on the clipboard (Windows only here).
func Copy(s string) (uint32, []string, error) { return 0, nil, ErrNoClipboard }

// ClearIfUnchanged empties the clipboard if nothing was copied since seq.
func ClearIfUnchanged(seq uint32) (bool, error) { return false, ErrNoClipboard }

// SelfTest checks the clipboard handling (Windows only).
func SelfTest() []Check {
	return []Check{{Name: "clipboard", OK: false, Detail: ErrNoClipboard.Error()}}
}
