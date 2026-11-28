package vault

import "errors"

// ErrNoClipboard: this OS isn't supported for copying.
var ErrNoClipboard = errors.New("copying to the clipboard is only supported on Windows: use `aba vault show` instead")

// Check is one result of the clipboard self-test.
type Check struct {
	Name   string
	OK     bool
	Detail string
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
