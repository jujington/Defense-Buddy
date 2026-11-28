//go:build !windows

package autostart

// List reads what starts by itself. Only Windows is read for now: on Linux
// and macOS it returns nothing, and says so.
func List() ([]Entry, []string) {
	return nil, []string{"reading what starts by itself is only done on Windows for now"}
}
