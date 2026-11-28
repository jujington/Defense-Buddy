package vault

import (
	"os"
	"runtime"
	"time"
)

// ReplaceFile renames from over to. On Windows a rename over a file fails
// while another process has it open without delete sharing: another ABA
// window reading the vault, or Defender scanning the new file. Those last
// milliseconds, so it's retried for up to 2 seconds before giving up.
func ReplaceFile(from, to string) error {
	err := os.Rename(from, to)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	for i := 0; i < 40; i++ {
		time.Sleep(50 * time.Millisecond)
		if err = os.Rename(from, to); err == nil {
			return nil
		}
	}
	return err
}
