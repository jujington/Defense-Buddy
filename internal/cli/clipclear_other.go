//go:build !windows

package cli

import "time"

func startClipboardClear(uint32, time.Duration) error { return nil }
