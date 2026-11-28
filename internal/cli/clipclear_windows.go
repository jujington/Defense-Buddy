package cli

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// startClipboardClear leaves a detached, windowless copy of ABA to clear the
// clipboard after d, if nothing else was copied meanwhile.
func startClipboardClear(seq uint32, d time.Duration) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "vault", "clear-clipboard", fmt.Sprint(seq), fmt.Sprint(int(d.Seconds())))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS}
	return cmd.Start()
}
