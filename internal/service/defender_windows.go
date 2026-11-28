package service

import (
	"context"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

var defenderStatus defenderCache

// readDefender asks Defender's own PowerShell module, with a short command
// that's the same every time (readable, nothing encoded).
func readDefender() (Defender, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return Defender{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command",
		"Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,AMRunningMode | ConvertTo-Json -Compress")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return Defender{}, err
	}
	return parseDefender(out)
}

// defenderLine adds Defender's state to the health checks.
func (s *server) defenderLine(add func(name string, ok bool, detail string)) {
	ok, detail := defenderStatus.get(readDefender)
	add("Microsoft Defender", ok, detail)
}
