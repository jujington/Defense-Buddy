// Package precursor recognises what ransomware runs just before (or while)
// it encrypts: commands that destroy Windows' own ways back. Shadow copies
// (Previous Versions, System Restore) deleted or starved of space, the
// Windows Backup catalog deleted, boot-time recovery switched off, the
// event logs wiped. Ordinary software practically never does any of it;
// administrators occasionally do, by hand, and are told how to say so.
//
// It's a pure function of a command line, so it's tested on any OS. The
// service feeds it the command lines of new processes (see service's
// backup guard).
package precursor

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/autostart"
)

// Match is a command recognised as a precursor.
type Match struct {
	Rule string `json:"rule"` // short ID
	// What says what the command does, in words.
	What string `json:"what"`
}

// Rule IDs.
const (
	ShadowDelete   = "shadow-delete"
	ShadowStarve   = "shadow-resize"
	BackupCatalog  = "backup-delete"
	RecoveryOff    = "recovery-off"
	EventLogsClear = "logs-clear"
)

var (
	reVssDelete  = regexp.MustCompile(`(?i)\bdelete\s+shadows?\b`)
	reVssResize  = regexp.MustCompile(`(?i)\bresize\s+shadowstorage\b.*?/maxsize\s*=\s*(\d+)\s*(b|kb|mb|gb|tb|%)?`)
	reWmicShadow = regexp.MustCompile(`(?i)\bshadowcopy\b.*\bdelete\b`)
	reWbadmin    = regexp.MustCompile(`(?i)\bdelete\s+(catalog|systemstatebackup|backup)\b`)
	reBcdedit    = regexp.MustCompile(`(?i)/set\b.*\b(recoveryenabled\s+(no|off|false|0)|bootstatuspolicy\s+ignoreallfailures)`)
	rePSShadow   = regexp.MustCompile(`(?i)win32_shadowcopy`)
	rePSDelete   = regexp.MustCompile(`(?i)\.delete\s*\(|remove-(cim|wmi)(instance|object)|\bdelete\b`)
	reWevtutil   = regexp.MustCompile(`(?i)(^|\s)(cl|clear-log)\s+\S+`)
	rePSClearLog = regexp.MustCompile(`(?i)\b(clear-eventlog|remove-eventlog)\b|\[system\.diagnostics\.eventing\.reader\.eventlogsession\].*clearlog`)
)

// Programs worth reading the command line of: the rules can only match
// these. Everything else is skipped without reading anything.
var Watched = map[string]bool{
	"vssadmin.exe": true, "wmic.exe": true, "wbadmin.exe": true, "bcdedit.exe": true, "wevtutil.exe": true,
	"diskshadow.exe": true, "powershell.exe": true, "pwsh.exe": true, "cmd.exe": true,
}

// Check says whether cmd destroys a way back, and how.
func Check(cmd string) *Match {
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	text := cmd
	p := autostart.Parse(cmd)
	if p.Inline != "" && p.Inline != cmd {
		text += "\n" + p.Inline // what cmd /c or an encoded PowerShell command runs
	}
	prog := autostart.Base(p.Program)
	inner := autostart.Base(autostart.Parse(p.Inline).Program)
	runs := func(names ...string) bool {
		for _, n := range names {
			if prog == n || prog == strings.TrimSuffix(n, ".exe") || inner == n || inner == strings.TrimSuffix(n, ".exe") ||
				strings.Contains(strings.ToLower(text), strings.TrimSuffix(n, ".exe")) {
				return true
			}
		}
		return false
	}
	switch {
	case runs("vssadmin.exe") && reVssDelete.MatchString(text):
		return &Match{ShadowDelete, "deletes the shadow copies Windows keeps of your files (Previous Versions, System Restore)"}
	case runs("vssadmin.exe") && starves(text):
		return &Match{ShadowStarve, "shrinks the space for shadow copies so far that Windows deletes them"}
	case runs("wmic.exe") && reWmicShadow.MatchString(text):
		return &Match{ShadowDelete, "deletes the shadow copies Windows keeps of your files (through WMIC)"}
	case runs("diskshadow.exe") && reVssDelete.MatchString(text):
		return &Match{ShadowDelete, "deletes the shadow copies Windows keeps of your files (through DiskShadow)"}
	case rePSShadow.MatchString(text) && rePSDelete.MatchString(text):
		return &Match{ShadowDelete, "deletes the shadow copies Windows keeps of your files (through PowerShell)"}
	case runs("wbadmin.exe") && reWbadmin.MatchString(text):
		return &Match{BackupCatalog, "deletes Windows Backup's backups or its list of them"}
	case runs("bcdedit.exe") && reBcdedit.MatchString(text):
		return &Match{RecoveryOff, "switches off Windows' recovery at startup, so the PC can't repair itself"}
	case runs("wevtutil.exe") && reWevtutil.MatchString(afterProg(text, "wevtutil")):
		return &Match{EventLogsClear, "erases Windows' event logs, the record of what happened"}
	case rePSClearLog.MatchString(text):
		return &Match{EventLogsClear, "erases Windows' event logs, the record of what happened"}
	}
	return nil
}

// starves: vssadmin resize shadowstorage /maxsize= small enough that the
// copies are dropped (ransomware uses 401MB or less; 1% or less too).
func starves(text string) bool {
	m := reVssResize.FindStringSubmatch(text)
	if m == nil {
		return false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	switch strings.ToLower(m[2]) {
	case "%":
		return n <= 1
	case "tb":
		return false
	case "gb":
		return n < 1
	case "kb":
		return true
	case "b", "":
		return n < 1<<30
	}
	return n <= 512 // MB
}

func afterProg(text, prog string) string {
	l := strings.ToLower(text)
	if i := strings.Index(l, prog); i >= 0 {
		return text[i+len(prog):]
	}
	return text
}
