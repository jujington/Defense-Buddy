package precursor

import (
	"encoding/base64"
	"testing"
	"unicode/utf16"
)

func enc(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// Commands ransomware families have used (as documented in public incident
// reports), and the rule each must hit.
func TestRansomwareCommands(t *testing.T) {
	for cmd, rule := range map[string]string{
		`vssadmin.exe Delete Shadows /All /Quiet`:                                                                        ShadowDelete,
		`"C:\Windows\System32\vssadmin.exe" delete shadows /all /quiet`:                                                  ShadowDelete,
		`cmd.exe /c vssadmin delete shadows /all /quiet & wmic shadowcopy delete`:                                        ShadowDelete,
		`wmic SHADOWCOPY DELETE`:                                                                                         ShadowDelete,
		`wmic.exe shadowcopy where "ID='{x}'" delete`:                                                                    ShadowDelete,
		`vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB`:                                                    ShadowStarve,
		`vssadmin resize shadowstorage /for=c: /on=c: /maxsize=1%`:                                                       ShadowStarve,
		`powershell -c "Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}"`:                                 ShadowDelete,
		`powershell.exe Get-CimInstance Win32_ShadowCopy | Remove-CimInstance`:                                           ShadowDelete,
		"powershell.exe -nop -w hidden -enc " + enc(`Get-WmiObject Win32_ShadowCopy | % {$_.Delete()}`):                  ShadowDelete,
		`wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0`:                                                               BackupCatalog,
		`wbadmin delete catalog -quiet`:                                                                                  BackupCatalog,
		`bcdedit /set {default} recoveryenabled No`:                                                                      RecoveryOff,
		`bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures`:                                                  RecoveryOff,
		`cmd /c "bcdedit /set {default} recoveryenabled no & bcdedit /set {default} bootstatuspolicy ignoreallfailures"`: RecoveryOff,
		`wevtutil cl Security`:                                           EventLogsClear,
		`wevtutil.exe clear-log System`:                                  EventLogsClear,
		`powershell Clear-EventLog -LogName Application,System,Security`: EventLogsClear,
	} {
		m := Check(cmd)
		if m == nil || m.Rule != rule {
			t.Errorf("%s: %+v, want %s", cmd, m, rule)
		}
	}
}

// What administrators and Windows itself run: none of it may match.
func TestLegitimateCommands(t *testing.T) {
	for _, cmd := range []string{
		`vssadmin list shadows`,
		`vssadmin list shadowstorage`,
		`vssadmin resize shadowstorage /for=c: /on=c: /maxsize=20GB`,
		`vssadmin resize shadowstorage /for=c: /on=c: /maxsize=10%`,
		`vssadmin create shadow /for=C:`,
		`wmic shadowcopy list brief`,
		`wmic process where name="notepad.exe" delete`,
		`wbadmin get versions`,
		`wbadmin start backup -backupTarget:E: -include:C: -quiet`,
		`bcdedit /enum`,
		`bcdedit /set {current} description "Windows 11"`,
		`wevtutil qe Security /c:5`,
		`wevtutil gl System`,
		`powershell Get-WmiObject Win32_ShadowCopy`,
		`powershell -c "Get-ChildItem C:\temp | Remove-Item"`,
		`cmd /c del /q C:\Users\u\AppData\Local\Temp\*.tmp`,
		`"C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe"`,
		``,
	} {
		if m := Check(cmd); m != nil {
			t.Errorf("legitimate command matched %+v: %s", m, cmd)
		}
	}
}

func FuzzCheck(f *testing.F) {
	f.Add(`vssadmin delete shadows /all`)
	f.Add(`vssadmin resize shadowstorage /maxsize=99999999999999999999`)
	f.Fuzz(func(t *testing.T, s string) { Check(s) })
}
