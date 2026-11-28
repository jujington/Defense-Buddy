//go:build windows

package autostart

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Limits, so a PC with an unusual number of tasks or a huge file can't make
// a read take long.
const (
	maxTasks     = 5000
	maxTaskBytes = 1 << 20
	maxLnkBytes  = 1 << 16
	maxFolder    = 500
)

// List reads everything that starts by itself: Run and RunOnce keys (the
// machine's, 64- and 32-bit, and those of everyone signed in), Winlogon,
// the Startup folders, scheduled tasks and services that start
// automatically. Notes say what it couldn't read. It needs administrator
// rights to see everything (the service has them); without, it lists what
// it can.
func List() ([]Entry, []string) {
	l := &lister{sys: systemDir(), win: windowsDir()}
	l.machine()
	l.users()
	l.tasks()
	l.services()
	return l.out, l.notes
}

type lister struct {
	out      []Entry
	notes    []string
	sys, win string
}

type user struct {
	sid, name, profile string
	vars               map[string]string // the user's own folders, for %VAR%
}

func (l *lister) note(s string) { l.notes = append(l.notes, s) }

var runKeys = []string{
	`Software\Microsoft\Windows\CurrentVersion\Run`,
	`Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
}

func (l *lister) machine() {
	keys := append(append([]string(nil), runKeys...),
		`Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`,
		`Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce`)
	off := approved(registry.LOCAL_MACHINE, "")
	for _, k := range keys {
		l.runKey(registry.LOCAL_MACHINE, `HKLM\`, k, nil, off)
	}
	l.winlogon(registry.LOCAL_MACHINE, `HKLM\`, nil)
	if pd := os.Getenv("ProgramData"); pd != "" {
		l.folder(filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs\StartUp`), nil, off)
	}
}

// users reads the hives of everyone signed in (HKEY_USERS has a key for
// each loaded profile). Accounts that aren't signed in aren't loaded, and
// are noted.
func (l *lister) users() {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		l.note("couldn't read the signed-in users' settings: " + err.Error())
		return
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, sid := range names {
		if strings.HasSuffix(sid, "_Classes") || !(strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-")) {
			continue
		}
		u := l.user(sid)
		root := `HKCU\` // as Registry Editor shows it when signed in as them
		off := approved(registry.USERS, sid+`\`)
		for _, rk := range runKeys {
			l.runKey(registry.USERS, root, sid+`\`+rk, u, off)
		}
		l.winlogon(registry.USERS, root, u)
		l.folder(startupFolder(sid, u), u, off)
	}
	l.note("only accounts signed in right now are checked; others' settings aren't loaded")
}

func (l *lister) user(sid string) *user {
	u := &user{sid: sid}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE); err == nil {
		if p, _, err := k.GetStringValue("ProfileImagePath"); err == nil {
			u.profile = expand(p, nil)
		}
		k.Close()
	}
	if s, err := windows.StringToSid(sid); err == nil {
		if acct, dom, _, err := s.LookupAccount(""); err == nil {
			u.name = acct
			if dom != "" {
				u.name = dom + `\` + acct
			}
		}
	}
	if u.profile != "" {
		local, roaming := filepath.Join(u.profile, `AppData\Local`), filepath.Join(u.profile, `AppData\Roaming`)
		u.vars = map[string]string{
			"USERPROFILE": u.profile, "HOMEPATH": strings.TrimPrefix(u.profile, filepath.VolumeName(u.profile)),
			"LOCALAPPDATA": local, "APPDATA": roaming, "TEMP": filepath.Join(local, "Temp"), "TMP": filepath.Join(local, "Temp"),
		}
	}
	return u
}

// approved reads which Run entries and Startup items are switched off in
// Settings > Apps > Startup (StartupApproved): the first byte of each value
// is odd when the entry is off.
func approved(root registry.Key, prefix string) map[string]bool {
	off := map[string]bool{}
	for _, sub := range []string{"Run", "Run32", "StartupFolder"} {
		k, err := registry.OpenKey(root, prefix+`Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\`+sub, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			if b, _, err := k.GetBinaryValue(n); err == nil && len(b) > 0 && b[0]&1 == 1 {
				off[strings.ToLower(n)] = true
			}
		}
		k.Close()
	}
	return off
}

func (l *lister) runKey(root registry.Key, label, path string, u *user, off map[string]bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return // most of these keys don't exist on most PCs
	}
	defer k.Close()
	var changed time.Time
	if st, err := k.Stat(); err == nil {
		changed = st.ModTime()
	}
	names, _ := k.ReadValueNames(-1)
	where := label + strings.TrimPrefix(path, sidPrefix(path))
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil || strings.TrimSpace(v) == "" {
			continue
		}
		cmd := expand(v, u)
		e := l.entry(KindRun, where, n, cmd, u)
		e.Disabled, e.Changed = off[strings.ToLower(n)], changed
		l.out = append(l.out, e)
	}
}

func sidPrefix(p string) string {
	if strings.HasPrefix(p, "S-1-") {
		if i := strings.IndexByte(p, '\\'); i > 0 {
			return p[:i+1]
		}
	}
	return ""
}

// winlogon lists what Winlogon's Shell and Userinit start beyond Windows'
// own explorer.exe and userinit.exe: malware adds itself after a comma.
func (l *lister) winlogon(root registry.Key, label string, u *user) {
	path := `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
	if u != nil {
		path = u.sid + `\` + path
	}
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer k.Close()
	for name, own := range map[string]string{"Shell": "explorer.exe", "Userinit": "userinit.exe"} {
		v, _, err := k.GetStringValue(name)
		if err != nil {
			continue
		}
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			p := Parse(expand(part, u))
			if Base(p.Program) == own && (!strings.ContainsAny(p.Program, `\/`) || under(p.Program, l.win)) {
				continue
			}
			l.out = append(l.out, l.entry(KindWinlogon, label+strings.TrimPrefix(path, sidPrefix(path)), name, expand(part, u), u))
		}
	}
}

func startupFolder(sid string, u *user) string {
	if k, err := registry.OpenKey(registry.USERS, sid+`\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`, registry.QUERY_VALUE); err == nil {
		v, _, err := k.GetStringValue("Startup")
		k.Close()
		if err == nil && v != "" {
			return expand(v, u)
		}
	}
	if u == nil || u.profile == "" {
		return ""
	}
	return filepath.Join(u.profile, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`)
}

func (l *lister) folder(dir string, u *user, off map[string]bool) {
	if dir == "" {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for i, de := range ents {
		if i >= maxFolder {
			l.note("the Startup folder " + dir + " has more files than ABA reads")
			break
		}
		if de.IsDir() || strings.EqualFold(de.Name(), "desktop.ini") {
			continue
		}
		p := filepath.Join(dir, de.Name())
		cmd := `"` + p + `"`
		if strings.EqualFold(filepath.Ext(p), ".lnk") {
			if b, err := readCapped(p, maxLnkBytes); err == nil {
				if s, ok := ReadShortcut(b); ok && s.Target != "" {
					cmd = strings.TrimSpace(`"` + expand(s.Target, u) + `" ` + expand(s.Args, u))
				}
			}
		}
		e := l.entry(KindFolder, dir, de.Name(), cmd, u)
		e.Disabled = off[strings.ToLower(de.Name())]
		if fi, err := de.Info(); err == nil {
			e.Changed = fi.ModTime()
		}
		l.out = append(l.out, e)
	}
}

// taskXML is the part of a scheduled task's definition ABA needs. Tags carry
// no namespace, so they match the Task Scheduler's.
type taskXML struct {
	Settings struct {
		Enabled *bool `xml:"Enabled"`
	} `xml:"Settings"`
	Principals struct {
		Principal []struct {
			UserID string `xml:"UserId"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

// tasks reads the task definitions Task Scheduler keeps as files under
// System32\Tasks (readable by administrators).
func (l *lister) tasks() {
	root := filepath.Join(l.sys, "Tasks")
	users := map[string]*user{}
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // a folder ABA can't read: skip it, keep going
		}
		if d.IsDir() {
			return nil
		}
		if n++; n > maxTasks {
			return fs.SkipAll
		}
		b, err := readCapped(p, maxTaskBytes)
		if err != nil {
			return nil
		}
		var t taskXML
		dec := xml.NewDecoder(bytes.NewReader(toUTF8(b)))
		dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
		if dec.Decode(&t) != nil {
			return nil
		}
		var u *user
		if len(t.Principals.Principal) > 0 {
			id := t.Principals.Principal[0].UserID
			if id != "" && !strings.HasPrefix(id, "S-1-") {
				// A task can name its account instead of its SID.
				if sid, _, _, err := windows.LookupSID("", id); err == nil {
					id = sid.String()
				}
			}
			if strings.HasPrefix(id, "S-1-5-21-") || strings.HasPrefix(id, "S-1-12-1-") {
				if users[id] == nil {
					users[id] = l.user(id)
				}
				u = users[id]
			}
		}
		var changed time.Time
		if fi, err := d.Info(); err == nil {
			changed = fi.ModTime()
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		where := `\` + strings.TrimPrefix(strings.ReplaceAll(rel, "/", `\`), ".")
		for _, ex := range t.Actions.Exec {
			c := strings.TrimSpace(ex.Command)
			if c == "" {
				continue
			}
			if !strings.HasPrefix(c, `"`) && strings.ContainsAny(c, " \t") {
				c = `"` + c + `"`
			}
			e := l.entry(KindTask, where, d.Name(), expand(strings.TrimSpace(c+" "+ex.Arguments), u), u)
			e.Disabled = t.Settings.Enabled != nil && !*t.Settings.Enabled
			e.Changed = changed
			l.out = append(l.out, e)
		}
		return nil
	})
	if err != nil || n == 0 {
		l.note("couldn't read the scheduled tasks (they need administrator rights)")
	}
	if n > maxTasks {
		l.note("there are more scheduled tasks than ABA reads; the first ones were checked")
	}
}

// services lists services that start automatically, with the DLL a
// shared-process service (svchost) actually runs. Drivers aren't listed.
func (l *lister) services() {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		l.note("couldn't read the services: " + err.Error())
		return
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, n := range names {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		typ, _, e1 := sk.GetIntegerValue("Type")
		start, _, e2 := sk.GetIntegerValue("Start")
		img, _, e3 := sk.GetStringValue("ImagePath")
		sk.Close()
		if e1 != nil || e2 != nil || e3 != nil || typ&0x30 == 0 || start != 2 {
			continue // not a program service, or not automatic
		}
		e := l.entry(KindService, `HKLM\SYSTEM\CurrentControlSet\Services`, n, serviceImage(expand(img, nil), l.win), nil)
		if pk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n+`\Parameters`, registry.QUERY_VALUE); err == nil {
			if dll, _, err := pk.GetStringValue("ServiceDll"); err == nil && dll != "" {
				e.Script = expand(dll, nil)
			}
			pk.Close()
		}
		l.out = append(l.out, e)
	}
}

// serviceImage turns a service's ImagePath into a plain command line:
// \SystemRoot\…, system32\… and \??\ forms all mean a path.
func serviceImage(p, win string) string {
	p = strings.TrimSpace(p)
	low := strings.ToLower(p)
	switch {
	case strings.HasPrefix(low, `\systemroot\`):
		return win + p[len(`\systemroot`):]
	case strings.HasPrefix(low, `system32\`), strings.HasPrefix(low, `syswow64\`):
		return win + `\` + p
	case strings.HasPrefix(low, `\??\`):
		return p[4:]
	}
	return p
}

// entry builds an entry from its command line, resolving the program.
func (l *lister) entry(kind, where, name, cmd string, u *user) Entry {
	e := Entry{Kind: kind, Where: where, Name: name, Command: cmd}
	if u != nil {
		e.User = u.name
	}
	p := Parse(cmd)
	e.Target = l.resolve(p.Program)
	if p.Script != "" {
		e.Script = p.Script
		if !isURL(p.Script) {
			e.Script = l.resolve(p.Script)
		}
	}
	return e
}

// resolve finds a bare program name the way Windows would for these
// entries: in System32, then the Windows folder.
func (l *lister) resolve(prog string) string {
	if prog == "" || strings.ContainsAny(prog, `\/`) {
		return prog
	}
	for _, d := range []string{l.sys, l.win, filepath.Join(l.win, `System32\WindowsPowerShell\v1.0`)} {
		for _, name := range []string{prog, prog + ".exe"} {
			c := filepath.Join(d, name)
			if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
				return c
			}
		}
	}
	return prog
}

var (
	reVar     = regexp.MustCompile(`%([A-Za-z0-9_()]+)%`)
	reUserVar = regexp.MustCompile(`(?i)%(USERPROFILE|HOMEPATH|LOCALAPPDATA|APPDATA|TEMP|TMP)%`)
)

// expand expands %VARIABLES%: a user's own folders first (the service runs
// as SYSTEM, whose %APPDATA% isn't theirs), then the machine's.
func expand(s string, u *user) string {
	if u != nil && u.vars != nil {
		s = reVar.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := u.vars[strings.ToUpper(strings.Trim(m, "%"))]; ok {
				return v
			}
			return m
		})
	}
	if strings.Contains(s, "%") {
		if u == nil && reUserVar.MatchString(s) {
			// Whose folders these are isn't known: SYSTEM's would be wrong,
			// so they're left as written.
			return s
		}
		if x, err := registry.ExpandString(s); err == nil {
			return x
		}
	}
	return s
}

func readCapped(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// toUTF8 converts a UTF-16 file (with its byte order mark), as Task
// Scheduler writes them, to UTF-8.
func toUTF8(b []byte) []byte {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
		}
		return []byte(string(utf16.Decode(u)))
	}
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func systemDir() string {
	if d, err := windows.GetSystemDirectory(); err == nil {
		return d
	}
	return `C:\Windows\System32`
}

func windowsDir() string {
	if d, err := windows.GetWindowsDirectory(); err == nil {
		return d
	}
	return `C:\Windows`
}
