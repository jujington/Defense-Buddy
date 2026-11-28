// Package autostart reads what starts by itself on this PC (Run keys,
// startup folders, scheduled tasks, services) and works out what each entry
// really runs: the program file, and the script or library a host runs for
// it. It also reads command lines for the shapes malware uses to get in and
// to come back: code downloaded and run straight away (the "paste this into
// Run" trick), encoded or hidden PowerShell, Windows tools made to download.
//
// It only ever reads. Nothing here changes, disables or deletes an entry:
// what to do about one is the person's call, and the report says how.
//
// The parsing follows Windows' rules (paths are case-insensitive, \ is the
// separator) whatever OS it's compiled for, so it's tested everywhere. Only
// List, which reads the registry and the task folder, is per OS.
package autostart

import (
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// Kinds of entry.
const (
	KindRun      = "run"      // a Run or RunOnce registry value
	KindWinlogon = "winlogon" // Winlogon's Shell or Userinit changed from Windows' own
	KindFolder   = "folder"   // a file or shortcut in a Startup folder
	KindTask     = "task"     // a scheduled task
	KindService  = "service"  // a service that starts by itself
)

// Entry is one thing that starts by itself.
type Entry struct {
	Kind  string `json:"kind"`
	Where string `json:"where"` // where it's kept: a registry key, a task's folder, a Startup folder
	Name  string `json:"name"`  // the value, task, service or file name
	// Command is the command line as Windows keeps it (environment variables
	// expanded where ABA could).
	Command string `json:"command"`
	// Target is the program file the command runs; Script the file or
	// address a host program runs for it (powershell -File, wscript, the DLL
	// for rundll32 or a service's ServiceDll, mshta's page), if any.
	Target string `json:"target,omitempty"`
	Script string `json:"script,omitempty"`
	User   string `json:"user,omitempty"` // whose it is, for a per-user entry
	// Disabled: it's there but switched off (Task Scheduler, or Settings >
	// Apps > Startup).
	Disabled bool `json:"disabled,omitempty"`
	// Changed is when it was last written: the task's or the Startup item's
	// file, or for a registry value the whole key it's in (Windows keeps no
	// time per value). Zero when unknown.
	Changed time.Time `json:"changed,omitzero"`
}

// Files are the files that run when e starts: its program and its script.
func (e Entry) Files() []string {
	var out []string
	for _, f := range []string{e.Target, e.Script} {
		if f != "" && !isURL(f) {
			out = append(out, f)
		}
	}
	return out
}

// Label is how an entry is named to a person.
func (e Entry) Label() string {
	l := e.label()
	if e.User != "" && e.Kind != KindTask && e.Kind != KindService {
		l += " (" + e.User + ")"
	}
	return l
}

func (e Entry) label() string {
	switch e.Kind {
	case KindRun:
		return "startup entry " + quote(e.Name) + " in " + e.Where
	case KindWinlogon:
		return "Winlogon " + e.Name + " in " + e.Where
	case KindFolder:
		return quote(e.Name) + " in the Startup folder " + e.Where
	case KindTask:
		return "scheduled task " + quote(strings.TrimSuffix(e.Where, `\`)+`\`+e.Name)
	case KindService:
		return "service " + quote(e.Name)
	}
	return quote(e.Name)
}

// Undo says how a person takes e out, in words.
func (e Entry) Undo() string {
	switch e.Kind {
	case KindRun:
		return "delete the value " + quote(e.Name) + " in Registry Editor under " + e.Where + " (or switch it off in Settings > Apps > Startup)"
	case KindWinlogon:
		return "set " + e.Name + " under " + e.Where + " back to Windows' own value"
	case KindFolder:
		return "delete " + quote(e.Name) + " from " + e.Where
	case KindTask:
		return "delete the task in Task Scheduler (Task Scheduler Library" + strings.TrimSuffix(e.Where, `\`) + ")"
	case KindService:
		return "stop and delete the service: as administrator, `sc stop " + e.Name + "` then `sc delete " + e.Name + "`"
	}
	return ""
}

func quote(s string) string { return "\"" + s + "\"" }

// ---- What a command line runs ----

// Parsed is what a command line runs.
type Parsed struct {
	Program string   // the program file, as written (unresolved when it has no folder)
	Args    []string // its arguments
	Script  string   // the file or address a host runs for it, if any
	// Inline is code a host was handed on its command line (powershell
	// -Command, an encoded command decoded, cmd /c's command).
	Inline string
}

// programExts are what a program file can end in, for an unquoted path with
// spaces in it.
var programExts = []string{".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".dll", ".cpl"}

// Parse works out what cmd runs. Hosts that run something else (cmd /c,
// PowerShell, the Windows Script Host, rundll32, regsvr32, mshta, conhost
// --headless) are looked through, at most a few deep.
func Parse(cmd string) Parsed {
	return parse(cmd, 0)
}

func parse(cmd string, depth int) Parsed {
	prog, rest := splitProgram(strings.TrimSpace(cmd))
	p := Parsed{Program: prog, Args: SplitArgs(rest)}
	if depth > 3 {
		return p
	}
	switch Base(prog) {
	case "cmd.exe", "cmd":
		for i, a := range p.Args {
			l := strings.ToLower(a)
			if l == "/c" || l == "/k" || l == "/r" {
				inner := strings.TrimSpace(argsAfter(rest, i+1))
				// cmd /c ""C:\a b\x.exe" -y": cmd drops the outer pair.
				if strings.Count(inner, `"`) > 2 && strings.HasPrefix(inner, `""`) && strings.HasSuffix(inner, `"`) {
					inner = inner[1 : len(inner)-1]
				}
				p.Inline = inner
				in := parse(startTarget(inner), depth+1)
				p.Script = firstOf(in.Script, in.Program)
				break
			}
		}
	case "conhost.exe", "conhost":
		// conhost --headless <program>: runs a console program with no window.
		for i, a := range p.Args {
			if !strings.HasPrefix(a, "-") {
				in := parse(argsAfter(rest, i), depth+1)
				p.Script, p.Inline = firstOf(in.Script, in.Program), in.Inline
				break
			}
		}
	case "powershell.exe", "powershell", "pwsh.exe", "pwsh":
		p.Script, p.Inline = powershellArgs(p.Args)
	case "wscript.exe", "cscript.exe", "wscript", "cscript", "mshta.exe", "mshta":
		for _, a := range p.Args {
			if !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "//") {
				p.Script = a
				break
			}
		}
	case "rundll32.exe", "rundll32":
		if len(p.Args) > 0 {
			dll := p.Args[0]
			if i := strings.IndexByte(dll, ','); i > 0 {
				dll = dll[:i]
			}
			p.Script = strings.TrimSpace(dll)
			p.Inline = strings.TrimSpace(rest)
		}
	case "regsvr32.exe", "regsvr32":
		for _, a := range p.Args {
			l := strings.ToLower(a)
			if strings.HasPrefix(l, "/i:") || strings.HasPrefix(l, "-i:") {
				p.Script = a[3:] // squiblydoo: /i:<url> scrobj.dll
				break
			}
			if !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "-") {
				p.Script = a
			}
		}
	}
	return p
}

// startTarget takes `start "" "C:\x.exe" args` (cmd's start) down to what it starts.
func startTarget(cmd string) string {
	f := SplitArgs(cmd)
	if len(f) == 0 || !strings.EqualFold(f[0], "start") {
		return cmd
	}
	_, rest := splitProgram(cmd)
	rest = strings.TrimSpace(rest)
	// start's first quoted argument is the window title.
	if strings.HasPrefix(rest, `"`) {
		if j := strings.IndexByte(rest[1:], '"'); j >= 0 {
			rest = strings.TrimSpace(rest[j+2:])
		}
	}
	for strings.HasPrefix(rest, "/") {
		_, rest = splitProgram(rest)
		rest = strings.TrimSpace(rest)
	}
	return rest
}

func firstOf(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// powershellArgs finds the script file (-File) or inline code (-Command,
// -EncodedCommand decoded, or a bare command) PowerShell was given.
func powershellArgs(args []string) (script, inline string) {
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			// A bare command: everything from here on is the code.
			return "", strings.Join(args[i:], " ")
		}
		name := strings.TrimLeft(a, "-/")
		has := i+1 < len(args)
		switch {
		case name == "f" || prefixOf(name, "file", 2):
			if has {
				return args[i+1], ""
			}
		case name == "c" || prefixOf(name, "command", 1):
			if has {
				return "", strings.Join(args[i+1:], " ")
			}
		case name == "e" || name == "ec" || prefixOf(name, "encodedcommand", 2):
			if has {
				if d, ok := decodePS(args[i+1]); ok {
					return "", d
				}
				return "", args[i+1]
			}
		case takesValue(name):
			i++ // -WindowStyle Hidden, -ExecutionPolicy Bypass…
		}
	}
	return "", ""
}

// prefixOf: PowerShell takes any unambiguous start of a parameter's name
// (-enc, -encodedc…); min is how short it may get.
func prefixOf(s, full string, min int) bool {
	return len(s) >= min && strings.HasPrefix(full, s)
}

func takesValue(name string) bool {
	for _, p := range []string{"windowstyle", "executionpolicy", "version", "inputformat", "outputformat", "psconsolefile", "configurationname", "workingdirectory"} {
		if prefixOf(name, p, 1) && name != "c" && name != "e" && name != "f" {
			return true
		}
	}
	return name == "ep" || name == "w" || name == "wd"
}

// decodePS decodes a PowerShell -EncodedCommand (base64 of UTF-16LE text).
func decodePS(s string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(strings.Trim(s, `"'`))
	if err != nil || len(b) < 2 || len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u)), true
}

// splitProgram splits a command line into its program and the rest, the way
// Windows finds the program: a quoted path, or for an unquoted one the
// shortest run of words ending in a program extension ("C:\Program
// Files\App\app.exe -x"), or else the first word.
func splitProgram(cmd string) (prog, rest string) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", ""
	}
	if cmd[0] == '"' {
		if j := strings.IndexByte(cmd[1:], '"'); j >= 0 {
			return cmd[1 : j+1], cmd[j+2:]
		}
		return strings.Trim(cmd, `"`), ""
	}
	i := strings.IndexAny(cmd, " \t")
	if i > 0 && looksLikePath(cmd[:i]) && !hasProgramExt(cmd[:i]) {
		// An unquoted path with spaces: the shortest run of words that ends
		// in a program extension.
		for j := i; j <= len(cmd); j++ {
			if j == len(cmd) || cmd[j] == ' ' || cmd[j] == '\t' {
				if hasProgramExt(cmd[:j]) {
					return cmd[:j], cmd[j:]
				}
			}
		}
	}
	if i < 0 {
		return cmd, ""
	}
	return cmd[:i], cmd[i:]
}

func looksLikePath(s string) bool {
	return strings.Contains(s, `\`) || strings.Contains(s, `/`) || (len(s) > 1 && s[1] == ':')
}

func hasProgramExt(s string) bool {
	l := strings.ToLower(s)
	for _, e := range programExts {
		if strings.HasSuffix(l, e) {
			return true
		}
	}
	return false
}

// SplitArgs splits an argument string the way most Windows programs do
// (CommandLineToArgvW): spaces separate, quotes group, and \" is a quote.
func SplitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	in, any := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(s) && s[i] == '\\' {
				n++
				i++
			}
			if i < len(s) && s[i] == '"' {
				cur.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					cur.WriteByte('"')
				} else {
					in = !in
				}
				any = true
			} else {
				cur.WriteString(strings.Repeat(`\`, n))
				i--
			}
			any = true
		case c == '"':
			in, any = !in, true
		case (c == ' ' || c == '\t') && !in:
			if any {
				out = append(out, cur.String())
				cur.Reset()
				any = false
			}
		default:
			cur.WriteByte(c)
			any = true
		}
	}
	if any {
		out = append(out, cur.String())
	}
	return out
}

// argsAfter returns the raw text of s from its n-th argument on (0-based),
// keeping that text's own quoting.
func argsAfter(s string, n int) string {
	i, k := 0, 0
	for k < n {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		in := false
		for i < len(s) && (in || (s[i] != ' ' && s[i] != '\t')) {
			if s[i] == '"' {
				in = !in
			}
			i++
		}
		k++
	}
	return strings.TrimSpace(s[i:])
}

// ---- Paths, the Windows way ----

// Norm is p as Windows compares paths: lower case, \ separators, no
// trailing \ and no \\?\ or \??\ prefix.
func Norm(p string) string {
	p = strings.ToLower(strings.TrimSpace(strings.Trim(p, `"`)))
	p = strings.ReplaceAll(p, "/", `\`)
	for _, pre := range []string{`\\?\`, `\??\`} {
		p = strings.TrimPrefix(p, pre)
	}
	if len(p) > 3 {
		p = strings.TrimRight(p, `\`)
	}
	return p
}

// Base is the lower-case file name of p.
func Base(p string) string {
	p = Norm(p)
	if i := strings.LastIndexByte(p, '\\'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// under reports whether p is dir or inside it.
func under(p, dir string) bool {
	p, dir = Norm(p), Norm(dir)
	return dir != "" && (p == dir || strings.HasPrefix(p, dir+`\`))
}

func isURL(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "javascript:") ||
		strings.HasPrefix(l, "vbscript:") || strings.HasPrefix(l, "ftp://") || strings.HasPrefix(l, `\\`)
}

// UserWritable reports whether p is somewhere a program running as an
// ordinary user can write: where malware without admin rights puts itself.
func UserWritable(p string) bool {
	n := Norm(p)
	for _, part := range []string{`\appdata\`, `\temp\`, `\downloads\`, `\desktop\`, `\documents\`, `\music\`, `\videos\`, `\pictures\`} {
		if strings.Contains(n, part) {
			return true
		}
	}
	for _, pre := range []string{`c:\users\public\`, `c:\programdata\`, `c:\windows\temp\`, `c:\perflogs\`, `c:\windows\tasks\`, `c:\windows\tracing\`} {
		if strings.HasPrefix(n, pre) {
			return true
		}
	}
	return false
}

// ---- Indicators ----

// Indicator is a shape in a command line that malware uses.
type Indicator struct {
	ID string `json:"id"`
	// Text says what the command does, in words, as an observation: the
	// command line shows it. It doesn't say who wrote the command.
	Text string `json:"text"`
	// Strong: legitimate software practically never does this.
	Strong bool `json:"strong,omitempty"`
}

// Indicator IDs.
const (
	IndDownloadRun = "download-run"
	IndDownload    = "download"
	IndHiddenRun   = "obfuscated"
	IndEncoded     = "encoded"
	IndHidden      = "hidden-window"
	IndBypass      = "policy-bypass"
	IndRemoteHost  = "remote-script"
	IndRawIP       = "raw-ip"
)

var (
	reDownload = regexp.MustCompile(`(?i)\b(iwr|irm|invoke-webrequest|invoke-restmethod|wget|curl(\.exe)?|start-bitstransfer)\b|downloadstring|downloadfile|downloaddata|net\.webclient|system\.net\.http|bitsadmin(\.exe)?\s+/transfer|certutil(\.exe)?\s+.*-urlcache|\bhttps?://`)
	reRun      = regexp.MustCompile(`(?i)\b(iex|invoke-expression|invoke-command|start-process|saps)\b|\|\s*&|&\s*\(|\.\s*\(|\|\s*(powershell|pwsh|cmd|sh|bash)\b|\[scriptblock\]::create|\.invoke\(\)|;\s*&\s*\$|-outfile\b[^;|]*[;|&]\s*(start|\.\\|&)`)
	// Getting at Invoke-Expression without writing it: (gal -d *e-Ex*),
	// (gcm i*x), &('i'+'ex'), [char] codes, -join of pieces.
	reObfusc  = regexp.MustCompile(`(?i)\b(gal|get-alias|gcm|get-command)\b[^|;)]*\*|(['"][^'"\s]{0,8}['"]\s*\+\s*){3,}|\(\s*['"][a-z]{1,4}['"]\s*\+|\[char\]\s*\d+.*\[char\]\s*\d+|-join\s*\(|-bxor|frombase64string|\$env:\w+\[\d+\]|\.replace\(\s*['"].['"]`)
	reEncFlag = regexp.MustCompile(`(?i)(^|\s)[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+['"]?[a-z0-9+/=]{16,}`)
	reHidden  = regexp.MustCompile(`(?i)(^|\s)[-/]w(i|in|ind|indo|indow|indows|indowst\w*)?\s+(h|hi|hid|hidd|hidde|hidden|1)\b|\s--headless\b`)
	reBypass  = regexp.MustCompile(`(?i)(^|\s)[-/](ep|ex|exe|exec\w*)\s+(bypass|unrestricted)\b`)
	reRawIP   = regexp.MustCompile(`(?i)\bhttps?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	reDomain  = regexp.MustCompile(`(?i)\b(irm|iwr|curl|wget|invoke-webrequest|invoke-restmethod)\s+['"]?[a-z0-9-]+\.[a-z]{2,}[^\s|;'"]*`)
)

// Indicators lists the shapes in cmd (and in the code it decodes to, for an
// encoded PowerShell command) that malware uses to run code it fetched or
// to hide what it runs. The order is strongest first.
func Indicators(cmd string) []Indicator {
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	text := cmd
	p := Parse(cmd)
	host := Base(p.Program)
	if p.Inline != "" && p.Inline != cmd {
		text += "\n" + p.Inline
	}
	seen := map[string]bool{}
	var out []Indicator
	add := func(id, t string, strong bool) {
		if !seen[id] {
			seen[id] = true
			out = append(out, Indicator{ID: id, Text: t, Strong: strong})
		}
	}
	low := strings.ToLower(text)
	shell := isShell(host) || isShell(Base(p.Script)) || strings.Contains(low, "powershell") || strings.Contains(low, "pwsh")
	ps := host == "powershell.exe" || host == "pwsh.exe" || host == "powershell" || host == "pwsh" || strings.Contains(low, "powershell")
	download := reDownload.MatchString(text) || reDomain.MatchString(text)
	switch {
	case download && shell && reRun.MatchString(text):
		add(IndDownloadRun, "it downloads code and runs it straight away, without saving it as a program first", true)
	case download && shell:
		add(IndDownload, "it has a Windows tool download something", false)
	}
	if shell && reObfusc.MatchString(text) {
		add(IndHiddenRun, "it disguises the command it runs (pieces stuck together, or a command looked up by a pattern so its name never appears)", true)
	}
	if ps && reEncFlag.MatchString(text) {
		add(IndEncoded, "its PowerShell command is encoded, so it can't be read at a glance", true)
	}
	if reHidden.MatchString(text) && shell {
		add(IndHidden, "it runs with its window hidden", false)
	}
	if ps && reBypass.MatchString(text) {
		add(IndBypass, "it switches off PowerShell's script safety setting for itself", false)
	}
	switch host {
	case "mshta.exe", "mshta":
		if isURL(p.Script) {
			add(IndRemoteHost, "it has mshta run a script straight from a web address or inline code", true)
		}
	case "regsvr32.exe", "regsvr32":
		if isURL(p.Script) {
			add(IndRemoteHost, "it has regsvr32 run a script straight from a web address", true)
		}
	case "rundll32.exe", "rundll32":
		if l := strings.ToLower(p.Inline); strings.Contains(l, "javascript:") || strings.Contains(l, "vbscript:") {
			add(IndRemoteHost, "it has rundll32 run inline script", true)
		}
	}
	if reRawIP.MatchString(text) {
		add(IndRawIP, "it contacts a bare IP address instead of a named site", false)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Strong && !out[j].Strong })
	return out
}

func isShell(name string) bool {
	switch strings.TrimSuffix(name, ".exe") {
	case "powershell", "pwsh", "cmd", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin", "curl", "conhost",
		"sh", "bash", "zsh", "dash", "osascript": // the same tricks on Linux and macOS (curl … | bash in Terminal)
		return true
	}
	return false
}

// ---- Matching entries to a program ----

// Hit is an entry that runs one of the files, or something in one of the
// folders, ABA is asking about.
type Hit struct {
	Entry Entry  `json:"entry"`
	File  string `json:"file"` // which of its files matched
	// Exact: it runs that very file; otherwise it runs something from that
	// folder.
	Exact bool `json:"exact"`
}

// Match lists the entries that run one of files, or a file inside one of
// dirs. An entry is listed once, by its best match.
func Match(entries []Entry, files, dirs []string) []Hit {
	want := map[string]bool{}
	for _, f := range files {
		if f != "" {
			want[Norm(f)] = true
		}
	}
	var out []Hit
	for _, e := range entries {
		var best *Hit
		for _, f := range e.Files() {
			if want[Norm(f)] {
				best = &Hit{Entry: e, File: f, Exact: true}
				break
			}
			if best == nil {
				for _, d := range dirs {
					if d != "" && under(f, d) {
						best = &Hit{Entry: e, File: f}
						break
					}
				}
			}
		}
		if best != nil {
			out = append(out, *best)
		}
	}
	return out
}

// ---- Assessing an entry ----

// Flag is why an entry deserves a look.
type Flag struct {
	Text   string `json:"text"`
	Strong bool   `json:"strong,omitempty"`
}

// Checks are how Assess looks at files on this PC.
type Checks struct {
	// Signed reports whether path is validly signed, and by whom. Nil:
	// signatures aren't checked.
	Signed func(path string) (ok bool, signer string)
	// Exists reports whether path exists. Nil: not checked.
	Exists func(path string) bool
}

// Assess says why e deserves a look, strongest first; nothing means it looks
// like ordinary software. A signature is never enough on its own to clear an
// entry that runs a script host with a download in it.
func Assess(e Entry, c Checks) []Flag {
	var out []Flag
	for _, in := range Indicators(e.Command) {
		out = append(out, Flag{Text: in.Text, Strong: in.Strong})
	}
	if e.Kind == KindWinlogon {
		out = append(out, Flag{Text: "Windows' sign-in program was changed to start something else too", Strong: true})
	}
	for _, f := range e.Files() {
		if strings.Contains(f, "%") {
			continue // a variable ABA couldn't resolve: not known to be missing
		}
		if c.Exists != nil && !c.Exists(f) {
			if !strings.ContainsAny(f, `\/`) {
				continue // a bare name Windows finds on its PATH
			}
			out = append(out, Flag{Text: "the file it runs isn't there any more: " + f})
			continue
		}
		if !UserWritable(f) {
			continue
		}
		signed := false
		if c.Signed != nil {
			signed, _ = c.Signed(f)
		}
		switch {
		case e.Kind == KindService:
			out = append(out, Flag{Text: "a service runs from a folder ordinary programs can write to: " + f, Strong: !signed})
		case !signed && scriptExt(f):
			out = append(out, Flag{Text: "a script in a folder ordinary programs can write to: " + f, Strong: true})
		case !signed && c.Signed != nil:
			// Plenty of small apps install unsigned into AppData; Temp,
			// Downloads, the Desktop and Public are where droppers run from.
			out = append(out, Flag{Text: "an unsigned program in a folder ordinary programs can write to: " + f, Strong: droppy(f)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Strong && !out[j].Strong })
	return out
}

// droppy: the folders a dropper runs from, not where apps install.
func droppy(p string) bool {
	n := Norm(p)
	for _, part := range []string{`\temp\`, `\downloads\`, `\desktop\`} {
		if strings.Contains(n, part) {
			return true
		}
	}
	return strings.HasPrefix(n, `c:\users\public\`) || strings.HasPrefix(n, `c:\windows\temp\`) || strings.HasPrefix(n, `c:\perflogs\`)
}

func scriptExt(p string) bool {
	l := strings.ToLower(p)
	for _, e := range []string{".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".scr", ".pif"} {
		if strings.HasSuffix(l, e) {
			return true
		}
	}
	return false
}

// Strong reports whether any flag is strong.
func Strong(fl []Flag) bool {
	for _, f := range fl {
		if f.Strong {
			return true
		}
	}
	return false
}
