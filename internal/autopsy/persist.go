// Will it come back, and how did it start?
//
// Persistence: malware that's been ended comes back if something starts it
// again: a Run entry, a Startup shortcut, a scheduled task, a service. The
// autopsy reads what starts by itself (package autostart) and lists the
// entries that run the caught program, a program that started it, the
// script it was running, a file it dropped, or anything in its folder.
// Those are facts ("it runs that file"). Entries that were written while it
// ran but run none of those are listed too, as what they are: written then,
// not proven to be its doing.
//
// How it started: the command lines of the caught program and what started
// it, read for the shapes malware uses to get in (code downloaded and run
// straight away, encoded PowerShell, a Windows tool made to download). What
// the command line shows is "Seen"; what that usually means is "Likely".
package autopsy

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/autostart"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	maxWhileRan = 5   // entries written while it ran, listed at most
	maxCmdShown = 220 // characters of a command line shown in a report line
)

// checkPersistence runs both checks. They're extras to the autopsy's
// answer: if either fails, it's noted and the rest of the report stands.
func checkPersistence(c Case, h Hooks, a *alerts.Autopsy, code, codeDirs map[string]bool, start, to time.Time) {
	guard := func(what string, fn func()) {
		defer func() {
			if r := recover(); r != nil {
				a.Notes = append(a.Notes, fmt.Sprintf("%s couldn't be checked (%v).", what, r))
				h.logf("autopsy of %s: %s: panic: %v", c.AlertID, what, r)
			}
		}()
		fn()
	}
	if h.Autostarts != nil {
		guard("What starts by itself", func() {
			entries, notes := h.Autostarts()
			persistence(c, a, entries, notes, code, codeDirs, start, to)
		})
	}
	guard("How it started", func() { a.How = howItStarted(c) })
}

// persistence fills in a.Persistence and the matching lines of a.Left.
func persistence(c Case, a *alerts.Autopsy, entries []autostart.Entry, notes []string, code, codeDirs map[string]bool, start, to time.Time) {
	if c.Test {
		return // `aba test`'s harmless reader starts nothing; don't spend a second on it
	}
	for i, n := range notes {
		if i == 3 {
			break
		}
		if !strings.HasPrefix(n, "only accounts signed in") {
			a.Notes = append(a.Notes, "What starts by itself: "+n+".")
		}
	}
	if len(entries) == 0 {
		return
	}

	// What it is, and what each of its files is to it.
	roles := map[string]string{}
	add := func(p, role string) {
		if p == "" || sysFile(p) {
			return
		}
		if _, ok := roles[autostart.Norm(p)]; !ok {
			roles[autostart.Norm(p)] = role
		}
	}
	add(c.Image, alerts.RoleProgram)
	for f := range code {
		add(f, alerts.RoleProgram)
	}
	if s := autostart.Parse(c.CommandLine).Script; s != "" {
		add(s, alerts.RoleScript)
	}
	for _, p := range c.Parents {
		add(p.Image, alerts.RoleParent)
		if s := autostart.Parse(p.CommandLine).Script; s != "" {
			add(s, alerts.RoleScript)
		}
	}
	for _, st := range a.Staged {
		add(st.Path, alerts.RoleDropped)
	}
	files := make([]string, 0, len(roles))
	for f := range roles {
		files = append(files, f)
	}
	var dirs []string
	for d := range codeDirs {
		if !sysFile(d) {
			dirs = append(dirs, d)
		}
	}

	// Startup files the staged-file check already reported, by path.
	reported := map[string]bool{}
	for _, st := range a.Staged {
		reported[autostart.Norm(st.Path)] = true
	}

	tied := map[int]bool{}
	for _, h := range autostart.Match(entries, files, dirs) {
		role := alerts.RoleFolder
		if h.Exact {
			role = roles[autostart.Norm(h.File)]
		}
		a.Persistence = append(a.Persistence, alerts.Persist{Entry: h.Entry, File: h.File, Role: role, Sure: h.Exact})
		for i := range entries {
			if entries[i].Kind == h.Entry.Kind && entries[i].Where == h.Entry.Where && entries[i].Name == h.Entry.Name {
				tied[i] = true
			}
		}
		if h.Entry.Kind == autostart.KindFolder && reported[autostart.Norm(filepath.Join(h.Entry.Where, h.Entry.Name))] {
			continue // already in Left, from the staged files
		}
		a.Left = append(a.Left, persistLine(h.Entry, h.File, role, h.Exact))
	}

	// Written while it ran, but running none of its files: listed, never
	// claimed as its doing.
	from := start
	if from.IsZero() {
		from = c.BaitAt.Add(-10 * time.Minute)
	}
	n := 0
	for i, e := range entries {
		if tied[i] || e.Changed.IsZero() || e.Changed.Before(from.Add(-time.Second)) || e.Changed.After(to) {
			continue
		}
		inds := autostart.Indicators(e.Command)
		risky := len(inds) > 0 || e.Kind == autostart.KindWinlogon || e.Kind == autostart.KindService
		if e.Kind != autostart.KindRun {
			// A Run value's time is its whole key's: any app updating its own
			// entry dates them all. Only what the command itself shows counts.
			for _, f := range e.Files() {
				if autostart.UserWritable(f) {
					risky = true
				}
			}
		}
		if !risky {
			continue // Windows and installed apps rewrite their own tasks all the time
		}
		if n++; n > maxWhileRan {
			break
		}
		a.Persistence = append(a.Persistence, alerts.Persist{Entry: e, Role: alerts.RoleWhile})
		what := ""
		if len(inds) > 0 {
			what = "; " + inds[0].Text
		}
		place := "it was written"
		if e.Kind == autostart.KindRun {
			place = "its registry key was changed" // Windows keeps the time per key, not per value
		}
		a.Left = append(a.Left, fmt.Sprintf("Seen: %s (it runs %s%s). %s at %s, while the program ran. ABA can't prove the program did it: anything else running then could have. If you don't recognise it, %s.",
			e.Label(), short(firstFile(e)), what, capital(place), clock(e.Changed), e.Undo()))
	}

	if len(a.Persistence) == 0 {
		a.Left = append(a.Left, fmt.Sprintf("Nothing that starts by itself runs it, what started it or what it dropped (%d Run entries, Startup items, scheduled tasks and services checked).", len(entries)))
	}
}

func persistLine(e autostart.Entry, file, role string, exact bool) string {
	what := map[string]string{
		alerts.RoleProgram: "the program ABA caught",
		alerts.RoleParent:  "the program that started it",
		alerts.RoleScript:  "the script it was running",
		alerts.RoleDropped: "a file that appeared while it ran",
		alerts.RoleFolder:  "a file in the folder its code runs from",
	}[role]
	if what == "" {
		what = "a file of the program"
	}
	when := map[string]string{
		autostart.KindRun:      "at the next sign-in",
		autostart.KindFolder:   "at the next sign-in",
		autostart.KindWinlogon: "at the next sign-in",
		autostart.KindTask:     "whenever the task is due",
		autostart.KindService:  "at the next restart",
	}[e.Kind]
	off := ""
	if e.Disabled {
		off = " It's switched off for now, but can be switched back on."
	}
	verb := "runs"
	if !exact {
		verb = "runs something from the same folder:"
	}
	return fmt.Sprintf("Seen: %s %s %s, %s. Unless it's removed, that starts it again %s.%s Once the program is ended (aba kill), %s.",
		capital(e.Label()), verb, short(file), what, when, off, e.Undo())
}

func firstFile(e autostart.Entry) string {
	if e.Script != "" {
		return e.Script
	}
	if e.Target != "" {
		return e.Target
	}
	return e.Command
}

// howItStarted reads the caught program's command line and its parents'.
func howItStarted(c Case) []string {
	var seen, likely []string
	if in := autostart.Indicators(c.CommandLine); len(in) > 0 {
		seen = append(seen, fmt.Sprintf("Seen: its own command line shows that %s: %s", texts(in), short(c.CommandLine)))
	}
	downloadRun, pasted := false, false
	for i, p := range c.Parents {
		host := autostart.Base(p.Image)
		in := autostart.Indicators(p.CommandLine)
		who := "The program that started it"
		if i == 1 {
			who = "The program that started that one"
		} else if i > 1 {
			who = "Further up, a program"
		}
		if len(in) > 0 {
			seen = append(seen, fmt.Sprintf("Seen: %s, %s (pid %d), was running a command that shows that %s: %s", who, baseName(p.Image), p.PID, texts(in), short(p.CommandLine)))
			for _, x := range in {
				if x.ID == autostart.IndDownloadRun {
					downloadRun = true
					if fromDesktop(c.Parents, i) {
						pasted = true
					}
				}
			}
			continue
		}
		switch {
		case interactiveShell(p) && fromDesktop(c.Parents, i):
			likely = append(likely, fmt.Sprintf("Can't tell for certain: it was started from a %s window opened on the desktop. What's typed or pasted into a window isn't recorded, so ABA can't see the command. If a website told you to paste something into it, that is very likely how it got in.", shellName(host)))
		case officeApp(host):
			seen = append(seen, fmt.Sprintf("Seen: it was started by %s (pid %d). A document's macro or an attachment is the usual way in.", baseName(p.Image), p.PID))
		case isScriptHost(host):
			if s := autostart.Parse(p.CommandLine).Script; s != "" && autostart.UserWritable(s) {
				seen = append(seen, fmt.Sprintf("Seen: it was started by %s running %s, a script in a folder ordinary programs can write to.", baseName(p.Image), short(s)))
			}
		}
	}
	switch {
	case pasted:
		likely = append(likely, "Likely: that command was pasted into the Run box (Win+R) or a terminal by hand: a web page asking you to paste a command to \"verify you're human\" or \"fix an error\" is the usual way (ClickFix). No real website asks for that.")
	case downloadRun:
		likely = append(likely, "Likely: it was fetched and started by a script, not installed like a normal program.")
	}
	return append(seen, likely...)
}

// fromDesktop: the parent at i was started by Explorer (the Run box, the
// Start menu, a shortcut, a double-click).
func fromDesktop(ps []procinfo.Parent, i int) bool {
	return i+1 < len(ps) && autostart.Base(ps[i+1].Image) == "explorer.exe"
}

func interactiveShell(p procinfo.Parent) bool {
	if !isShellHost(autostart.Base(p.Image)) {
		return false
	}
	pr := autostart.Parse(p.CommandLine)
	for _, a := range pr.Args {
		l := strings.ToLower(a)
		if !(l == "-nologo" || l == "-noexit" || l == "/k" || l == "-noprofile" || l == "-nop") {
			return false
		}
	}
	return pr.Script == "" && pr.Inline == ""
}

func isShellHost(b string) bool {
	switch b {
	case "powershell.exe", "pwsh.exe", "cmd.exe", "windowsterminal.exe", "wt.exe":
		return true
	}
	return false
}

func shellName(b string) string {
	switch b {
	case "cmd.exe":
		return "Command Prompt"
	case "windowsterminal.exe", "wt.exe":
		return "Terminal"
	}
	return "PowerShell"
}

func officeApp(b string) bool {
	switch b {
	case "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe":
		return true
	}
	return false
}

func isScriptHost(b string) bool {
	switch b {
	case "wscript.exe", "cscript.exe", "mshta.exe":
		return true
	}
	return false
}

func texts(in []autostart.Indicator) string {
	var t []string
	for _, x := range in {
		t = append(t, x.Text)
	}
	if len(t) > 2 {
		return strings.Join(t[:len(t)-1], ", ") + " and " + t[len(t)-1]
	}
	return strings.Join(t, " and ")
}

// short is a command line or path for a report line: shown as it is (with
// hidden characters made visible), cut if very long.
func short(s string) string {
	s = visible(strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxCmdShown {
		return string(r[:maxCmdShown]) + "…"
	}
	return s
}

// sureEntries counts the entries that certainly run something of it.
func sureEntries(ps []alerts.Persist) int {
	n := 0
	for _, p := range ps {
		if p.Sure || p.Role == alerts.RoleFolder {
			n++
		}
	}
	return n
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// sysFile: one of Windows' own files (by path, whatever OS ABA runs the
// test on), never what ties an entry to the caught program.
func sysFile(p string) bool {
	return systemFile(p) || strings.HasPrefix(autostart.Norm(p), `c:\windows\`)
}
