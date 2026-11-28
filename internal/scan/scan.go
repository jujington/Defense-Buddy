// Package scan examines files without running them: is it known malware
// (a fingerprint in the local threat intelligence), and what does its
// structure or content show (a packed program, injection imports, a script
// that downloads and runs code, a name disguised as a document, where it
// was downloaded from, who signed it).
//
// Verdicts are deliberately conservative. Only a fingerprint match is
// "malicious". Findings make a file "suspicious" only when strong ones meet
// a file nobody vouches for (unsigned, or from the internet); a signed
// program's findings are listed and that's all. "No threat found" means
// exactly that: nothing in ABA's intelligence and no strong finding, not
// that the file is safe.
package scan

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/autostart"
	"github.com/vulnix0x4/a-better-antivirus/internal/intel"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/precursor"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Verdicts.
const (
	Malicious  = "malicious"  // its fingerprint is known malware
	Suspicious = "suspicious" // strong findings, and nobody vouches for it
	NoThreat   = "no threat found"
	Skipped    = "skipped" // couldn't be read, or too large
)

// Kinds of file.
const (
	KindProgram  = "program"
	KindScript   = "script"
	KindShortcut = "shortcut"
	KindArchive  = "archive"
	KindOther    = "other"
)

// Result is one file's scan.
type Result struct {
	Path      string             `json:"path"`
	Size      int64              `json:"size"`
	SHA256    string             `json:"sha256,omitempty"`
	Kind      string             `json:"kind"`
	Verdict   string             `json:"verdict"`
	Intel     *intel.Hit         `json:"intel,omitempty"`
	Findings  []Finding          `json:"findings,omitempty"`
	PE        *PEInfo            `json:"pe,omitempty"`
	Signature *provenance.Result `json:"signature,omitempty"`
	Origin    *origin.Origin     `json:"origin,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// Options are what a scan uses.
type Options struct {
	DB      *intel.DB                             // nil: no intelligence lookup
	Verify  func(string) provenance.Result        // nil: signatures not checked
	Origin  func(string) *origin.Origin           // nil: download marks not read
	MaxSize int64                                 // larger files are skipped (default 512 MB)
	Skip    func(path string, d fs.DirEntry) bool // folders to leave out of a folder scan
}

func (o Options) maxSize() int64 {
	if o.MaxSize > 0 {
		return o.MaxSize
	}
	return 512 << 20
}

var (
	programExt  = map[string]bool{".exe": true, ".dll": true, ".scr": true, ".com": true, ".sys": true, ".cpl": true, ".msi": false, ".pif": true, ".ocx": true}
	scriptExt   = map[string]string{".ps1": "powershell", ".psm1": "powershell", ".bat": "cmd", ".cmd": "cmd", ".vbs": "vbs", ".vbe": "vbs", ".js": "js", ".jse": "js", ".wsf": "vbs", ".hta": "js"}
	archiveExt  = map[string]bool{".zip": true}
	docLikeExt  = []string{".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp4", ".mp3", ".zip", ".rar"}
	reVBSDown   = regexp.MustCompile(`(?i)(msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp)`)
	reVBSRun    = regexp.MustCompile(`(?i)(adodb\.stream|savetofile|\.run\b|\.exec\b|shellexecute)`)
	reJSObfusc  = regexp.MustCompile(`(?i)(eval\s*\(.*(fromcharcode|unescape|atob)|string\.fromcharcode\((\s*\d+\s*,){20,})`)
	reCharCodes = regexp.MustCompile(`(?i)(chr\s*\(\s*\d+\s*\)\s*&\s*){15,}`)
)

// Limits on the expensive parts, so a crafted file can't make a scan take
// minutes or gigabytes.
const (
	maxPEParse   = 256 << 20 // larger programs are fingerprinted, not parsed
	maxZipList   = 20000     // zip entries looked at
	maxScriptLns = 5000      // script lines judged one by one
)

// File scans one file. A file crafted to crash a parser is reported as
// skipped (with why); it never stops the scan.
func File(path string, o Options) (r Result) {
	defer func() {
		if p := recover(); p != nil {
			r.Verdict, r.Error = Skipped, fmt.Sprintf("couldn't be analysed (a malformed file: %v)", p)
		}
	}()
	return file(path, o)
}

func file(path string, o Options) Result {
	r := Result{Path: path, Kind: KindOther}
	st, err := os.Stat(path)
	if err != nil {
		r.Verdict, r.Error = Skipped, err.Error()
		return r
	}
	r.Size = st.Size()
	ext := strings.ToLower(filepath.Ext(path))
	name := filepath.Base(path)
	switch {
	case programExt[ext]:
		r.Kind = KindProgram
	case scriptExt[ext] != "":
		r.Kind = KindScript
	case ext == ".lnk":
		r.Kind = KindShortcut
	case archiveExt[ext]:
		r.Kind = KindArchive
	}
	add := func(text string, strong bool) { r.Findings = append(r.Findings, Finding{Text: text, Strong: strong}) }

	// The name itself.
	if strings.ContainsAny(name, "\u202e\u202d\u200f") {
		add("its name holds an invisible character that reverses the text, so it shows a fake extension", true)
	}
	if r.Kind == KindProgram || r.Kind == KindScript || r.Kind == KindShortcut {
		base := strings.ToLower(strings.TrimSuffix(name, filepath.Ext(name)))
		for _, d := range docLikeExt {
			if strings.HasSuffix(base, d) {
				add("named like a "+strings.TrimPrefix(d, ".")+" file but it's a "+r.Kind+" ("+name+"): a classic disguise", true)
				break
			}
		}
	}
	if r.Size > o.maxSize() {
		r.Verdict, r.Error = Skipped, "larger than the scan limit"
		return r
	}

	// Its fingerprint, and the first bytes.
	f, err := os.Open(path)
	if err != nil {
		r.Verdict, r.Error = Skipped, err.Error()
		return r
	}
	h := sha256.New()
	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	h.Write(head)
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		r.Verdict, r.Error = Skipped, err.Error()
		return r
	}
	r.SHA256 = hex.EncodeToString(h.Sum(nil))
	if IsPE(head) {
		r.Kind = KindProgram
		if !programExt[ext] && ext != ".msi" {
			doc := false
			for _, d := range docLikeExt {
				doc = doc || ext == d
			}
			if doc {
				add("a Windows program saved as a "+strings.TrimPrefix(ext, ".")+" file: a disguise", true)
			} else {
				add("a Windows program without a program's extension ("+map[bool]string{true: "none", false: ext}[ext == ""]+")", false)
			}
		}
	}
	if o.DB != nil {
		if hit, ok := o.DB.Lookup(r.SHA256); ok {
			r.Intel = &hit
		}
	}

	switch r.Kind {
	case KindProgram:
		if r.Size > maxPEParse {
			add("too large to analyse its structure (fingerprint checked)", false)
		} else if info, err := AnalysePE(path); err == nil {
			r.PE = info
			r.Findings = append(r.Findings, info.Findings...)
		}
		if o.Verify != nil {
			s := o.Verify(path)
			r.Signature = &s
		}
	case KindScript:
		scanScript(path, scriptExt[ext], add)
	case KindShortcut:
		if b, err := readCapped(path, 1<<16); err == nil {
			if s, ok := autostart.ReadShortcut(b); ok {
				for _, in := range autostart.Indicators(`"` + s.Target + `" ` + s.Args) {
					add(subject("the shortcut", in.Text), in.Strong)
				}
				if t := strings.ToLower(s.Target); strings.HasSuffix(t, "powershell.exe") || strings.HasSuffix(t, "cmd.exe") || strings.HasSuffix(t, "mshta.exe") {
					add("the shortcut runs "+filepath.Base(s.Target)+" (shortcuts sent by email or in archives that do this are a common way in)", false)
				}
			}
		}
	case KindArchive:
		scanZip(path, add)
	}
	if o.Origin != nil {
		r.Origin = o.Origin(path)
	}
	r.Verdict = decide(r)
	return r
}

func readCapped(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// scanScript reads a script (at most 2 MB) for what it does.
func scanScript(path, lang string, add func(string, bool)) {
	b, err := readCapped(path, 2<<20)
	if err != nil {
		return
	}
	text := string(b)
	switch lang {
	case "powershell", "cmd":
		// The script's text as the command its host would run.
		host := map[string]string{"powershell": "powershell -c ", "cmd": "cmd /c "}[lang]
		for _, line := range splitStatements(text) {
			for _, in := range autostart.Indicators(host + line) {
				add(subject("the script", in.Text), in.Strong)
			}
			if m := precursor.Check(host + line); m != nil {
				add("the script "+m.What+" (what ransomware does first)", true)
			}
		}
	case "vbs", "js":
		if reVBSDown.MatchString(text) && reVBSRun.MatchString(text) {
			add("the script downloads something and saves or runs it", true)
		}
		if reJSObfusc.MatchString(text) || reCharCodes.MatchString(text) {
			add("the script builds its real code from character codes at run time, so it can't be read", true)
		}
		if strings.Contains(strings.ToLower(text), "wscript.shell") && reVBSRun.MatchString(text) {
			add("the script runs commands", false)
		}
	}
}

// splitStatements cuts a script into lines (and the whole text, for code
// that spans lines), so each is judged as one command.
func splitStatements(s string) []string {
	out := []string{strings.Join(strings.Fields(s), " ")}
	for _, l := range strings.Split(s, "\n") {
		if len(out) > maxScriptLns {
			break
		}
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(strings.ToLower(l), "rem ") {
			out = append(out, l)
		}
	}
	return out
}

// scanZip lists what's inside a zip (without extracting it): programs and
// scripts in an archive are how many attacks arrive.
func scanZip(path string, add func(string, bool)) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return
	}
	defer z.Close()
	var risky []string
	for i, f := range z.File {
		if i >= maxZipList {
			add(fmt.Sprintf("holds more than %d files: only the first were looked at", maxZipList), false)
			break
		}
		ext := strings.ToLower(filepath.Ext(f.Name))
		if programExt[ext] || scriptExt[ext] != "" || ext == ".lnk" || ext == ".iso" || ext == ".img" {
			risky = append(risky, f.Name)
		}
		if f.Flags&0x1 != 0 {
			add("holds password-protected files (malware uses this so scanners can't look inside)", false)
			break
		}
	}
	if len(risky) > 0 {
		show := risky
		if len(show) > 3 {
			show = append(show[:3:3], "…")
		}
		add("holds programs or scripts: "+strings.Join(show, ", ")+" (not unpacked or scanned; scan them after extracting)", false)
	}
}

// decide turns the evidence into a verdict.
func decide(r Result) string {
	if r.Intel != nil {
		return Malicious
	}
	strong, weak := 0, 0
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if seen[f.Text] {
			continue
		}
		seen[f.Text] = true
		if f.Strong {
			strong++
		} else {
			weak++
		}
	}
	vouched := r.Signature != nil && r.Signature.Valid
	fromWeb := r.Origin != nil
	switch {
	case strong > 0 && !vouched:
		return Suspicious
	case strong > 0 && vouched && r.Kind != KindProgram:
		return Suspicious // a signed host running a malicious script is still malicious
	case weak >= 3 && !vouched && (fromWeb || r.Kind == KindProgram):
		return Suspicious
	}
	return NoThreat
}

// Unique drops repeated findings (the same indicator from several lines).
func (r *Result) Unique() {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range r.Findings {
		if !seen[f.Text] {
			seen[f.Text] = true
			out = append(out, f)
		}
	}
	r.Findings = out
}

// Walk scans every file under root (or root itself), calling fn for each
// result. It stops after limit files (0: no limit).
func Walk(root string, o Options, limit int, fn func(Result)) error {
	st, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		r := File(root, o)
		r.Unique()
		fn(r)
		return nil
	}
	n := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable: skip, keep going
		}
		if o.Skip != nil && o.Skip(p, d) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if limit > 0 && n >= limit {
			return filepath.SkipAll
		}
		n++
		r := File(p, o)
		r.Unique()
		fn(r)
		return nil
	})
}

// subject puts a subject in front of an indicator's text ("it downloads…"
// becomes "the script downloads…").
func subject(who, text string) string {
	if rest, ok := strings.CutPrefix(text, "it "); ok {
		return who + " " + rest
	}
	if rest, ok := strings.CutPrefix(text, "its "); ok {
		return who + "'s " + rest
	}
	return who + ": " + text
}
