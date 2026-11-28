package scan

import (
	"bytes"
	"debug/pe"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
)

// Finding is one thing the static analysis noticed. Strong findings are
// rare in legitimate software; weak ones are common in it too and only
// matter together.
type Finding struct {
	Text   string `json:"text"`
	Strong bool   `json:"strong,omitempty"`
}

// PEInfo is what ABA reads from a Windows program's structure.
type PEInfo struct {
	Machine    string    `json:"machine"`
	DLL        bool      `json:"dll,omitempty"`
	DotNet     bool      `json:"dotnet,omitempty"`
	Sections   []Section `json:"sections"`
	Imports    int       `json:"imports"` // imported functions
	Overlay    int64     `json:"overlay,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
	EntryInSec string    `json:"entrySection,omitempty"`
}

// Section is one section of a program.
type Section struct {
	Name    string  `json:"name"`
	Size    int64   `json:"size"`
	Entropy float64 `json:"entropy"`
	Exec    bool    `json:"exec,omitempty"`
	Write   bool    `json:"write,omitempty"`
}

// Packers and protectors whose section names give them away. Legitimate
// software uses them too (games, licensing): a finding, not a verdict.
var packerSections = map[string]string{
	"upx0": "UPX", "upx1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite", ".nsp0": "NsPack",
	".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma",
	"mpress1": "MPRESS", ".mpress1": "MPRESS", ".kkrunchy": "kkrunchy", "pec2": "PECompact", ".pec2": "PECompact",
}

// Import sets that together do one telling thing.
var importCombos = []struct {
	need []string
	what string
}{
	{[]string{"virtualallocex", "writeprocessmemory", "createremotethread"}, "imports what's needed to put code into another running program (process injection)"},
	{[]string{"ntunmapviewofsection", "writeprocessmemory", "setthreadcontext"}, "imports what's needed to replace another program's code with its own (process hollowing)"},
	{[]string{"setwindowshookexa", "getasynckeystate"}, "imports what's needed to watch the keyboard (common in keyloggers)"},
	{[]string{"cryptunprotectdata", "sqlite3_open"}, "imports what's needed to decrypt saved browser data (common in infostealers)"},
	{[]string{"openclipboard", "setclipboarddata", "getclipboarddata"}, "imports what's needed to read and replace the clipboard (common in clippers)"},
}

// AnalysePE reads a program's structure. It never runs it.
func AnalysePE(path string) (*PEInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	p, err := pe.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("not a valid Windows program: %w", err)
	}
	defer p.Close()
	info := &PEInfo{Machine: machine(p.Machine), DLL: p.Characteristics&pe.IMAGE_FILE_DLL != 0}
	var entry uint32
	switch oh := p.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		entry = oh.AddressOfEntryPoint
		info.DotNet = oh.NumberOfRvaAndSizes > 14 && oh.DataDirectory[14].VirtualAddress != 0
	case *pe.OptionalHeader64:
		entry = oh.AddressOfEntryPoint
		info.DotNet = oh.NumberOfRvaAndSizes > 14 && oh.DataDirectory[14].VirtualAddress != 0
	}
	var end int64
	packers := map[string]bool{}
	highEntropy, wx := 0, false
	for _, s := range p.Sections {
		name := strings.TrimRight(s.Name, "\x00")
		sec := Section{Name: name, Size: int64(s.Size), Exec: s.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE != 0, Write: s.Characteristics&pe.IMAGE_SCN_MEM_WRITE != 0}
		if s.Size > 0 {
			if data, err := io.ReadAll(io.LimitReader(s.Open(), 32<<20)); err == nil {
				sec.Entropy = math.Round(entropy(data)*100) / 100
			}
		}
		if e := int64(s.Offset) + int64(s.Size); e > end {
			end = e
		}
		if entry >= s.VirtualAddress && entry < s.VirtualAddress+max(s.VirtualSize, s.Size) {
			info.EntryInSec = name
		}
		if pk, ok := packerSections[strings.ToLower(name)]; ok {
			packers[pk] = true
		}
		debug := strings.HasPrefix(name, ".zdebug") || strings.HasPrefix(name, ".debug")
		if sec.Entropy > 7.2 && sec.Size > 4096 && !debug { // compressed debug info is meant to look like this
			highEntropy++
		}
		if sec.Exec && sec.Write {
			wx = true
		}
		info.Sections = append(info.Sections, sec)
	}
	if end > 0 && st.Size() > end {
		info.Overlay = st.Size() - end
	}
	syms, _ := p.ImportedSymbols()
	info.Imports = len(syms)
	imp := map[string]bool{}
	for _, s := range syms {
		name, _, _ := strings.Cut(s, ":")
		imp[strings.ToLower(name)] = true
	}

	add := func(text string, strong bool) {
		info.Findings = append(info.Findings, Finding{Text: text, Strong: strong})
	}
	if len(packers) > 0 {
		var names []string
		for n := range packers {
			names = append(names, n)
		}
		sort.Strings(names)
		add("packed or protected with "+strings.Join(names, ", ")+" (hides its real code from analysis; also used by legitimate games and licensed software)", false)
	} else if highEntropy > 0 && !info.DotNet {
		add(fmt.Sprintf("%d %s of compressed or encrypted-looking data (often a packed or hidden payload)", highEntropy, map[bool]string{true: "section", false: "sections"}[highEntropy == 1]), false)
	}
	if wx {
		add("has a section that is both writable and executable (code that changes itself, typical of packers and shellcode loaders)", false)
	}
	if info.EntryInSec != "" && !strings.EqualFold(info.EntryInSec, ".text") && !strings.EqualFold(info.EntryInSec, "CODE") && len(packers) == 0 && !info.DotNet {
		add("starts running outside its main code section (in "+info.EntryInSec+")", false)
	}
	if info.Imports < 5 && !info.DotNet && !info.DLL {
		add(fmt.Sprintf("imports almost nothing (%d functions): it finds what it needs at run time, as packed and malicious programs do", info.Imports), false)
	}
	for _, c := range importCombos {
		all := true
		for _, n := range c.need {
			if !imp[n] {
				all = false
				break
			}
		}
		if all {
			add(c.what, strings.Contains(c.what, "injection") || strings.Contains(c.what, "hollowing"))
		}
	}
	if info.Overlay > 1<<20 && info.Overlay > st.Size()/2 {
		add(fmt.Sprintf("carries %s of extra data after the program itself (installers do this; so do droppers hiding a payload)", humanSize(info.Overlay)), false)
	}
	return info, nil
}

func machine(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "x64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "x86"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "ARM64"
	}
	return fmt.Sprintf("0x%x", m)
}

// entropy is Shannon entropy in bits per byte (0-8; above ~7.2 is
// compressed or encrypted).
func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	e := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(b))
			e -= p * math.Log2(p)
		}
	}
	return e
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// IsPE reports whether b starts like a Windows program.
func IsPE(b []byte) bool { return bytes.HasPrefix(b, []byte("MZ")) }
