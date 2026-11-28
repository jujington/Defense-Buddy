package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/autostart"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- startup ----

func startupCmd() *cobra.Command {
	var all, asJSON bool
	c := &cobra.Command{
		Use:   "startup",
		Short: "What starts with Windows, and what deserves a look",
		Long: "Lists everything that starts by itself (Run entries, Startup folders, scheduled tasks, services) and points out\n" +
			"what deserves a look: unsigned programs or scripts in folders any program can write to, commands that download\n" +
			"and run code, a changed Winlogon. It only reads: nothing is changed, and nothing leaves this PC.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			entries, notes := autostart.List()
			rows := assessAll(entries, autostart.Checks{Signed: signedOK, Exists: exists})
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(struct {
					Entries []startupRow `json:"entries"`
					Notes   []string     `json:"notes,omitempty"`
				}{rows, notes})
			}
			fmt.Print(renderStartup(rows, notes, all, ui.Width()))
			return nil
		},
	}
	c.Flags().BoolVar(&all, "all", false, "list the entries that look ordinary too")
	c.Flags().BoolVar(&asJSON, "json", false, "print every entry and its flags as JSON")
	return c
}

// startupRow is an entry and what ABA thinks of it.
type startupRow struct {
	autostart.Entry
	Flags []autostart.Flag `json:"flags,omitempty"`
}

func signedOK(p string) (bool, string) {
	r := provenance.Verify(p)
	return r.Valid, r.Signer
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// assessAll assesses each entry, checking each file's signature once.
func assessAll(entries []autostart.Entry, c autostart.Checks) []startupRow {
	if c.Signed != nil {
		type sig struct {
			ok     bool
			signer string
		}
		seen := map[string]sig{}
		inner := c.Signed
		c.Signed = func(p string) (bool, string) {
			k := autostart.Norm(p)
			if s, ok := seen[k]; ok {
				return s.ok, s.signer
			}
			ok, who := inner(p)
			seen[k] = sig{ok, who}
			return ok, who
		}
	}
	rows := make([]startupRow, 0, len(entries))
	for _, e := range entries {
		rows = append(rows, startupRow{Entry: e, Flags: autostart.Assess(e, c)})
	}
	rank := func(r startupRow) int {
		switch {
		case autostart.Strong(r.Flags):
			return 0
		case len(r.Flags) > 0:
			return 1
		}
		return 2
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if a, b := rank(rows[i]), rank(rows[j]); a != b {
			return a < b
		}
		return strings.ToLower(rows[i].Label()) < strings.ToLower(rows[j].Label())
	})
	return rows
}

// renderStartup is the listing, in ABA's terminal look.
func renderStartup(rows []startupRow, notes []string, all bool, width int) string {
	var b strings.Builder
	b.WriteString(ui.Heading("What starts by itself") + "\n")
	var strong, notable, plain []startupRow
	for _, r := range rows {
		switch {
		case autostart.Strong(r.Flags):
			strong = append(strong, r)
		case len(r.Flags) > 0:
			notable = append(notable, r)
		default:
			plain = append(plain, r)
		}
	}
	show := func(r startupRow, mark string) {
		label := r.Label()
		if r.Disabled {
			label += ui.Dim.Render("  (switched off)")
		}
		b.WriteString("  " + mark + " " + ui.Bold.Render(label) + "\n")
		pad := "      "
		b.WriteString(pad + ui.Dim.Render("runs  ") + ui.Truncate(oneLine(r.Command), max(20, width-14)) + "\n")
		for _, f := range r.Flags {
			st := ui.Warn
			if f.Strong {
				st = ui.Bad
			}
			b.WriteString(pad + ui.Dim.Render("why   ") + st.Render(f.Text) + "\n")
		}
		if len(r.Flags) > 0 {
			b.WriteString(pad + ui.Dim.Render("undo  ") + r.Undo() + "\n")
		}
	}
	if len(strong) > 0 {
		b.WriteString("\n " + ui.Bad.Bold(true).Render(fmt.Sprintf("%s Worth a look (%d)", ui.IconWarn, len(strong))) + "\n")
		for _, r := range strong {
			show(r, ui.Bad.Render("●"))
		}
	}
	if len(notable) > 0 {
		b.WriteString("\n " + ui.Warn.Render(fmt.Sprintf("%s Unusual, probably fine (%d)", ui.IconDot, len(notable))) + "\n")
		for _, r := range notable {
			show(r, ui.Warn.Render("●"))
		}
	}
	if all && len(plain) > 0 {
		b.WriteString("\n " + ui.Good.Render(fmt.Sprintf("%s Look like ordinary software (%d)", ui.IconOK, len(plain))) + "\n")
		for _, r := range plain {
			show(r, ui.Good.Render("●"))
		}
	}
	b.WriteString("\n")
	switch {
	case len(rows) == 0:
		b.WriteString(" " + ui.Dim.Render("Nothing found that starts by itself.") + "\n")
	case len(strong)+len(notable) == 0:
		b.WriteString(" " + ui.Check(true, fmt.Sprintf("Everything that starts by itself (%d) looks like ordinary software.", len(rows))) + "\n")
	case !all:
		b.WriteString(" " + ui.Check(true, fmt.Sprintf("%d more %s like ordinary software", len(plain), map[bool]string{true: "looks", false: "look"}[len(plain) == 1])) + ui.Dim.Render("  (--all lists them)") + "\n")
	}
	for _, n := range notes {
		b.WriteString(" " + ui.Fainter.Render(n) + "\n")
	}
	if len(strong) > 0 {
		b.WriteString("\n " + ui.Dim.Render("\"Worth a look\" isn't a verdict: check what you don't recognise before removing it. ABA changes nothing here.") + "\n")
	}
	b.WriteString("\n")
	return b.String()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
