package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/intel"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/quarantine"
	"github.com/vulnix0x4/a-better-antivirus/internal/scan"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- scan ----

func scanCmd() *cobra.Command {
	var asJSON, quar, all bool
	var limit int
	c := &cobra.Command{
		Use:   "scan <file or folder>...",
		Short: "Examine files without running them: known malware, and what they'd do",
		Long: "Checks each file's fingerprint against ABA's local threat intelligence (`aba intel`), and reads programs,\n" +
			"scripts, shortcuts and zips for what they'd do: injection or keylogging imports, packing, scripts that download\n" +
			"and run code, names disguised as documents, where it was downloaded from, who signed it. Nothing is run, and\n" +
			"nothing (not even a fingerprint) leaves this PC.\n\n" +
			"Only a fingerprint match is \"malicious\". \"Suspicious\" means strong findings in a file nobody vouches for.\n" +
			"\"No threat found\" means just that: it isn't proof a file is safe. ABA's intelligence is far smaller than a\n" +
			"commercial antivirus's: keep Microsoft Defender on.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			db, err := intel.Open(paths.IntelDir())
			if err != nil {
				// Damaged intelligence mustn't stop a scan: analyse without it.
				fmt.Fprintln(os.Stderr, " "+ui.Warn.Render(ui.IconWarn+" Threat intelligence unreadable ("+err.Error()+"): scanning without fingerprints."))
				db, _ = intel.Open(filepath.Join(os.TempDir(), fmt.Sprint("aba-no-intel-", os.Getpid())))
			}
			o := scan.Options{DB: db, Verify: provenance.Verify, Origin: func(p string) *origin.Origin { return origin.Of(p) },
				Skip: func(p string, d fs.DirEntry) bool {
					return d.IsDir() && (paths.Same(p, paths.DataDir()) || strings.EqualFold(d.Name(), "$Recycle.Bin") || strings.EqualFold(d.Name(), "System Volume Information"))
				}}
			if !asJSON {
				fmt.Println(ui.Heading("Scan") + "\n  " + ui.Dim.Render(intelLine(db)))
			}
			var results []scan.Result
			counts := map[string]int{}
			start := time.Now()
			for _, a := range args {
				err := scan.Walk(a, o, limit, func(r scan.Result) {
					counts[r.Verdict]++
					if asJSON {
						results = append(results, r)
						return
					}
					if r.Verdict != scan.NoThreat || all {
						fmt.Print(renderScanResult(r))
					}
				})
				if err != nil {
					return err
				}
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}
			total := 0
			for _, n := range counts {
				total += n
			}
			fmt.Printf("\n  %d files in %s:  ", total, time.Since(start).Round(100*time.Millisecond))
			fmt.Print(ui.Bad.Bold(true).Render(fmt.Sprintf("%d malicious", counts[scan.Malicious])) + ui.Dim.Render(" · "))
			fmt.Print(ui.Warn.Render(fmt.Sprintf("%d suspicious", counts[scan.Suspicious])) + ui.Dim.Render(" · "))
			fmt.Print(fmt.Sprintf("%d no threat found", counts[scan.NoThreat]))
			if counts[scan.Skipped] > 0 {
				fmt.Print(ui.Dim.Render(fmt.Sprintf(" · %d skipped", counts[scan.Skipped])))
			}
			fmt.Println()
			if quar && counts[scan.Malicious] > 0 {
				s := quarantine.Store{Dir: paths.QuarantineDir()}
				for _, a := range args {
					scan.Walk(a, o, limit, func(r scan.Result) {
						if r.Verdict != scan.Malicious {
							return
						}
						it, err := s.Put(r.Path, r.SHA256, "known malware: "+familyOr(r.Intel), r.Intel.Family, "", true)
						if err != nil {
							fmt.Println("  " + ui.Bad.Render(ui.IconBad+" couldn't quarantine "+r.Path+": ") + err.Error())
							return
						}
						fmt.Println("  " + ui.Good.Render(ui.IconOK) + " quarantined " + r.Path + ui.Dim.Render("  ("+it.ID+")"))
					})
				}
			} else if counts[scan.Malicious] > 0 {
				fmt.Println("  " + ui.Hint("Quarantine what's malicious:", "aba scan --quarantine <same paths>"))
			}
			if counts[scan.Suspicious] > 0 {
				fmt.Println("  " + ui.Dim.Render("Suspicious isn't proof: check those files on VirusTotal by fingerprint (shown above) before deleting anything."))
			}
			fmt.Println()
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print every result as JSON")
	c.Flags().BoolVar(&quar, "quarantine", false, "quarantine files whose fingerprint is known malware")
	c.Flags().BoolVar(&all, "all", false, "list files with no threat found too")
	c.Flags().IntVar(&limit, "limit", 0, "stop after this many files per path (0: no limit)")
	return c
}

func familyOr(h *intel.Hit) string {
	if h != nil && h.Family != "" {
		return h.Family
	}
	return "unnamed family"
}

func intelLine(db *intel.DB) string {
	if db.Len() == 0 {
		return "No threat intelligence yet: only what files do is checked. Add it with `aba intel update` (free abuse.ch key)."
	}
	l := fmt.Sprintf("Threat intelligence: %d known malware fingerprints, %s.", db.Len(), db.Meta.Age(time.Now()))
	if db.Meta.Stale(time.Now()) {
		l += " Out of date: aba intel update"
	}
	return l
}

func renderScanResult(r scan.Result) string {
	var b strings.Builder
	var tag string
	switch r.Verdict {
	case scan.Malicious:
		tag = ui.Bad.Bold(true).Render("MALICIOUS ")
	case scan.Suspicious:
		tag = ui.Warn.Bold(true).Render("SUSPICIOUS")
	case scan.Skipped:
		tag = ui.Dim.Render("skipped   ")
	default:
		tag = ui.Good.Render("no threat ")
	}
	b.WriteString("\n  " + tag + " " + ui.Bold.Render(r.Path) + "\n")
	pad := "             "
	if r.Error != "" {
		b.WriteString(pad + ui.Dim.Render(r.Error) + "\n")
	}
	if r.Intel != nil {
		b.WriteString(pad + ui.Bad.Render("known malware: "+familyOr(r.Intel)) + ui.Dim.Render(" (MalwareBazaar fingerprint)") + "\n")
	}
	for _, f := range r.Findings {
		st := ui.Warn
		if f.Strong {
			st = ui.Bad
		}
		b.WriteString(pad + st.Render("· ") + f.Text + "\n")
	}
	if r.Signature != nil {
		b.WriteString(pad + ui.Dim.Render("signature: "+r.Signature.String()) + "\n")
	}
	if r.Origin != nil {
		b.WriteString(pad + ui.Dim.Render("downloaded from: "+r.Origin.Where()) + "\n")
	}
	if r.SHA256 != "" && r.Verdict != scan.NoThreat {
		b.WriteString(pad + ui.Fainter.Render("sha256 "+r.SHA256) + "\n")
	}
	return b.String()
}

// ---- intel ----

func intelCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "intel",
		Short: "Local threat intelligence: known malware fingerprints (status, update, import, key)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			db, err := intel.Open(paths.IntelDir())
			if err != nil {
				return err
			}
			fmt.Println(ui.Heading("Threat intelligence") + "\n  " + intelLine(db))
			for _, s := range db.Meta.Sources {
				fmt.Printf("  %s %s  %s\n", ui.Dim.Render("·"), s.Name, ui.Dim.Render(fmt.Sprintf("%d added, last %s", s.Added, s.Updated.Format("2006-01-02 15:04"))))
			}
			fmt.Println("\n  " + ui.Fainter.Render("Kept on this PC; scans look up fingerprints here and send nothing anywhere.") + "\n")
			return nil
		},
	}
	c.AddCommand(&cobra.Command{
		Use: "update", Short: "Add MalwareBazaar's last 48 hours of malware fingerprints (needs your free abuse.ch key)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			sec, err := config.LoadSecrets()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			n, total, err := intel.UpdateRecent(ctx, paths.IntelDir(), sec.AbuseKey)
			if err != nil {
				return err
			}
			fmt.Printf(" %s %d new fingerprints added; %d in all.\n", ui.Good.Render(ui.IconOK), n, total)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "import <file>", Short: "Import a MalwareBazaar CSV export (full dump) or a list of SHA-256 hashes", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			entries, err := intel.Parse(f)
			f.Close()
			if err != nil {
				return err
			}
			var n, total int
			err = intel.WithLock(paths.IntelDir(), func() error {
				db, err := intel.Open(paths.IntelDir())
				if err != nil {
					return err
				}
				n = db.Add("imported: "+filepath.Base(args[0]), entries, time.Now())
				total = db.Len()
				return db.Save()
			})
			if err != nil {
				return err
			}
			fmt.Printf(" %s %d fingerprints read, %d new; %d in all.\n", ui.Good.Render(ui.IconOK), len(entries), n, total)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "key", Short: "Set your abuse.ch Auth-Key (free at https://auth.abuse.ch/), typed in hidden", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			k, err := readSecret("abuse.ch Auth-Key (hidden): ")
			if err != nil {
				return err
			}
			key := strings.TrimSpace(string(k))
			creds.Wipe(k)
			if key == "" {
				return errors.New("nothing typed")
			}
			sec, err := config.LoadSecrets()
			if err != nil {
				return err
			}
			sec.AbuseKey = key
			if err := config.SaveSecrets(sec); err != nil {
				return err
			}
			fmt.Println(" " + ui.Good.Render(ui.IconOK) + " key saved (encrypted, admin-only). The service updates twice a day; now: " + ui.Code.Render("aba intel update"))
			return nil
		},
	})
	return c
}

// ---- quarantine ----

func quarantineCmd() *cobra.Command {
	store := func() quarantine.Store { return quarantine.Store{Dir: paths.QuarantineDir()} }
	c := &cobra.Command{
		Use:   "quarantine",
		Short: "Files ABA took out of harm's way (list, restore, delete, verify, log)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			list, err := store().List()
			if err != nil {
				return err
			}
			fmt.Println(ui.Heading("Quarantine"))
			if len(list) == 0 {
				fmt.Println("  " + ui.Dim.Render("Empty.") + "\n")
				return nil
			}
			for _, it := range list {
				fam := ""
				if it.Family != "" {
					fam = ui.Bad.Render("  " + it.Family)
				}
				fmt.Printf("  %s  %s%s\n      %s\n", ui.Code.Render(it.ID), ui.Bold.Render(it.Path), fam,
					ui.Dim.Render(fmt.Sprintf("%s · %s · %s · sha256 %s", it.When.Format("2006-01-02 15:04"), it.Reason, humanBytes(it.Size), it.SHA256[:16]+"…")))
			}
			fmt.Println("\n  " + ui.Hint("Put one back:", "aba quarantine restore <id>") + ui.Dim.Render("  ·  ") + ui.Hint("Delete for good:", "aba quarantine delete <id>") + "\n")
			return nil
		},
	}
	var to string
	var force bool
	restore := &cobra.Command{
		Use: "restore <id>", Short: "Put a file back (never overwrites; known malware needs --force)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			dest, err := store().Restore(args[0], to, force)
			if err != nil {
				return err
			}
			fmt.Println(" " + ui.Good.Render(ui.IconOK) + " restored to " + dest + ui.Dim.Render(" (fingerprint checked)"))
			return nil
		},
	}
	restore.Flags().StringVar(&to, "to", "", "restore somewhere else (a folder or a file name)")
	restore.Flags().BoolVar(&force, "force", false, "restore even known malware")
	c.AddCommand(restore)
	c.AddCommand(&cobra.Command{
		Use: "delete <id>", Short: "Delete a quarantined file for good", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			it, err := store().Delete(args[0])
			if err != nil {
				return err
			}
			fmt.Println(" " + ui.Good.Render(ui.IconOK) + " deleted " + it.Path + ui.Dim.Render(" (its record stays in the quarantine log)"))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "verify", Short: "Check every quarantined copy still matches its fingerprint", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			list, err := store().List()
			if err != nil {
				return err
			}
			bad := 0
			for _, it := range list {
				if err := store().Verify(it); err != nil {
					bad++
					fmt.Println(" " + ui.Bad.Render(ui.IconBad+" "+it.ID+": ") + err.Error())
				}
			}
			fmt.Printf(" %s %d checked, %d damaged\n", ui.Check(bad == 0, ""), len(list), bad)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "log", Short: "Every quarantine, restore and delete, oldest first", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			log, err := store().Log()
			if err != nil {
				return err
			}
			for _, e := range log {
				line := fmt.Sprintf("%s  %-10s %s", e.Time.Format("2006-01-02 15:04:05"), e.Action, e.Path)
				if e.To != "" && e.To != e.Path {
					line += " → " + e.To
				}
				fmt.Println(" " + line + ui.Dim.Render("  "+e.Reason))
			}
			return nil
		},
	})
	return c
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
