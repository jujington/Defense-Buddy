package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

// Account management: list, edit, duplicates, settings, and the recovery
// commands (restore a backup, accept an older vault on purpose).

func validCategory(c string) bool { return slices.Contains(vault.Categories(), c) }

func addManageCommands(c *cobra.Command) {
	var cat string
	list := &cobra.Command{
		Use: "list", Short: "Every login, with its details (no passwords)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				fmt.Print(renderList(v, cat))
				return nil
			})
		},
	}
	list.Flags().StringVar(&cat, "category", "", "only this category")
	c.AddCommand(list)

	var f editFlags
	edit := &cobra.Command{
		Use:   "edit <id>",
		Short: "Change a login's details, monitoring, schedule or password rules",
		Long: "Change any of a login's details. --password asks for the password (hidden) if the site's password\n" +
			"was changed outside ABA. --rotate-days 0 uses the vault's default; --monitor off leaves the login out of\n" +
			"health checks and rotation. --length/--no-symbols/--symbols set the site's own password rules.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				e, err := v.Get(args[0])
				if err != nil {
					return err
				}
				changed, err := f.apply(cmd, e)
				if err != nil {
					return err
				}
				if len(changed) == 0 {
					return errors.New("nothing to change: see aba vault edit --help")
				}
				v.Touch(e, strings.Join(changed, ", "))
				if err := v.Save(); err != nil {
					return err
				}
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " " + e.Site() + ": " + strings.Join(changed, ", ") + " changed")
				return nil
			})
		},
	}
	f.register(edit)
	c.AddCommand(edit)

	c.AddCommand(&cobra.Command{
		Use: "duplicates", Short: "Logins that look like the same account (same user name on the same site)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				ds := v.Duplicates()
				if len(ds) == 0 {
					fmt.Println(" " + ui.Good.Render(ui.IconOK+" No duplicates."))
					return nil
				}
				fmt.Println(ui.Heading("Possible duplicates"))
				for _, d := range ds {
					fmt.Println("  " + ui.Bold.Render(d.Why))
					for _, e := range d.Entries {
						fmt.Printf("    %s  %s  %s\n", ui.Dim.Render(e.ID), e.URL, ui.Dim.Render("changed "+ui.Ago(e.Changed)+prefixed(", from ", e.Source)))
					}
				}
				fmt.Println("\n  " + ui.Hint("Remove the stale one:", "aba vault remove <id>"))
				return nil
			})
		},
	})

	var rotDays, batch int
	settings := &cobra.Command{
		Use: "settings", Short: "The vault's defaults: rotation schedule and session size", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				s := v.Settings()
				if cmd.Flags().Changed("rotate-days") {
					if rotDays < 0 || rotDays > 3650 {
						return errors.New("--rotate-days must be 0 (only when at risk) to 3650")
					}
					s.RotateDays = rotDays
				}
				if cmd.Flags().Changed("batch") {
					if batch < 1 || batch > vault.MaxBatch {
						return fmt.Errorf("--batch must be 1 to %d", vault.MaxBatch)
					}
					s.Batch = batch
				}
				if cmd.Flags().Changed("rotate-days") || cmd.Flags().Changed("batch") {
					v.SetSettings(s)
					if err := v.Save(); err != nil {
						return err
					}
				}
				sched := "only when a password is at risk"
				if s.RotateDays > 0 {
					sched = fmt.Sprintf("every %d days, and when at risk", s.RotateDays)
				}
				fmt.Println(ui.Heading("Vault settings"))
				size := s.Batch
				if size == 0 {
					size = 5
				}
				fmt.Println("  Rotate:       " + sched)
				fmt.Printf("  Session size: %d logins\n", size)
				return nil
			})
		},
	}
	settings.Flags().IntVar(&rotDays, "rotate-days", 0, "rotate every login every N days (0: only when at risk)")
	settings.Flags().IntVar(&batch, "batch", 0, fmt.Sprintf("logins per rotation session (1-%d)", vault.MaxBatch))
	c.AddCommand(settings)

	c.AddCommand(&cobra.Command{
		Use:   "restore-backup",
		Short: "Put the previous vault (vault.aba.bak) back, deliberately",
		Long: "The backup is the vault as it was before the last save. It's only used when you ask: it must unlock with\n" +
			"your master password (so it's genuine and untampered), the current vault is kept beside it, and the\n" +
			"restored one is saved as the newest version.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := readSecret("Master password (hidden): ")
			if err != nil {
				return err
			}
			defer creds.Wipe(pw)
			p := vault.Path()
			bak, err := vault.OpenOlder(p+".bak", pw)
			if err != nil {
				return fmt.Errorf("the backup can't be used: %w", err)
			}
			s, _ := vault.ReadSummary(p + ".bak")
			n := len(bak.Entries())
			bak.Lock()
			if cur, err := vault.ReadSummary(p); err == nil {
				fmt.Printf(" Backup: %d logins, saved %s. Current vault: %d logins, saved %s.\n", n, ui.Ago(s.Updated), cur.Entries, ui.Ago(cur.Updated))
			} else {
				fmt.Printf(" Backup: %d logins, saved %s. The current vault file can't be read.\n", n, ui.Ago(s.Updated))
			}
			ans, err := ask(" Restore the backup? The current vault is kept beside it. Type yes: ")
			if err != nil || ans != "yes" {
				fmt.Println(" " + ui.Dim.Render("Nothing changed."))
				return err
			}
			v, kept, err := vault.RestoreBackup(p, pw, false)
			if errors.Is(err, vault.ErrCurrentUnreadable) {
				fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" "+err.Error()+"."))
				ans, aerr := ask(" Restore the backup anyway? The current file is kept beside it, unchanged. Type yes: ")
				if aerr != nil || ans != "yes" {
					fmt.Println(" " + ui.Dim.Render("Nothing changed."))
					return aerr
				}
				v, kept, err = vault.RestoreBackup(p, pw, true)
			}
			if err != nil {
				return err
			}
			defer v.Lock()
			fmt.Println(" " + ui.Good.Render(ui.IconOK+" Restored.") + ui.Dim.Render(" The vault it replaced is kept as "+filepath.Base(kept)))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "accept-older", Short: "Use a vault that's older than one ABA saw before (after restoring a copy on purpose)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := readSecret("Master password (hidden): ")
			if err != nil {
				return err
			}
			defer creds.Wipe(pw)
			v, err := vault.OpenOlder(vault.Path(), pw)
			if err != nil {
				return err
			}
			defer v.Lock()
			fmt.Printf(" This vault has %d logins and was saved %s.\n", len(v.Entries()), ui.Ago(v.Updated()))
			ans, err := ask(" Logins added or changed after that aren't in it. Use it anyway? Type yes: ")
			if err != nil || ans != "yes" {
				fmt.Println(" " + ui.Dim.Render("Nothing changed."))
				return err
			}
			v.Note("older vault accepted", "by you")
			if err := v.Save(); err != nil {
				return err
			}
			fmt.Println(" " + ui.Good.Render(ui.IconOK+" Accepted: it's now the newest version."))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "clipboard-test",
		Short: "Check that copied passwords are kept out of clipboard history and cleared (uses a test string)",
		Long: "Copies a harmless test string (never a password), checks that the marks that keep it out of clipboard\n" +
			"history (Win+V), cloud clipboard and monitors are on the clipboard with it, clears it, and checks that a\n" +
			"later copy of yours is left alone. Replaces whatever is on the clipboard now. What it can't check: whether\n" +
			"a third-party clipboard manager honours the marks (Windows' own history does).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println(ui.Heading("Clipboard self-test"))
			bad := 0
			for _, ch := range vault.SelfTest() {
				fmt.Println(" " + ui.Check(ch.OK, ch.Name+prefixed(": ", ch.Detail)))
				if !ch.OK {
					bad++
				}
			}
			if bad > 0 {
				return fmt.Errorf("%d clipboard checks failed", bad)
			}
			return nil
		},
	})
}

// ask reads one line from the shared stdin.
func ask(prompt string) (string, error) {
	fmt.Print(prompt)
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

type editFlags struct {
	title, url, loginURL, user, email, category, priority, monitor, symbols string
	rotateDays, length                                                      int
	noSymbols, password, clearRules                                         bool
}

func (f *editFlags) register(c *cobra.Command) {
	fl := c.Flags()
	fl.StringVar(&f.title, "title", "", "a name for the login")
	fl.StringVar(&f.url, "url", "", "the site's address")
	fl.StringVar(&f.loginURL, "login-url", "", "the sign-in page")
	fl.StringVar(&f.user, "user", "", "user name")
	fl.StringVar(&f.email, "email", "", "email address on the account")
	fl.StringVar(&f.category, "category", "", "email, manager, money, admin, social or other")
	fl.StringVar(&f.priority, "priority", "", "high, normal or low (rotation order)")
	fl.StringVar(&f.monitor, "monitor", "", "on or off (health checks and rotation)")
	fl.IntVar(&f.rotateDays, "rotate-days", 0, "rotate every N days (0: the vault's default)")
	fl.IntVar(&f.length, "length", 0, "the site's password length (8-128)")
	fl.BoolVar(&f.noSymbols, "no-symbols", false, "the site doesn't accept symbols")
	fl.StringVar(&f.symbols, "symbols", "", "the only symbols the site accepts")
	fl.BoolVar(&f.clearRules, "clear-rules", false, "forget the site's password rules")
	fl.BoolVar(&f.password, "password", false, "set the current password (asked hidden): it was changed outside ABA")
}

func (f *editFlags) apply(c *cobra.Command, e *vault.Entry) ([]string, error) {
	var changed []string
	set := func(flag string, dst *string, val string, max int) error {
		if !c.Flags().Changed(flag) {
			return nil
		}
		if len(val) > max || strings.ContainsAny(val, "\x00\r\n") {
			return fmt.Errorf("--%s is too long or has line breaks", flag)
		}
		*dst = strings.TrimSpace(val)
		changed = append(changed, flag)
		return nil
	}
	for _, s := range []struct {
		flag string
		dst  *string
		val  string
		max  int
	}{{"title", &e.Title, f.title, 512}, {"url", &e.URL, f.url, 2048}, {"login-url", &e.LoginURL, f.loginURL, 2048}, {"user", &e.Username, f.user, 512}, {"email", &e.Email, f.email, 512}} {
		if err := set(s.flag, s.dst, s.val, s.max); err != nil {
			return nil, err
		}
	}
	if c.Flags().Changed("category") {
		if !validCategory(f.category) {
			return nil, fmt.Errorf("unknown category %q: one of %s", f.category, strings.Join(vault.Categories(), ", "))
		}
		e.Category = f.category
		changed = append(changed, "category")
	}
	if c.Flags().Changed("priority") {
		switch f.priority {
		case "high", "low":
			e.Priority = f.priority
		case "normal", "":
			e.Priority = ""
		default:
			return nil, errors.New("--priority is high, normal or low")
		}
		changed = append(changed, "priority")
	}
	if c.Flags().Changed("monitor") {
		switch f.monitor {
		case "on":
			e.Unmonitored = false
		case "off":
			e.Unmonitored = true
		default:
			return nil, errors.New("--monitor is on or off")
		}
		changed = append(changed, "monitoring")
	}
	if c.Flags().Changed("rotate-days") {
		if f.rotateDays < 0 || f.rotateDays > 3650 {
			return nil, errors.New("--rotate-days is 0 to 3650")
		}
		e.RotateDays = f.rotateDays
		changed = append(changed, "schedule")
	}
	if f.clearRules {
		e.Rules = nil
		changed = append(changed, "password rules")
	} else if c.Flags().Changed("length") || f.noSymbols || c.Flags().Changed("symbols") {
		r := vault.Rules{Length: f.length, NoSymbols: f.noSymbols, Symbols: f.symbols}
		if _, err := vault.GenerateFor(&r, 20); err != nil {
			return nil, err
		}
		e.Rules = &r
		changed = append(changed, "password rules")
	}
	if f.password {
		if e.Pending != nil {
			return nil, errors.New("a rotation is in progress for this login: finish it with aba vault rotate first")
		}
		b, err := readSecret("Current password for " + e.Site() + " (hidden): ")
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, errors.New("empty password: nothing changed")
		}
		e.SetPassword(string(b), "edited")
		creds.Wipe(b)
		e.Risk = nil
		changed = append(changed, "password")
	}
	return changed, nil
}

func renderList(v *vault.Vault, cat string) string {
	var b strings.Builder
	b.WriteString(ui.Heading("Logins") + "\n")
	n := 0
	for _, e := range v.Entries() {
		if cat != "" && e.Category != cat {
			continue
		}
		n++
		flags := []string{"[" + e.Category + "]"}
		if e.Priority != "" {
			flags = append(flags, e.Priority+" priority")
		}
		if e.Unmonitored {
			flags = append(flags, "not monitored")
		}
		if d := v.DueAt(e); !d.IsZero() {
			flags = append(flags, "rotate by "+d.Format("2 Jan 2006"))
		}
		b.WriteString(fmt.Sprintf("  %s  %s  %s %s\n", ui.Dim.Render(e.ID), ui.Bold.Render(e.Site()), ui.Dim.Render(firstNonEmpty(e.Username, e.Email)), ui.Fainter.Render(strings.Join(flags, " · "))))
		meta := []string{"password set " + ui.Ago(e.Changed)}
		if !e.Updated.IsZero() {
			meta = append(meta, "edited "+ui.Ago(e.Updated))
		}
		if !e.Synced.IsZero() {
			meta = append(meta, "last seen in a browser "+ui.Ago(e.Synced))
		}
		if e.Source != "" {
			meta = append(meta, "from "+e.Source)
		}
		if e.Pending != nil {
			meta = append(meta, ui.Warn.Render("rotation "+e.Pending.State))
		}
		b.WriteString("      " + ui.Dim.Render(strings.Join(meta, " · ")) + "  " + riskText(e) + "\n")
	}
	if n == 0 {
		b.WriteString("  " + ui.Dim.Render("none") + "\n")
	}
	return b.String()
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// The clipboard helper runs detached, so it leaves its result here for the
// next `aba vault` to report: a clear that failed must not go unnoticed.
type clipStatus struct {
	Time    time.Time `json:"time"`
	Cleared bool      `json:"cleared"`
	Error   string    `json:"error,omitempty"`
}

func clipStatusPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "A Better Antivirus", "clipboard-clear.json")
}

func writeClipStatus(cleared bool, err error) {
	s := clipStatus{Time: time.Now(), Cleared: cleared}
	if err != nil {
		s.Error = err.Error()
	}
	b, _ := json.Marshal(s)
	os.MkdirAll(filepath.Dir(clipStatusPath()), 0o700)
	os.WriteFile(clipStatusPath(), b, 0o600)
}

func clipStatusNote() string {
	b, err := os.ReadFile(clipStatusPath())
	if err != nil {
		return ""
	}
	var s clipStatus
	if json.Unmarshal(b, &s) != nil || s.Error == "" || time.Since(s.Time) > 24*time.Hour {
		return ""
	}
	return "The clipboard couldn't be cleared " + ui.Ago(s.Time) + " (" + s.Error + "): a password may still be on it. Copy something else to replace it."
}
