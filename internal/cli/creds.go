package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- password ----

func passwordCmd() *cobra.Command {
	c := &cobra.Command{Use: "password", Short: "Is a password known to criminals, weak, or reused?"}
	c.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Check one password, typed in hidden (only 5 characters of its hash leave this PC)",
		Long: "Checks a password against Have I Been Pwned's Pwned Passwords and for the patterns crackers try first.\n" +
			"The password is typed in hidden and never stored or logged. Its SHA-1 is made here, and only the first 5 of its\n" +
			"40 characters are sent: the service answers with every breached hash starting that way, and the match happens\n" +
			"on this PC (k-anonymity).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := readSecret("Password to check (hidden): ")
			if err != nil {
				return err
			}
			defer creds.Wipe(pw)
			if len(pw) == 0 {
				return errors.New("nothing typed")
			}
			st := creds.Assess(pw)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			n, err := creds.NewPwned().Count(ctx, pw)
			fmt.Println()
			switch {
			case err != nil:
				fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" Couldn't reach Pwned Passwords: ") + err.Error())
			case n > 0:
				fmt.Println(" " + ui.Bad.Bold(true).Render(fmt.Sprintf("%s Known to criminals: seen %s times in data breaches.", ui.IconBad, thousands(n))))
				fmt.Println("   " + ui.Dim.Render("Attackers try these first. Don't use it anywhere; change it wherever you do."))
			default:
				fmt.Println(" " + ui.Good.Render(ui.IconOK+" Not in Pwned Passwords.") + ui.Dim.Render(" That only means it isn't in a known breach, not that it's safe."))
			}
			fmt.Println(" " + strengthLine(st))
			for _, r := range st.Reasons {
				fmt.Println("   " + ui.Dim.Render("· "+r))
			}
			fmt.Println()
			return nil
		},
	})

	var offline, shred, asJSON bool
	audit := &cobra.Command{
		Use:   "audit <export.csv>",
		Short: "Check every password in an export you made from your browser or password manager",
		Long: "Export your saved passwords as CSV (Chrome/Edge/Brave: Password Manager > Settings > Export; Firefox:\n" +
			"Passwords > ⋯ > Export), then run this. It finds passwords known to criminals, reused ones and weak ones, and\n" +
			"reports by site and user name; no password is ever shown, stored or sent (only 5 characters of each hash).\n" +
			"ABA never reads your browser's password store itself: that's exactly what an infostealer does.\n" +
			"The export holds every password in plain text: delete it afterwards (--shred overwrites and deletes it).",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			var pw *creds.Pwned
			if !offline {
				pw = creds.NewPwned()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			rep, err := creds.Audit(ctx, f, pw)
			f.Close()
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(rep); err != nil {
					return err
				}
			} else {
				fmt.Print(renderAudit(rep))
			}
			if shred {
				if err := creds.Shred(args[0]); err != nil {
					return fmt.Errorf("couldn't delete the export: %w", err)
				}
				fmt.Fprintln(os.Stderr, " "+ui.Good.Render(ui.IconOK+" Export overwritten and deleted.")+
					ui.Dim.Render(" Copies may remain in OneDrive, backups or the Recycle Bin, and an SSD may keep old blocks: check those."))
			} else {
				fmt.Fprintln(os.Stderr, " "+ui.Warn.Render(ui.IconWarn+" Delete the export now: it holds every password in plain text.")+ui.Dim.Render(" (--shred does it)"))
			}
			return nil
		},
	}
	audit.Flags().BoolVar(&offline, "offline", false, "skip the Pwned Passwords check (nothing leaves this PC)")
	audit.Flags().BoolVar(&shred, "shred", false, "overwrite and delete the export when done")
	audit.Flags().BoolVar(&asJSON, "json", false, "print the results as JSON (no passwords in it)")
	c.AddCommand(audit)
	return c
}

// stdin is the one buffered reader of standard input every prompt uses.
var stdin = bufio.NewReader(os.Stdin)

func readSecret(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	// Piped in: read one line (no echo to worry about), from the one reader
	// every prompt shares (a reader of its own would buffer the next lines
	// away from the next prompt).
	line, err := stdin.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	return []byte(strings.TrimRight(string(line), "\r\n")), nil
}

func strengthLine(s creds.Strength) string {
	switch s.Rating {
	case creds.Weak:
		return ui.Bad.Render("Weak") + ui.Dim.Render(":")
	case creds.Fair:
		return ui.Warn.Render("Fair") + ui.Dim.Render(": long passphrases of 4+ random words are stronger")
	}
	return ui.Good.Render("Strong") + ui.Dim.Render(": no common pattern found, and it's long enough")
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// renderAudit is an audit report in ABA's terminal look. Never a password.
func renderAudit(r creds.Report) string {
	var b strings.Builder
	pwned, reused, weak := r.Counts()
	b.WriteString(ui.Heading("Password audit") + "\n")
	b.WriteString(fmt.Sprintf("  %d saved logins", len(r.Entries)))
	if r.Skipped > 0 {
		b.WriteString(ui.Dim.Render(fmt.Sprintf(" (%d without a password skipped)", r.Skipped)))
	}
	b.WriteString("\n\n")
	line := func(n int, what string, st func(...string) string) {
		mark := ui.Good.Render(ui.IconOK)
		if n > 0 {
			mark = st(ui.IconBad)
		}
		b.WriteString(fmt.Sprintf("  %s %d %s\n", mark, n, what))
	}
	if r.Checked {
		line(pwned, "known to criminals (in Pwned Passwords)", ui.Bad.Render)
	} else {
		b.WriteString("  " + ui.Warn.Render(ui.IconWarn) + " not checked against Pwned Passwords")
		if r.CheckErr != "" {
			b.WriteString(ui.Dim.Render(": " + r.CheckErr))
		}
		b.WriteString("\n")
	}
	line(reused, "use a password that's used elsewhere too", ui.Warn.Render)
	line(weak, "weak", ui.Warn.Render)

	shown := 0
	for _, e := range r.Entries {
		if e.Pwned <= 0 && e.Reused == 0 && e.Strength.Rating != creds.Weak {
			continue
		}
		if shown == 0 {
			b.WriteString(ui.Heading("Change these first") + "\n")
		}
		shown++
		who := e.Site
		if e.Username != "" {
			who += ui.Dim.Render("  " + e.Username)
		}
		var why []string
		if e.Pwned > 0 {
			why = append(why, ui.Bad.Render(fmt.Sprintf("in breaches %s times", thousands(e.Pwned))))
		}
		if e.Reused > 0 {
			why = append(why, ui.Warn.Render(fmt.Sprintf("same password on %d other %s", e.Reused, map[bool]string{true: "login", false: "logins"}[e.Reused == 1])))
		}
		if e.Strength.Rating == creds.Weak {
			w := "weak"
			if len(e.Strength.Reasons) > 0 {
				w += ": " + e.Strength.Reasons[0]
			}
			why = append(why, ui.Warn.Render(w))
		}
		b.WriteString("  " + ui.Bold.Render(who) + "\n      " + strings.Join(why, ui.Dim.Render(" · ")) + "\n")
	}
	if shown == 0 {
		b.WriteString("\n  " + ui.Good.Render("Nothing urgent.") + ui.Dim.Render(" (Not being in a known breach doesn't make a password safe.)") + "\n")
	}
	b.WriteString("\n  " + ui.Dim.Render("Use a password manager's generator for the new ones, and turn on two-factor sign-in where you can.") + "\n\n")
	return b.String()
}

// ---- breaches ----

func breachesCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "breaches",
		Short: "Email addresses you watch for data breaches (Have I Been Pwned)",
		Long: "Lists every known data breach the addresses you chose appear in, what each exposed and what to do, and\n" +
			"checks again daily (the service does it, and tells your phone about new ones without naming the address).\n" +
			"Needs your own Have I Been Pwned API key (haveibeenpwned.com/API/Key): HIBP charges for searches by email.\n" +
			"The addresses are sent to HIBP and nowhere else; they, the key and the results are kept encrypted, admin-only.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMonitor(false, func(m *config.BreachMonitor) (bool, error) {
				fmt.Print(renderBreaches(m))
				changed := m.Counts().New > 0
				creds.MarkRead(m)
				return changed, nil
			})
		},
	}
	c.AddCommand(&cobra.Command{
		Use: "add <email>...", Short: "Watch one or more addresses (and check them now)", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMonitor(true, func(m *config.BreachMonitor) (bool, error) {
				for _, a := range args {
					ok, err := creds.Add(m, a)
					if err != nil {
						return false, err
					}
					if ok {
						fmt.Println(" " + ui.Good.Render(ui.IconOK) + " watching " + a)
					} else {
						fmt.Println(" " + ui.Dim.Render("already watching "+a))
					}
				}
				return true, nil
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "remove <email>", Short: "Stop watching an address and forget what was found for it", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMonitor(false, func(m *config.BreachMonitor) (bool, error) {
				if !creds.Remove(m, args[0]) {
					return false, fmt.Errorf("not watching %s", args[0])
				}
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " stopped watching " + args[0] + ui.Dim.Render(" and deleted its results"))
				return true, nil
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "check", Short: "Check every address now", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withMonitor(true, func(m *config.BreachMonitor) (bool, error) { return true, nil })
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "key", Short: "Set your Have I Been Pwned API key (typed in hidden)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := readSecret("Have I Been Pwned API key (hidden): ")
			if err != nil {
				return err
			}
			key := strings.TrimSpace(string(k))
			creds.Wipe(k)
			if key == "" {
				return errors.New("nothing typed")
			}
			return withMonitor(false, func(m *config.BreachMonitor) (bool, error) {
				m.APIKey = key
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " key saved (encrypted, admin-only)")
				return true, nil
			})
		},
	})
	for _, p := range []struct {
		use, short string
		paused     bool
	}{{"pause", "Stop the daily check (keeps the addresses and results)", true}, {"resume", "Start the daily check again", false}} {
		c.AddCommand(&cobra.Command{
			Use: p.use, Short: p.short, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				return withMonitor(false, func(m *config.BreachMonitor) (bool, error) {
					m.Paused = p.paused
					fmt.Println(" " + ui.Good.Render(ui.IconOK) + " daily check " + map[bool]string{true: "paused", false: "on"}[p.paused])
					return true, nil
				})
			},
		})
	}
	return c
}

// withMonitor loads the breach watch from the secrets, runs fn, and, when fn
// changed it, saves it (and the counts the dashboard shows). With check, it
// then checks every address before saving.
func withMonitor(check bool, fn func(m *config.BreachMonitor) (bool, error)) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	sec, err := config.LoadSecrets()
	if err != nil {
		return err
	}
	if sec.Breaches == nil {
		sec.Breaches = &config.BreachMonitor{}
	}
	m := sec.Breaches
	changed, err := fn(m)
	if err != nil {
		return err
	}
	if check {
		if len(m.Emails) == 0 {
			fmt.Println(" " + ui.Dim.Render("No addresses yet: ") + ui.Code.Render("aba breaches add you@example.com"))
		} else if m.APIKey == "" {
			fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" "+creds.ErrNoKey.Error()))
		} else {
			fmt.Println(" " + ui.Dim.Render(fmt.Sprintf("Checking %d %s with Have I Been Pwned…", len(m.Emails), map[bool]string{true: "address", false: "addresses"}[len(m.Emails) == 1])))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			_, cerr := creds.Check(ctx, creds.NewHIBP(m.APIKey), m, creds.CheckOptions{Gap: 7 * time.Second})
			cancel()
			changed = true
			if cerr != nil {
				fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" "+cerr.Error()))
			}
			fmt.Print(renderBreaches(m))
			creds.MarkRead(m)
		}
	}
	if !changed {
		return nil
	}
	if err := config.SaveSecrets(sec); err != nil {
		return err
	}
	cs := m.Counts()
	return config.UpdateState(func(st *config.State) error { st.Creds = &cs; return nil })
}

// renderBreaches is the watch, address by address, in ABA's look.
func renderBreaches(m *config.BreachMonitor) string {
	var b strings.Builder
	b.WriteString(ui.Heading("Credentials: data breaches") + "\n")
	if len(m.Emails) == 0 {
		b.WriteString("  " + ui.Dim.Render("Not watching any address. ") + ui.Hint("Start:", "aba breaches add you@example.com") + "\n\n")
		return b.String()
	}
	cs := m.Counts()
	state := ui.Good.Render("checked daily")
	switch {
	case m.APIKey == "":
		state = ui.Warn.Render("no API key: ") + ui.Code.Render("aba breaches key")
	case m.Paused:
		state = ui.Warn.Render("paused") + ui.Dim.Render(" (aba breaches resume)")
	}
	last := "never"
	if !m.LastCheck.IsZero() {
		last = ui.Ago(m.LastCheck)
	}
	b.WriteString(fmt.Sprintf("  %d %s · %s · last check %s\n", cs.Monitored, map[bool]string{true: "address", false: "addresses"}[cs.Monitored == 1], state, last))
	if m.LastError != "" {
		b.WriteString("  " + ui.Bad.Render(ui.IconBad+" last check failed: ") + m.LastError + "\n")
	}
	for _, email := range m.Emails {
		list := creds.Records(m, email)
		_, checked := m.Found[strings.ToLower(strings.TrimSpace(email))]
		b.WriteString("\n  " + ui.Bold.Render(email))
		switch {
		case !checked:
			b.WriteString(ui.Dim.Render("  not checked yet") + "\n")
			continue
		case len(list) == 0:
			b.WriteString("  " + ui.Good.Render(ui.IconOK+" in no breach Have I Been Pwned knows of") + "\n")
			continue
		}
		b.WriteString("  " + ui.Bad.Render(fmt.Sprintf("in %d %s", len(list), map[bool]string{true: "breach", false: "breaches"}[len(list) == 1])) + "\n")
		for _, r := range list {
			tag := ""
			if r.New {
				tag = ui.Warn.Bold(true).Render("NEW ")
			}
			title := r.Title
			if r.Domain != "" {
				title += ui.Dim.Render(" (" + r.Domain + ")")
			}
			b.WriteString("    " + tag + ui.Bold.Render(title) + "\n")
			var when []string
			if r.BreachDate != "" {
				when = append(when, "happened "+r.BreachDate)
			}
			if r.AddedDate != "" {
				when = append(when, "published "+strings.SplitN(r.AddedDate, "T", 2)[0])
			}
			if len(when) > 0 {
				b.WriteString("      " + ui.Dim.Render(strings.Join(when, " · ")) + "\n")
			}
			pw, exposed := creds.Exposed(r)
			ex := ui.Dim.Render("exposed: ") + exposed
			if pw {
				ex = ui.Dim.Render("exposed: ") + ui.Bad.Render(exposed)
			}
			b.WriteString("      " + ex + "\n")
			var flags []string
			if r.Verified {
				flags = append(flags, ui.Good.Render("verified"))
			} else {
				flags = append(flags, ui.Warn.Render("unverified"))
			}
			if r.Fabricated {
				flags = append(flags, ui.Warn.Render("data likely fabricated"))
			}
			if r.SpamList {
				flags = append(flags, "spam list")
			}
			if r.StealerLog {
				flags = append(flags, ui.Bad.Render("from a stealer log"))
			}
			if r.Sensitive {
				flags = append(flags, "sensitive")
			}
			b.WriteString("      " + strings.Join(flags, ui.Dim.Render(" · ")) + "\n")
			for _, a := range creds.Advice(r) {
				b.WriteString("      " + ui.Dim.Render(ui.IconArr+" ") + a + "\n")
			}
		}
	}
	b.WriteString("\n  " + ui.Fainter.Render("Breach data: Have I Been Pwned (haveibeenpwned.com). Not being listed means not in a breach HIBP knows of, not that an account is safe.") + "\n\n")
	return b.String()
}
