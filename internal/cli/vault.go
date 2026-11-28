package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/creds"
	"github.com/vulnix0x4/a-better-antivirus/internal/report"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

// The vault is yours, not the machine's: it lives in your profile and needs
// no administrator rights. Everything that touches it asks for the master
// password and forgets the key when the command ends (or, in a rotation
// session, after a few idle minutes).

const (
	vaultIdle     = 5 * time.Minute  // a rotation session locks after this long without input
	clipClearTime = 30 * time.Second // a copied password is cleared after this
)

func unlockVault() (*vault.Vault, error) {
	pw, err := readSecret("Master password (hidden): ")
	if err != nil {
		return nil, err
	}
	defer creds.Wipe(pw)
	return vault.Open(vault.Path(), pw)
}

// withVault unlocks, runs fn, and locks again whatever happens.
func withVault(fn func(v *vault.Vault) error) error {
	v, err := unlockVault()
	if err != nil {
		return err
	}
	defer v.Lock()
	return fn(v)
}

func vaultCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "vault",
		Short: "Your password vault: health, and replacing weak, reused and breached passwords",
		Long: "An encrypted password vault in your own profile (Argon2id + AES-256-GCM), and a guided way to replace\n" +
			"the passwords that need it, most urgent first, without ever losing one: each new password is saved before\n" +
			"you use it. ABA doesn't change passwords on websites itself (there's no standard way to, and automating\n" +
			"sites' forms breaks and trips their security): it opens each site's own change page and keeps track.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				fmt.Print(renderVault(v))
				return nil
			})
		},
	}
	c.AddCommand(&cobra.Command{
		Use: "init", Short: "Create your vault (choose a master password)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Println(ui.Dim.Render(" The master password unlocks everything and can't be recovered: if it's lost, so is the vault.") + "\n" +
				ui.Dim.Render(" Use 4 or more random words, and don't use it anywhere else."))
			a, err := readSecret("New master password (hidden): ")
			if err != nil {
				return err
			}
			defer creds.Wipe(a)
			b, err := readSecret("Again: ")
			if err != nil {
				return err
			}
			defer creds.Wipe(b)
			if string(a) != string(b) {
				return errors.New("the two didn't match")
			}
			if st := creds.Assess(a); st.Rating == creds.Weak {
				return fmt.Errorf("%w (%s)", vault.ErrWeakMaster, strings.Join(st.Reasons, "; "))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if n, err := creds.NewPwned().Count(ctx, a); err == nil && n > 0 {
				return fmt.Errorf("that password is in Pwned Passwords (%s times): choose another", thousands(n))
			}
			v, err := vault.Create(vault.Path(), a)
			if err != nil {
				return err
			}
			v.Lock()
			fmt.Println(" " + ui.Good.Render(ui.IconOK) + " Vault created: " + vault.Path())
			fmt.Println("   " + ui.Hint("Next:", "aba vault import <export.csv>") + ui.Dim.Render("  then  ") + ui.Code.Render("aba vault health"))
			return nil
		},
	})
	var shred bool
	imp := &cobra.Command{
		Use: "import <export.csv>", Short: "Import a passwords export from a browser or password manager", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				res, err := v.Import(f)
				f.Close()
				if err != nil {
					return err
				}
				fmt.Printf(" %s %d logins imported", ui.Good.Render(ui.IconOK), res.Added)
				if res.Duplicates > 0 {
					fmt.Printf(ui.Dim.Render(", %d already in the vault"), res.Duplicates)
				}
				if res.NoPassword > 0 {
					fmt.Printf(ui.Dim.Render(", %d without a password (passkeys, notes) skipped"), res.NoPassword)
				}
				if res.Invalid > 0 {
					fmt.Printf(ui.Warn.Render(", %d skipped: a field too long or with line breaks"), res.Invalid)
				}
				fmt.Println()
				if shred {
					if err := creds.Shred(args[0]); err != nil {
						return fmt.Errorf("couldn't delete the export: %w", err)
					}
					fmt.Println(" " + ui.Good.Render(ui.IconOK) + " export overwritten and deleted" + ui.Dim.Render(" (copies in OneDrive, backups or the Recycle Bin aren't reached)"))
				} else {
					fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" Delete the export now: every password is in it in plain text.") + ui.Dim.Render(" (--shred does it)"))
				}
				fmt.Println("   " + ui.Hint("Next:", "aba vault health"))
				return nil
			})
		},
	}
	imp.Flags().BoolVar(&shred, "shred", false, "overwrite and delete the export afterwards")
	c.AddCommand(imp)

	var url, user, email, category, loginURL string
	var gen bool
	add := &cobra.Command{
		Use: "add", Short: "Add a login (password typed in hidden, or --generate)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				var pw string
				if gen {
					var err error
					if pw, err = vault.Generate(20); err != nil {
						return err
					}
				} else {
					b, err := readSecret("Password for " + url + " (hidden): ")
					if err != nil {
						return err
					}
					pw = string(b)
					creds.Wipe(b)
				}
				if category != "" && !validCategory(category) {
					return fmt.Errorf("unknown category %q: one of %s", category, strings.Join(vault.Categories(), ", "))
				}
				e, err := v.Add(vault.Entry{URL: url, Username: user, Password: pw, Email: email, Category: category, LoginURL: loginURL})
				if err != nil {
					return err
				}
				if err := v.Save(); err != nil {
					return err
				}
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " added " + e.Site() + ui.Dim.Render("  ("+e.ID+")"))
				return nil
			})
		},
	}
	add.Flags().StringVar(&url, "url", "", "the site (https://…)")
	add.Flags().StringVar(&user, "user", "", "user name or email")
	add.Flags().StringVar(&email, "email", "", "the email address on the account (if not the user name)")
	add.Flags().StringVar(&category, "category", "", "email, manager, money, admin, social or other (default: guessed)")
	add.Flags().StringVar(&loginURL, "login-url", "", "the sign-in page, if it isn't the site's address")
	add.Flags().BoolVar(&gen, "generate", false, "generate a strong password instead of typing one")
	add.MarkFlagRequired("url")
	c.AddCommand(add)

	var offline bool
	health := &cobra.Command{
		Use: "health", Short: "Find weak, reused and breached passwords in the vault", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				var pw *creds.Pwned
				if !offline {
					pw = creds.NewPwned()
				}
				sites, note := breachedSites()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				err := v.Health(ctx, pw, sites)
				fmt.Print(renderVault(v))
				if err != nil {
					fmt.Println(" " + ui.Warn.Render(ui.IconWarn+" Pwned Passwords check incomplete: ") + err.Error())
				}
				if note != "" {
					fmt.Println(" " + ui.Fainter.Render(note))
				}
				return nil
			})
		},
	}
	health.Flags().BoolVar(&offline, "offline", false, "skip the Pwned Passwords check")
	c.AddCommand(health)

	var batch, length int
	rot := &cobra.Command{
		Use:   "rotate",
		Short: "Replace passwords that need it, a few at a time, guided",
		Long: "Picks up any rotation left unfinished first, then lists the logins that need a new password (breached\n" +
			"first, then email and password managers, banks, admin, social, the rest) for you to choose from. For each one:\n" +
			"a new password is generated and saved in the vault, the site's own change-password page opens (if you agree),\n" +
			"you change it there, and tell ABA whether the site accepted it. Nothing is ever recorded as changed unless\n" +
			"you say the site confirmed it; a failed or unfinished one keeps both passwords, so you can't be locked out.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				r := &rotator{v: v, in: stdin, out: os.Stdout, open: report.Open, copy: copyAndClear, idle: vaultIdle, length: length}
				if !cmd.Flags().Changed("batch") && v.Settings().Batch > 0 {
					batch = v.Settings().Batch
				}
				return r.run(min(max(batch, 1), vault.MaxBatch))
			})
		},
	}
	rot.Flags().IntVar(&batch, "batch", 5, fmt.Sprintf("how many logins per session (at most %d; default from aba vault settings)", vault.MaxBatch))
	rot.Flags().IntVar(&length, "length", 20, "length of new passwords")
	c.AddCommand(rot)

	var useNew bool
	cp := &cobra.Command{
		Use: "copy <id>", Short: fmt.Sprintf("Copy a login's password to the clipboard (cleared after %d s unless you've copied something else)", int(clipClearTime.Seconds())), Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				e, err := v.Get(args[0])
				if err != nil {
					return err
				}
				pw := e.Password
				if useNew {
					if e.Pending == nil {
						return errors.New("no rotation in progress for this login: no new password to copy")
					}
					pw = e.Pending.Password
				}
				if err := copyAndClear(pw); err != nil {
					return err
				}
				fmt.Printf(" %s copied; it's cleared in %d s if you haven't copied anything else by then\n", ui.Good.Render(ui.IconOK), int(clipClearTime.Seconds()))
				return nil
			})
		},
	}
	cp.Flags().BoolVar(&useNew, "new", false, "copy the new password of a rotation in progress")
	c.AddCommand(cp)
	c.AddCommand(&cobra.Command{
		Use: "show <id>", Short: "Show a login's password on screen", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				e, err := v.Get(args[0])
				if err != nil {
					return err
				}
				fmt.Println(" " + ui.Bold.Render(e.Site()) + ui.Dim.Render("  "+e.Username))
				fmt.Println("   password: " + e.Password)
				if e.Pending != nil {
					fmt.Println("   " + ui.Warn.Render("new (rotation unfinished): ") + e.Pending.Password)
				}
				for _, p := range e.Previous {
					fmt.Println("   " + ui.Dim.Render("before "+p.Until.Format("2 Jan 2006")+" ("+p.Why+"): ") + p.Password)
				}
				fmt.Println(ui.Dim.Render(" Clear your terminal when done (cls)."))
				return nil
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "discard <id>", Short: "Drop an unfinished rotation's new password (only if the old one still signs in)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				e, err := v.Get(args[0])
				if err != nil {
					return err
				}
				fmt.Println(ui.Warn.Render(" Only do this if you just signed in to "+e.Site()+" with the OLD password.") + " Type yes: ")
				if line, _ := stdin.ReadString('\n'); strings.TrimSpace(line) != "yes" {
					return errors.New("not discarded")
				}
				return v.Discard(e)
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "remove <id>", Short: "Delete a login from the vault", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				e, err := v.Get(args[0])
				if err != nil {
					return err
				}
				if err := v.Remove(e.ID); err != nil {
					return err
				}
				return v.Save()
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "history [id]", Short: "Every import, rotation and change, or one login's (no passwords)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				hs := v.History()
				if len(args) == 1 {
					e, err := v.Get(args[0])
					if err != nil {
						return err
					}
					hs = v.HistoryOf(e.ID)
				}
				for _, h := range hs {
					fmt.Printf(" %s  %-34s %s%s\n", h.Time.Format("2006-01-02 15:04"), h.Action, h.Site, ui.Dim.Render(prefixed("  ", h.Note)))
				}
				return nil
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "generate", Short: "Print a strong random password", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pw, err := vault.Generate(20)
			if err != nil {
				return err
			}
			fmt.Println(pw)
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "master", Short: "Change the master password", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				a, err := readSecret("New master password (hidden): ")
				if err != nil {
					return err
				}
				defer creds.Wipe(a)
				b, err := readSecret("Again: ")
				if err != nil {
					return err
				}
				defer creds.Wipe(b)
				if string(a) != string(b) {
					return errors.New("the two didn't match")
				}
				if st := creds.Assess(a); st.Rating == creds.Weak {
					return vault.ErrWeakMaster
				}
				if err := v.ChangeMaster(a); err != nil {
					return err
				}
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " master password changed")
				return nil
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "clear-clipboard <seq> <seconds>", Hidden: true, Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			seq, _ := strconv.ParseUint(args[0], 10, 32)
			secs, _ := strconv.Atoi(args[1])
			time.Sleep(time.Duration(min(max(secs, 1), 300)) * time.Second)
			cleared, err := vault.ClearIfUnchanged(uint32(seq))
			writeClipStatus(cleared, err)
			return err
		},
	})
	addManageCommands(c)
	c.AddCommand(extensionCmd(), inboxCmd())
	return c
}

func prefixed(p, s string) string {
	if s == "" {
		return ""
	}
	return p + s
}

// copyAndClear copies, and leaves a small helper to clear the clipboard
// after clipClearTime even if this command has ended by then.
func copyAndClear(s string) error {
	seq, missing, err := vault.Copy(s)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		fmt.Fprintln(os.Stderr, " "+ui.Warn.Render(ui.IconWarn+" Windows didn't take every privacy mark, so this copy may appear in clipboard history (Win+V): ")+strings.Join(missing, ", "))
	}
	if err := startClipboardClear(seq, clipClearTime); err != nil {
		return fmt.Errorf("copied, but ABA couldn't start the timer that clears it, so clear the clipboard yourself (copy something else): %w", err)
	}
	return nil
}

// breachedSites reads the breach watch's results (admin-only) to match
// against logins; without admin rights it returns a note instead.
func breachedSites() ([]vault.BreachedSite, string) {
	sec, err := config.LoadSecrets()
	if err != nil || sec.Breaches == nil {
		return nil, "Breaches of your sites (from `aba breaches`) are matched only when run as administrator."
	}
	var out []vault.BreachedSite
	for _, list := range sec.Breaches.Found {
		for _, r := range list {
			t, _ := time.Parse("2006-01-02", strings.SplitN(r.AddedDate, "T", 2)[0])
			if r.Domain != "" && !t.IsZero() {
				out = append(out, vault.BreachedSite{Domain: r.Domain, Title: r.Title, Added: t})
			}
		}
	}
	return out, ""
}

func riskText(e *vault.Entry) string {
	r := e.Risk
	if r == nil {
		return ui.Dim.Render("not checked")
	}
	var w []string
	if r.Pwned > 0 {
		w = append(w, ui.Bad.Render(fmt.Sprintf("in breaches %s times", thousands(r.Pwned))))
	}
	if r.Breach != "" {
		w = append(w, ui.Bad.Render("site breached ("+r.Breach+") after it was set"))
	}
	if r.Reused > 0 {
		w = append(w, ui.Warn.Render(fmt.Sprintf("used on %d other %s", r.Reused, map[bool]string{true: "login", false: "logins"}[r.Reused == 1])))
	}
	if r.Weak {
		w = append(w, ui.Warn.Render("weak"+prefixed(": ", r.Why)))
	}
	if len(w) == 0 {
		return ui.Good.Render("ok")
	}
	return strings.Join(w, ui.Dim.Render(" · "))
}

// renderVault is the vault's overview: health, unfinished rotations, what to
// change first. Never a password.
func renderVault(v *vault.Vault) string {
	var b strings.Builder
	es := v.Entries()
	b.WriteString(ui.Heading("Password vault") + "\n")
	cand, pend := v.Candidates(), v.PendingEntries()
	checked := 0
	for _, e := range es {
		if e.Risk != nil {
			checked++
		}
	}
	b.WriteString(fmt.Sprintf("  %d logins", len(es)))
	if checked < len(es) {
		b.WriteString(ui.Dim.Render(fmt.Sprintf(" · %d not checked yet (aba vault health)", len(es)-checked)))
	}
	b.WriteString("\n")
	if len(pend) > 0 {
		b.WriteString("\n " + ui.Warn.Bold(true).Render(fmt.Sprintf("%s %d unfinished %s", ui.IconWarn, len(pend), map[bool]string{true: "rotation", false: "rotations"}[len(pend) == 1])) +
			ui.Dim.Render(": the site may have either password. Finish with aba vault rotate.") + "\n")
		for _, e := range pend {
			b.WriteString(fmt.Sprintf("   %s %s  %s\n", ui.Bold.Render(e.Site()), ui.Dim.Render(e.Username), ui.Dim.Render("new password saved "+ui.Ago(e.Pending.Created)+", "+e.Pending.State)))
		}
	}
	if due := v.Due(time.Now()); len(due) > 0 {
		b.WriteString("  " + ui.Warn.Render(fmt.Sprintf("%s %d scheduled %s due", ui.IconWarn, len(due), map[bool]string{true: "rotation", false: "rotations"}[len(due) == 1])) + ui.Dim.Render(" (aba vault rotate)") + "\n")
	}
	if n := vault.InboxCount(vault.Path()); n > 0 {
		b.WriteString("  " + ui.Warn.Render(fmt.Sprintf("%s %d %s offered by your browser", ui.IconWarn, n, map[bool]string{true: "login", false: "logins"}[n == 1])) + ui.Dim.Render(" (aba vault inbox)") + "\n")
	}
	if n := clipStatusNote(); n != "" {
		b.WriteString("  " + ui.Warn.Render(ui.IconWarn+" "+n) + "\n")
	}
	if len(cand) == 0 && checked > 0 {
		b.WriteString("\n  " + ui.Good.Render(ui.IconOK+" Nothing needs changing.") + ui.Dim.Render(" (Not being in a known breach doesn't make a password safe.)") + "\n\n")
		return b.String()
	}
	if len(cand) > 0 {
		b.WriteString(ui.Heading("Change these first") + "\n")
		for i, e := range cand {
			if i == 15 {
				b.WriteString(ui.Dim.Render(fmt.Sprintf("   … and %d more", len(cand)-15)) + "\n")
				break
			}
			b.WriteString(fmt.Sprintf("  %2d. %s  %s %s\n      %s\n", i+1, ui.Bold.Render(e.Site()), ui.Dim.Render(e.Username), ui.Fainter.Render("["+e.Category+"]"), riskText(e)))
		}
		b.WriteString("\n  " + ui.Hint("Start:", "aba vault rotate") + "\n\n")
	}
	return b.String()
}

// ---- The guided rotation session ----

type rotator struct {
	v      *vault.Vault
	in     *bufio.Reader
	out    io.Writer
	open   func(string) error
	copy   func(string) error
	idle   time.Duration
	length int
}

var errIdle = errors.New("locked after inactivity: nothing was lost (every new password is saved), run aba vault rotate again")

// ask reads a line, or gives up after the idle time.
func (r *rotator) ask(prompt string) (string, error) {
	fmt.Fprint(r.out, prompt)
	ch := make(chan string, 1)
	errc := make(chan error, 1)
	go func() {
		s, err := r.in.ReadString('\n')
		if err != nil && s == "" {
			errc <- err
			return
		}
		ch <- strings.TrimSpace(s)
	}()
	select {
	case s := <-ch:
		return s, nil
	case err := <-errc:
		return "", err
	case <-time.After(r.idle):
		fmt.Fprintln(r.out)
		return "", errIdle
	}
}

func (r *rotator) run(batch int) error {
	o := r.out
	fmt.Fprintln(o, ui.Heading("Password rotation"))
	fmt.Fprintln(o, ui.Dim.Render("  A few at a time. ABA opens each site's own page; you change the password there and say what happened."))
	// Unfinished ones first: the site may have either password.
	queue := append([]*vault.Entry(nil), r.v.PendingEntries()...)
	if len(queue) > 0 {
		fmt.Fprintln(o, "\n "+ui.Warn.Bold(true).Render(fmt.Sprintf("%d unfinished from before: these come first.", len(queue))))
	}
	cand := r.v.Candidates()
	if len(cand) > 0 {
		fmt.Fprintln(o, ui.Heading("Need a new password (most urgent first)"))
		for i, e := range cand {
			fmt.Fprintf(o, "  %2d. %s  %s %s\n      %s\n", i+1, ui.Bold.Render(e.Site()), ui.Dim.Render(e.Username), ui.Fainter.Render("["+e.Category+"]"), riskText(e))
		}
		if len(cand) > 0 && (cand[0].Category == vault.CatEmail || cand[0].Category == vault.CatManager || hasCat(cand, vault.CatEmail) || hasCat(cand, vault.CatManager)) {
			fmt.Fprintln(o, "  "+ui.Dim.Render("Email and password-manager accounts can reset the others: do those first."))
		}
		sel, err := r.ask(fmt.Sprintf("\n Which? Numbers (1,3-5), \"all\", or Enter for none. Up to %d this session: ", batch))
		if err != nil {
			return err
		}
		picked, err := pick(sel, len(cand))
		if err != nil {
			return err
		}
		for _, i := range picked {
			queue = append(queue, cand[i])
		}
	} else if len(queue) == 0 {
		fmt.Fprintln(o, "\n  "+ui.Good.Render("Nothing needs changing.")+ui.Dim.Render(" Run aba vault health first if you haven't."))
		return nil
	}
	if len(queue) > batch {
		fmt.Fprintln(o, ui.Dim.Render(fmt.Sprintf("  Doing %d now; run it again for the rest.", batch)))
		queue = queue[:batch]
	}
	done, failed, later := 0, 0, 0
	for i, e := range queue {
		res, err := r.one(e, i+1, len(queue))
		if err != nil {
			return err
		}
		switch res {
		case "done":
			done++
		case "failed":
			failed++
		default:
			later++
		}
	}
	fmt.Fprintf(o, "\n %s %d changed (confirmed by you) · %d failed · %d left for later\n", ui.IconOK, done, failed, later)
	if failed+later > 0 {
		fmt.Fprintln(o, ui.Dim.Render("  Unfinished ones keep both passwords in the vault and come first next time: aba vault rotate"))
	}
	if done > 0 {
		fmt.Fprintln(o, ui.Dim.Render("  Sign in to each changed site once more soon, with the new password, to be sure it took."))
	}
	return nil
}

func hasCat(es []*vault.Entry, c string) bool {
	for _, e := range es {
		if e.Category == c {
			return true
		}
	}
	return false
}

// one walks through one login. It returns "done", "failed" or "later".
func (r *rotator) one(e *vault.Entry, n, of int) (string, error) {
	o := r.out
	fmt.Fprintf(o, "\n %s %s  %s  %s\n", ui.Bold.Render(fmt.Sprintf("%d/%d", n, of)), ui.Bold.Render(e.Site()), ui.Dim.Render(e.Username), ui.Fainter.Render("["+e.Category+"]"))
	if e.Risk != nil {
		fmt.Fprintln(o, "   why: "+riskText(e))
	}
	newPW, resumed, err := r.v.Begin(e, r.length)
	if err != nil {
		return "", fmt.Errorf("couldn't save a new password, so nothing was started: %w", err)
	}
	if resumed {
		fmt.Fprintln(o, "   "+ui.Warn.Render("Unfinished from "+ui.Ago(e.Pending.Created)+": the site may already have the new password. Try signing in with it first."))
	} else {
		fmt.Fprintln(o, "   "+ui.Good.Render("New password generated and saved in the vault.")+ui.Dim.Render(" It's safe even if you stop now."))
	}
	urls := vault.ChangeURLs(e)
	if len(urls) == 0 {
		fmt.Fprintln(o, "   "+ui.Warn.Render("No web address for this login: change it in the app or site by hand."))
	} else {
		ans, err := r.ask(fmt.Sprintf("   Open %s's change-password page in your browser? [Y/n] ", e.Site()))
		if err != nil {
			return "", err
		}
		fmt.Fprintln(o, "   "+ui.Dim.Render(urls[0]))
		if len(urls) > 1 {
			fmt.Fprintln(o, "   "+ui.Dim.Render("if that page isn't found: "+urls[len(urls)-1]))
		}
		if ans == "" || strings.HasPrefix(strings.ToLower(ans), "y") {
			if err := r.open(urls[0]); err != nil {
				fmt.Fprintln(o, "   "+ui.Warn.Render("Couldn't open the browser: ")+err.Error()+ui.Dim.Render(" (open the address above yourself)"))
			}
		}
	}
	fmt.Fprintln(o, "   On that page: enter your current password, then the new one.")
	for {
		k, err := r.ask("   [c] copy current  [n] copy new  [s] show new  [u] I've submitted it  [d] done  [f] it failed  [l] later: ")
		if err != nil {
			return "", err
		}
		switch strings.ToLower(k) {
		case "c", "n":
			pw := e.Password
			if k == "n" || k == "N" {
				pw = newPW
			}
			if err := r.copy(pw); err != nil {
				fmt.Fprintln(o, "   "+ui.Warn.Render(err.Error()))
			} else {
				fmt.Fprintf(o, "   %s copied (cleared in %d s unless you copy something else)\n", ui.IconOK, int(clipClearTime.Seconds()))
			}
		case "s":
			fmt.Fprintln(o, "   new password: "+newPW)
		case "u":
			if err := r.v.Submit(e, "submitted by you"); err != nil {
				return "", err
			}
			fmt.Fprintln(o, "   "+ui.Dim.Render("Recorded as submitted, not changed: tell ABA [d] once the site confirms it."))
		case "d":
			yes, err := r.ask(fmt.Sprintf("   Did %s say the password was changed? [y/N] ", e.Site()))
			if err != nil {
				return "", err
			}
			if !strings.HasPrefix(strings.ToLower(yes), "y") {
				fmt.Fprintln(o, "   "+ui.Dim.Render("Not recorded as changed. Pick [f] if it failed, or [l] to come back to it."))
				continue
			}
			if err := r.v.Confirm(e); err != nil {
				return "", fmt.Errorf("couldn't save: %w (the new password is still in the vault as unfinished)", err)
			}
			fmt.Fprintln(o, "   "+ui.Good.Render(ui.IconOK+" Recorded as changed (confirmed by you)."))
			return "done", nil
		case "f":
			note, err := r.ask("   What did the site say? (optional): ")
			if err != nil {
				return "", err
			}
			if err := r.v.Fail(e, note); err != nil {
				return "", err
			}
			fmt.Fprintln(o, "   "+ui.Warn.Render("Kept as failed: your old password stays current, and the new one is kept in case the site took it after all."))
			return "failed", nil
		case "l":
			fmt.Fprintln(o, "   "+ui.Dim.Render("Left unfinished: both passwords stay in the vault, and it comes first next time."))
			return "later", nil
		}
	}
}

// pick parses "1,3-5", "all" or "" against n choices (1-based in, 0-based out).
func pick(s string, n int) ([]int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return nil, nil
	}
	if s == "all" {
		out := make([]int, n)
		for i := range out {
			out[i] = i
		}
		return out, nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("not a number: %q", part)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
				return nil, fmt.Errorf("not a range: %q", part)
			}
		}
		if a < 1 || b > n || a > b {
			return nil, fmt.Errorf("%q is outside 1-%d", part, n)
		}
		for i := a; i <= b; i++ {
			if !seen[i-1] {
				seen[i-1] = true
				out = append(out, i-1)
			}
		}
	}
	sort.Ints(out)
	return out, nil
}
