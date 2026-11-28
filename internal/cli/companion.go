package cli

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/companion"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

// runNativeHost serves the browser companion over stdin/stdout. Nothing
// else may be written to stdout: it's the message channel.
func runNativeHost(args []string) int {
	id, _ := companion.Caller(args)
	h := &companion.Host{Caller: id, Store: companion.DefaultStore(), VaultPath: vault.Path()}
	if err := h.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "aba companion:", err)
		return 1
	}
	return 0
}

func extensionCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "extension",
		Short: "The browser companion: offers to save logins you create or change in Chrome, Edge or Firefox",
		Long: "The companion extension notices when you submit a sign-up or change-password form and asks, on that\n" +
			"page, whether to save the new login to ABA. Only if you click Save is it sent to ABA, where it waits\n" +
			"encrypted in the vault's inbox until you approve it (aba vault inbox). It never reads sign-in forms,\n" +
			"keystrokes or the browser's saved passwords, and talks only to ABA on this computer.",
	}
	var ids []string
	install := &cobra.Command{
		Use: "install", Short: "Let the extension talk to ABA (registers ABA with Chrome, Edge and Firefox for your user)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			done, err := companion.Install(exe, ids)
			names := make([]string, 0, len(done))
			for n := range done {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				fmt.Println(" " + ui.Good.Render(ui.IconOK) + " " + n + ui.Dim.Render("  "+done[n]))
			}
			if err != nil {
				return err
			}
			fmt.Println("\n  Next: load the extension (see docs/EXTENSION.md), then " + ui.Code.Render("aba vault extension pair"))
			return nil
		},
	}
	install.Flags().StringSliceVar(&ids, "extension-id", nil, "also allow this extension id (a store-installed copy has its own)")
	c.AddCommand(install)
	c.AddCommand(&cobra.Command{
		Use: "pair", Short: "Show a one-time code to type into the extension", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := vault.InboxPublicKey(vault.Path()); err != nil {
				return err
			}
			code, err := companion.DefaultStore().NewPairCode()
			if err != nil {
				return err
			}
			fmt.Print("\n  Type this into the ABA extension's pairing box (click its icon):\n\n")
			fmt.Println("      " + ui.Bold.Render(code) + "\n")
			fmt.Println("  " + ui.Dim.Render("It works once, for 5 minutes. Never type it anywhere else: no website needs it."))
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "status", Short: "Which browsers know about ABA, and which extensions are paired", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Print(renderCompanion())
			return nil
		},
	})
	c.AddCommand(&cobra.Command{
		Use: "uninstall", Short: "Unregister ABA from the browsers and forget every pairing", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := companion.Uninstall(); err != nil {
				return err
			}
			fmt.Println(" " + ui.Good.Render(ui.IconOK) + " unregistered; offers already in the inbox stay until you review them")
			return nil
		},
	})
	return c
}

func renderCompanion() string {
	var b strings.Builder
	b.WriteString(ui.Heading("Browser companion") + "\n")
	reg := companion.Registered()
	for _, br := range companion.Browsers {
		if p, ok := reg[br.Name]; ok {
			b.WriteString(" " + ui.Check(true, br.Name+ui.Dim.Render("  "+p)) + "\n")
		} else {
			b.WriteString(" " + ui.Dim.Render(ui.IconDot+" "+br.Name+": not registered") + "\n")
		}
	}
	st, err := companion.DefaultStore().Load()
	if err != nil {
		b.WriteString(" " + ui.Warn.Render(err.Error()) + "\n")
		return b.String()
	}
	if len(st.Keys) == 0 {
		b.WriteString("  " + ui.Dim.Render("No extension paired yet: aba vault extension pair") + "\n")
	}
	for id := range st.Keys {
		b.WriteString(" " + ui.Check(true, "paired: "+id) + "\n")
	}
	if n := vault.InboxCount(vault.Path()); n > 0 {
		b.WriteString("  " + ui.Warn.Render(fmt.Sprintf("%d %s waiting:", n, map[bool]string{true: "login", false: "logins"}[n == 1])) + " " + ui.Code.Render("aba vault inbox") + "\n")
	}
	return b.String()
}

func inboxCmd() *cobra.Command {
	return &cobra.Command{
		Use: "inbox", Short: "Review logins the browser companion offered (save, or reject, each one)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return withVault(func(v *vault.Vault) error {
				offers, err := v.Inbox()
				if err != nil {
					return err
				}
				if len(offers) == 0 {
					fmt.Println(" " + ui.Dim.Render("Nothing waiting."))
					return nil
				}
				fmt.Println(ui.Heading("Offered by your browser"))
				fmt.Println(ui.Dim.Render("  Each was sent because you clicked Save on that page. Check the address: a look-alike site is a phishing site."))
				for i, o := range offers {
					if err := reviewOffer(v, o, i+1, len(offers)); err != nil {
						return err
					}
				}
				return nil
			})
		},
	}
}

func reviewOffer(v *vault.Vault, o vault.Offer, n, of int) error {
	into := v.Match(o)
	what := map[string]string{"new": "new account (sign-up form)", "change": "password changed (change-password form)"}[o.Kind]
	fmt.Printf("\n %s %s  %s\n", ui.Bold.Render(fmt.Sprintf("%d/%d", n, of)), ui.Bold.Render(vault.Host(o.URL)), ui.Dim.Render(o.Username))
	fmt.Printf("   %s, seen in %s %s\n   %s\n", what, o.Browser, ui.Ago(o.Seen), ui.Dim.Render(o.URL))
	action := "add it as a new login"
	if into != nil && o.Kind == "new" {
		fmt.Println("   " + ui.Warn.Render("You already have a login for this account in the vault."))
	}
	if into != nil {
		switch {
		case into.Password == o.Password:
			action = "only note that it was seen (this password is already in the vault)"
		case into.Pending != nil && into.Pending.Password == o.Password:
			action = "mark the rotation in progress as SUBMITTED (not confirmed: the site hasn't been seen to accept it)"
		default:
			action = "replace the password of " + into.Site() + " " + into.Username + ui.Dim.Render(" ("+into.ID+", set "+ui.Ago(into.Changed)+")")
		}
	}
	fmt.Println("   Saving will " + action)
	for {
		k, err := ask("   [s] save  [v] show the password  [r] reject  [l] later: ")
		if err != nil {
			return err
		}
		switch strings.ToLower(k) {
		case "v":
			fmt.Println("   password: " + o.Password)
		case "s":
			res, err := v.ApplyOffer(o, into)
			if err != nil {
				fmt.Println("   " + ui.Warn.Render(err.Error()))
				return nil
			}
			if err := v.Save(); err != nil {
				return err
			}
			vault.DropOffer(o)
			fmt.Println("   " + ui.Good.Render(ui.IconOK+" "+res))
			return nil
		case "r":
			vault.DropOffer(o)
			fmt.Println("   " + ui.Dim.Render("Rejected and deleted."))
			return nil
		case "l":
			return nil
		}
	}
}
