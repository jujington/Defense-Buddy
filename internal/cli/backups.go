package cli

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

func backupsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "backups [on|off]",
		Short: "Stop programs that go to destroy your backups (ransomware's first step)",
		Long: "Ransomware deletes Windows' shadow copies (Previous Versions, System Restore) and backups, switches off\n" +
			"startup repair and erases the logs, so nothing can be brought back, and then encrypts. With this on, ABA\n" +
			"reads the command line of every new vssadmin, wmic, wbadmin, bcdedit, wevtutil, PowerShell and cmd, and\n" +
			"when one of those commands is run, freezes the program that ran it and alerts you (per your response settings).\n\n" +
			"It sees new programs through the network record, so `aba recorder` must be on. Off by default while it's new.\n" +
			"An administrator cleaning up shadow copies on purpose answers the alert \"It's mine\".",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if runtime.GOOS != "windows" {
				return exitf("the backup guard is for Windows")
			}
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.BackupGuard {
					state = ui.Good.Render("on")
				}
				fmt.Println("The backup guard is " + state + ".  " + ui.Hint("Change:", "aba backups on|off"))
				if cfg.BackupGuard && cfg.NoRecorder {
					fmt.Println(ui.Warn.Render(ui.IconWarn+" It needs the network record, which is off: ") + ui.Code.Render("aba recorder on"))
				}
				return nil
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.BackupGuard = true
			case "off":
				cfg.BackupGuard = false
			default:
				return exitf("use `aba backups on` or `aba backups off`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			if cfg.BackupGuard {
				fmt.Println(ui.Good.Render(ui.IconOK) + " Backup guard on")
				if cfg.NoRecorder {
					fmt.Println(ui.Warn.Render(ui.IconWarn+" It needs the network record, which is off: ") + ui.Code.Render("aba recorder on"))
				}
			} else {
				fmt.Println(ui.Good.Render(ui.IconOK) + " Backup guard off")
			}
			return install.Reload()
		},
	}
}
