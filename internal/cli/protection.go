package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/protection"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- protection ----

func protectionCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "protection",
		Short: "Every protection, and whether it's on, off, broken or not built",
		Long: "Lists each protection on this PC and its real state. Nothing is rounded up: a protection that isn't\n" +
			"working says so, and the ones ABA doesn't have are listed with who covers them (usually Windows itself).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			d := ui.LoadStatus()
			if d.Err != nil {
				return d.Err
			}
			running := d.Service == svcctl.Running && d.State != nil && !d.State.Heartbeat.IsZero() && time.Since(d.State.Heartbeat) < 10*time.Minute
			cs := protection.Components(protection.Inputs{Cfg: d.Cfg, State: d.State, OS: runtime.GOOS, Running: running, Limited: d.Limited})
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(cs)
			}
			fmt.Print(renderProtection(cs))
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print as JSON")
	return c
}

func renderProtection(cs []protection.Component) string {
	var b strings.Builder
	b.WriteString(ui.Heading("Protection, component by component") + "\n")
	mark := map[string]string{
		protection.On:      ui.Good.Render("●"),
		protection.Limited: ui.Warn.Render("●"),
		protection.Off:     ui.Fainter.Render("○"),
		protection.Failed:  ui.Bad.Render("●"),
		protection.Unknown: ui.Fainter.Render("?"),
		protection.Missing: ui.Fainter.Render("·"),
	}
	word := map[string]string{
		protection.On:      ui.Good.Render("on"),
		protection.Limited: ui.Warn.Render("limited"),
		protection.Off:     ui.Dim.Render("off"),
		protection.Failed:  ui.Bad.Bold(true).Render("NOT WORKING"),
		protection.Unknown: ui.Dim.Render("unknown"),
		protection.Missing: ui.Fainter.Render("not in ABA"),
	}
	area := ""
	for _, c := range cs {
		if c.Area != area {
			area = c.Area
			b.WriteString("\n " + ui.Section.Render(area) + "\n")
		}
		line := fmt.Sprintf("  %s %-46s %s", mark[c.State], c.Name, word[c.State])
		if c.Detail != "" {
			line += ui.Dim.Render("  " + c.Detail)
		}
		if c.Fix != "" && c.State != protection.On {
			line += "  " + ui.Code.Render(c.Fix)
		}
		b.WriteString(line + "\n")
	}
	sum := protection.Summary(cs)
	b.WriteString("\n " + fmt.Sprintf("%d on", sum[protection.On]))
	if n := sum[protection.Failed]; n > 0 {
		b.WriteString(ui.Bad.Bold(true).Render(fmt.Sprintf(" · %d not working", n)))
	}
	if n := sum[protection.Off]; n > 0 {
		b.WriteString(ui.Dim.Render(fmt.Sprintf(" · %d off", n)))
	}
	b.WriteString(ui.Fainter.Render(fmt.Sprintf(" · %d not in ABA", sum[protection.Missing])) + "\n")
	b.WriteString(" " + ui.Dim.Render("ABA works alongside Microsoft Defender: keep it on. ABA catches what signatures miss; Defender scans files.") + "\n\n")
	return b.String()
}
