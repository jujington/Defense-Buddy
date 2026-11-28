package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Ransomware in Downloads starts vssadmin to delete the shadow copies: the
// program that started it is frozen and the alert says what it ran.
func TestBackupDestroyerIsFrozen(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\u\Downloads\invoice_viewer.exe`
	e.HandleAccess(&detect.Access{PID: 700, Image: img, Op: detect.OpBackups, Time: time.Now(), Backups: &detect.Backups{
		Command: `vssadmin.exe Delete Shadows /All /Quiet`, Rule: "shadow-delete",
		What: "deletes the shadow copies Windows keeps of your files (Previous Versions, System Restore)", ChildPID: 701, ChildName: "vssadmin.exe"}})
	a := only(f)
	if a == nil {
		t.Fatal("no alert")
	}
	if a.Kind != alerts.KindBackups || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("want a critical backups alert that froze it: %+v", a)
	}
	if a.Title != "Ransomware warning sign: invoice_viewer.exe went to destroy your backups" {
		t.Errorf("title: %q", a.Title)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != BackupGuard || a.Baits[0].Access != "backups" || !strings.Contains(a.Baits[0].Path, "Delete Shadows") {
		t.Errorf("hit: %+v", a.Baits)
	}
	why := strings.Join(a.Verdict.Reasons, " | ")
	for _, w := range []string{"deletes the shadow copies", "vssadmin.exe (pid 701)", "It's mine"} {
		if !strings.Contains(why, w) {
			t.Errorf("reasons missing %q: %s", w, why)
		}
	}
	if steps := strings.Join(alerts.Checklist(a), " "); !strings.Contains(steps, "Don't restart the PC") {
		t.Errorf("checklist: %s", steps)
	}
}
