package service

import (
	"testing"
	"time"
)

func TestGuardDecision(t *testing.T) {
	var seen guardSeen
	now := time.Now()
	// Ransomware (pid 100) runs cmd.exe (200), which runs vssadmin (300).
	m, target := guardDecision(&seen, 200, 100, `C:\Windows\System32\cmd.exe`, `cmd.exe /c vssadmin delete shadows /all /quiet`, now)
	if m == nil || target != 100 {
		t.Fatalf("cmd.exe: %+v target %d, want the ransomware (100)", m, target)
	}
	if m, _ := guardDecision(&seen, 300, 200, `C:\Windows\System32\vssadmin.exe`, `vssadmin delete shadows /all /quiet`, now.Add(time.Second)); m != nil {
		t.Fatal("vssadmin, started by the cmd.exe already reported, raised a second alert")
	}
	// Long after: a new incident.
	if m, target := guardDecision(&seen, 301, 200, `C:\Windows\System32\vssadmin.exe`, `vssadmin delete shadows /all`, now.Add(time.Minute)); m == nil || target != 200 {
		t.Fatalf("a later, separate command: %+v %d", m, target)
	}
	// Not a watched program: skipped by name, nothing checked.
	if m, _ := guardDecision(&seen, 400, 1, `C:\Program Files\App\app.exe`, `app.exe delete shadows`, now); m != nil {
		t.Fatal("an unwatched program matched")
	}
	// A watched program doing something harmless.
	if m, _ := guardDecision(&seen, 500, 1, `C:\Windows\System32\vssadmin.exe`, `vssadmin list shadows`, now); m != nil {
		t.Fatal("vssadmin list matched")
	}
}

func TestParentStillTheSame(t *testing.T) {
	child := time.Now()
	if !parentStillTheSame(child.Add(-time.Minute), child) {
		t.Fatal("a parent that started first")
	}
	if parentStillTheSame(child.Add(time.Minute), child) {
		t.Fatal("a process that started after the child holds a reused ID: must not be targeted")
	}
	if parentStillTheSame(time.Time{}, child) {
		t.Fatal("unknown start time: must not be targeted")
	}
}
