package service

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/precursor"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

var guard guardSeen

// The guard's work queue: a few workers, a bounded queue. A flood of new
// processes (a build running thousands of cmd.exe) can't grow memory without
// bound; checks it had to drop are counted and shown in its health line.
const (
	guardWorkers = 4
	guardQueue   = 1024
)

type guardJob struct {
	pid, ppid uint32
	start     time.Time
	image     string
}

var (
	guardJobs    chan guardJob
	guardDropped atomic.Int64
	guardOnce    sync.Once
)

// startBackupGuard hooks the guard into the network record's process starts,
// or unhooks it, as the setting says.
func (s *server) startBackupGuard(on bool) {
	if !on {
		netrec.SetOnStart(nil)
		return
	}
	guardOnce.Do(func() {
		guardJobs = make(chan guardJob, guardQueue)
		for i := 0; i < guardWorkers; i++ {
			go func() {
				for j := range guardJobs {
					s.safe("backup guard", func() { s.guardCheck(j.pid, j.ppid, j.start, j.image) })
				}
			}()
		}
	})
	netrec.SetOnStart(func(pid, ppid uint32, start time.Time, image string) {
		name := strings.ToLower(baseAny(image))
		if !precursor.Watched[name] {
			return // most processes: nothing read, nothing started
		}
		select {
		case guardJobs <- guardJob{pid, ppid, start, image}:
		default:
			guardDropped.Add(1)
		}
	})
}

func (s *server) guardCheck(pid, ppid uint32, at time.Time, image string) {
	// Its command line, read from the process itself (just started: give it
	// a moment if it isn't readable yet).
	cmd, _ := procinfo.CommandLine(pid)
	for i := 0; cmd == "" && i < 3; i++ {
		time.Sleep(15 * time.Millisecond)
		cmd, _ = procinfo.CommandLine(pid)
	}
	if cmd == "" {
		return // gone already: too quick to read (its parent's check, if any, covers it)
	}
	m, target := guardDecision(&guard, pid, ppid, image, cmd, time.Now())
	if m == nil {
		return
	}
	s.log.Printf("backup guard: pid %d (%s, started by %d) runs %q: %s", pid, baseAny(image), ppid, cmd, m.Rule)
	// What started it must still be what holds that process ID. If it's gone
	// (its ID may belong to something else now), the alert is about the
	// command itself: Windows' own program, which ABA reports but never
	// freezes.
	if ps, err := procinfo.StartedAt(target); err != nil || !parentStillTheSame(ps, at) {
		s.log.Printf("backup guard: what started pid %d (pid %d) is gone or replaced: reporting the command only", pid, target)
		target = pid
	}
	oa := &detect.Access{Time: at, Op: detect.OpBackups, PID: target, Backups: &detect.Backups{
		Command: cmd, Rule: m.Rule, What: m.What, ChildPID: pid, ChildName: baseAny(image)}}
	oa.Image, _ = procinfo.ImagePath(target)
	oa.UserID, _ = procinfo.UserID(target)
	s.eng.HandleAccess(oa)
}

// backupGuardHealth is the guard's line in the health check.
func (s *server) backupGuardHealth(add func(name string, ok bool, detail string)) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	switch {
	case cfg == nil || !cfg.BackupGuard:
		add("Backup guard", true, "off")
	case cfg.NoRecorder:
		add("Backup guard", false, "on, but it sees new programs through the network record, which is off: aba recorder on")
	case guardDropped.Load() > 0:
		add("Backup guard", false, fmt.Sprintf("on, but %d new programs arrived faster than it could check them and were skipped", guardDropped.Load()))
	default:
		add("Backup guard", true, "watching for commands that destroy backups (shadow copies, Windows Backup, recovery, logs)")
	}
}
