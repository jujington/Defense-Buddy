package service

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/precursor"
)

// The backup guard: every new process the network record sees whose program
// could destroy a way back (vssadmin, wmic, wbadmin, bcdedit, wevtutil,
// PowerShell, cmd) has its command line read and checked. A match stops the
// program that started the command (see engine's backupsVerdict). Everything
// else is skipped by name, without reading anything.

// guardSeen remembers, for a few seconds, processes already reported, so
// `cmd /c vssadmin delete shadows` (cmd.exe, then vssadmin.exe, both
// matching) is one alert about what started cmd.exe, not two.
type guardSeen struct {
	mu   sync.Mutex
	pids map[uint32]time.Time
}

const guardWindow = 30 * time.Second

func (g *guardSeen) covered(pid uint32, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.pids[pid]
	return ok && now.Sub(t) < guardWindow
}

func (g *guardSeen) cover(now time.Time, pids ...uint32) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pids == nil || len(g.pids) > 1024 {
		g.pids = map[uint32]time.Time{}
	}
	for _, p := range pids {
		g.pids[p] = now
	}
}

// guardDecision is what to do about one process start: report it (with the
// match), or not. target is the program to stop: what started the command.
func guardDecision(seen *guardSeen, pid, ppid uint32, image, cmd string, now time.Time) (m *precursor.Match, target uint32) {
	if !precursor.Watched[strings.ToLower(filepath.Base(image))] && !precursor.Watched[strings.ToLower(baseAny(image))] {
		return nil, 0
	}
	if seen.covered(ppid, now) || seen.covered(pid, now) {
		// Its parent was already reported for this (cmd.exe running vssadmin):
		// one incident. It's covered too, for anything it starts.
		seen.cover(now, pid)
		return nil, 0
	}
	m = precursor.Check(cmd)
	if m == nil {
		return nil, 0
	}
	seen.cover(now, pid, ppid)
	return m, ppid
}

func baseAny(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// parentStillTheSame reports whether the process now holding ppid is the one
// that started the child: it must have started before the child. Windows
// reuses process IDs, so a parent that already exited may have handed its
// ID to an unrelated program, which must never be frozen in its place.
func parentStillTheSame(parentStart, childStart time.Time) bool {
	if parentStart.IsZero() || childStart.IsZero() {
		return false
	}
	return !parentStart.After(childStart.Add(time.Second)) // clocks of two reads: a second's slack
}
