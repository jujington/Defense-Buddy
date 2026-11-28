// Package protection says, component by component, what is protecting this
// PC right now: on, off (by choice), not working, or not built. It never
// rounds up: a component that failed isn't "on", and one ABA doesn't have
// is listed as missing (with who covers it, if anyone), so nobody mistakes
// ABA for something it isn't yet.
package protection

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/companion"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/vault"
)

// States.
const (
	On      = "on"
	Off     = "off"     // switched off by the person
	Failed  = "failed"  // meant to be on, not working
	Limited = "limited" // works, with a stated gap
	Missing = "missing" // ABA doesn't have it (yet)
	Unknown = "unknown" // the service hasn't said (not running, or not yet checked)
)

// Component is one protection.
type Component struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"` // a command that changes it, when there is one
}

// Inputs are what the components are judged from.
type Inputs struct {
	Cfg     *config.Config
	State   *config.State
	OS      string // runtime.GOOS
	Running bool   // the service is running and recently heard from
	Limited bool   // shown without admin rights: settings unknown
}

func health(st *config.State, name string) (config.HealthItem, bool) {
	if st == nil {
		return config.HealthItem{}, false
	}
	for _, h := range st.Health {
		if h.Name == name {
			return h, true
		}
	}
	return config.HealthItem{}, false
}

// Components lists every component, in a fixed order.
func Components(in Inputs) []Component {
	var out []Component
	add := func(area, name, state, detail, fix string) {
		out = append(out, Component{Area: area, Name: name, State: state, Detail: detail, Fix: fix})
	}
	win := in.OS == "windows"
	cfg, st := in.Cfg, in.State
	if cfg == nil {
		cfg = &config.Config{}
	}
	fromHealth := func(area, name, healthName, fix string) {
		switch h, ok := health(st, healthName); {
		case !in.Running:
			add(area, name, Failed, "the ABA service isn't running", "aba doctor --fix")
		case !ok:
			add(area, name, Unknown, "not reported by the service yet", "")
		case h.OK && strings.HasPrefix(h.Detail, "off"):
			add(area, name, Off, h.Detail, fix)
		case h.OK:
			add(area, name, On, h.Detail, "")
		default:
			add(area, name, Failed, h.Detail, "aba doctor --fix")
		}
	}
	setting := func(area, name string, on bool, onDetail, fix string) {
		switch {
		case in.Limited:
			add(area, name, Unknown, "shown to administrators", "")
		case !in.Running:
			add(area, name, Failed, "the ABA service isn't running", "aba doctor --fix")
		case on:
			add(area, name, On, onDetail, "")
		default:
			add(area, name, Off, "switched off", fix)
		}
	}

	// A live health item when the service reports one, else the setting.
	healthOr := func(area, name, healthName string, on bool, fix string) {
		if _, ok := health(st, healthName); ok && in.Running {
			fromHealth(area, name, healthName, fix)
			return
		}
		setting(area, name, on, "on", fix)
	}

	// ---- Deception: ABA's core ----
	if h, ok := health(st, "Baits"); ok && in.Running {
		state := On
		if !h.OK {
			state = Failed
		}
		add("Deception", "Baits (fake passwords, wallets, app data)", state, h.Detail, map[bool]string{true: "", false: "aba doctor --fix"}[h.OK])
	} else {
		fromHealth("Deception", "Baits (fake passwords, wallets, app data)", "Baits", "")
	}
	if win {
		fromHealth("Deception", "Instant freeze (stops a reader mid-open)", "Instant freeze", "aba instant on")
	}
	setting("Deception", "Clipboard bait (catches clippers)", cfg.ClipboardBait, "on", "aba clipboard on")
	if win {
		healthOr("Deception", "Miner trap", "Miner trap", cfg.MinerTrap, "aba miners on")
	}

	if win {
		healthOr("Ransomware", "Backup guard (stops what deletes your backups)", "Backup guard", cfg.BackupGuard, "aba backups on")
	}

	// ---- Response ----
	fromHealth("Response", "Freeze, block and isolate", "Network guard", "")

	// ---- Investigation ----
	healthOr("Investigation", "Flight recorder (did it read your real data?)", "Flight recorder", !cfg.NoRecorder, "aba recorder on")
	if win {
		healthOr("Investigation", "Network record (did anything leave?)", "Network record", !cfg.NoRecorder, "aba recorder on")
		add("Investigation", "Persistence check after a catch", On, "Run keys, Startup, tasks, services (read after a catch)", "")
		add("Investigation", "What starts with Windows", On, "on demand: aba startup", "")
	} else {
		add("Investigation", "Persistence check after a catch", Missing, "Windows only for now", "")
	}

	// ---- Credentials ----
	switch c := credsOf(st); {
	case c == nil || c.Monitored == 0:
		add("Credentials", "Data-breach watch (email addresses)", Off, "not set up", "aba breaches add <email>")
	case c.Failing:
		add("Credentials", "Data-breach watch (email addresses)", Failed, "the last check failed", "aba breaches")
	case !c.On:
		add("Credentials", "Data-breach watch (email addresses)", Off, "paused or no API key", "aba breaches")
	case !c.LastCheck.IsZero() && time.Since(c.LastCheck) > 72*time.Hour:
		add("Credentials", "Data-breach watch (email addresses)", Failed, "no check for 3 days", "aba breaches check")
	default:
		add("Credentials", "Data-breach watch (email addresses)", On, plural(c.Monitored, "address", "addresses")+", checked daily", "")
	}
	add("Credentials", "Password check and audit", On, "on demand: aba password check | audit", "")
	if sum, err := vault.ReadSummary(vault.Path()); err == nil {
		add("Credentials", "Password vault and guided rotation", On, fmt.Sprintf("on demand: %d logins in your vault", sum.Entries), "")
	} else {
		add("Credentials", "Password vault and guided rotation", Off, "no vault yet", "aba vault init")
	}
	if st, err := companion.DefaultStore().Load(); err == nil && len(st.Keys) > 0 && len(companion.Registered()) > 0 {
		add("Credentials", "Browser companion (offers to save new logins)", On, fmt.Sprintf("paired; %d waiting in the inbox", vault.InboxCount(vault.Path())), "")
	} else {
		add("Credentials", "Browser companion (offers to save new logins)", Off, "optional", "aba vault extension install")
	}
	add("Credentials", "Independent check that a site took a new password", Missing, "no site offers one; ABA records what you confirm, never 'verified'", "")
	add("Credentials", "Automatic password changes on websites", Missing, "no standard way exists; ABA guides you to each site's own page instead", "")

	// ---- Updates and integrity ----
	setting("Updates", "Automatic signed updates", cfg.AutoUpdate, "daily check, ed25519-signed", "aba configure")
	if win {
		fromHealth("Self-protection", "Audit policy and service watch", "File auditing", "")
		add("Self-protection", "Tamper prevention against admin malware", Missing, "needs a protected service (Microsoft's ELAM/MVI programme)", "")
	}

	// ---- What ABA doesn't do: said plainly ----
	if win {
		if h, ok := health(st, "Microsoft Defender"); ok {
			state := On
			if !h.OK {
				state = Failed
			}
			add("Antivirus", "Microsoft Defender (real-time scanning)", state, h.Detail, "")
		} else {
			add("Antivirus", "Microsoft Defender (real-time scanning)", Unknown, "not checked yet", "")
		}
	}
	add("Antivirus", "ABA real-time file scanning", Missing, map[bool]string{true: "needs a signed kernel driver: Defender does this", false: "not built"}[win], "")
	add("Antivirus", "On-demand scan (fingerprints and file analysis)", On, "aba scan <file or folder>", "")
	add("Antivirus", "Scheduled and on-download scans", Missing, "not built yet", "")
	add("Web", "Malicious website and phishing protection", Missing, map[bool]string{true: "not built: your browser's own protection (SmartScreen, Safe Browsing) covers this", false: "not built"}[win], "")
	add("Exploits", "Exploit protection", Missing, map[bool]string{true: "not built: Windows' own exploit protection covers this", false: "not built"}[win], "")
	return out
}

func credsOf(st *config.State) *config.CredStatus {
	if st == nil {
		return nil
	}
	return st.Creds
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strings.TrimSpace(strings.Join([]string{itoa(n), many}, " "))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// Summary counts components by state.
func Summary(cs []Component) map[string]int {
	m := map[string]int{}
	for _, c := range cs {
		m[c.State]++
	}
	return m
}
