package protection

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func find(cs []Component, name string) Component {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return Component{}
}

func TestNeverRoundsUp(t *testing.T) {
	st := config.NewState()
	st.Heartbeat = time.Now()
	st.Health = []config.HealthItem{
		{Name: "Baits", OK: false, Detail: "38 of 40 healthy"},
		{Name: "Instant freeze", OK: true, Detail: "off"},
		{Name: "Network guard", OK: true, Detail: "ready"},
		{Name: "Microsoft Defender", OK: false, Detail: "real-time protection OFF"},
	}
	cfg := &config.Config{AutoUpdate: true}
	cs := Components(Inputs{Cfg: cfg, State: st, OS: "windows", Running: true})
	for name, want := range map[string]string{
		"Baits (fake passwords, wallets, app data)": Failed,
		"Instant freeze (stops a reader mid-open)":  Off,
		"Microsoft Defender (real-time scanning)":   Failed,
		"ABA real-time file scanning":               Missing,
		"Malicious website and phishing protection": Missing,
		"Data-breach watch (email addresses)":       Off,
		"Automatic signed updates":                  On,
		"Tamper prevention against admin malware":   Missing,
	} {
		if got := find(cs, name).State; got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	// The service down: nothing it provides is "on".
	cs = Components(Inputs{Cfg: cfg, State: st, OS: "windows", Running: false})
	for _, c := range cs {
		// Only on-demand tools (which run without the service) may be on.
		onDemand := strings.Contains(c.Detail, "on demand") || strings.HasPrefix(c.Detail, "aba ") || strings.HasPrefix(c.Detail, "Run keys")
		if c.State == On && !onDemand {
			t.Errorf("%s is on with the service down", c.Name)
		}
	}
	// Without admin rights settings aren't known, and say so.
	cs = Components(Inputs{Cfg: cfg, State: st, OS: "windows", Running: true, Limited: true})
	if find(cs, "Automatic signed updates").State != Unknown {
		t.Error("a setting shown as known without admin rights")
	}
}

func TestBreachWatchStates(t *testing.T) {
	st := config.NewState()
	st.Creds = &config.CredStatus{On: true, Monitored: 2, LastCheck: time.Now().Add(-100 * time.Hour)}
	if c := find(Components(Inputs{State: st, OS: "linux", Running: true}), "Data-breach watch (email addresses)"); c.State != Failed {
		t.Errorf("stale watch: %+v", c)
	}
	st.Creds.LastCheck = time.Now()
	if c := find(Components(Inputs{State: st, OS: "linux", Running: true}), "Data-breach watch (email addresses)"); c.State != On || c.Detail != "2 addresses, checked daily" {
		t.Errorf("healthy watch: %+v", c)
	}
}
