package service

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Defender is what Windows reports about Microsoft Defender Antivirus. ABA
// isn't an antivirus engine and doesn't replace it: when it's off, the PC
// has no real-time file scanning, and the dashboard says so.
type Defender struct {
	AMServiceEnabled          bool   `json:"AMServiceEnabled"`
	AntivirusEnabled          bool   `json:"AntivirusEnabled"`
	RealTimeProtectionEnabled bool   `json:"RealTimeProtectionEnabled"`
	AntivirusSignatureAge     int    `json:"AntivirusSignatureAge"` // days
	AMRunningMode             string `json:"AMRunningMode"`         // "Normal", "Passive Mode", "EDR Block Mode"…
}

// defenderHealth turns Defender's status into a health line. Another
// registered antivirus puts Defender in passive mode: that's fine, and said.
func defenderHealth(d Defender, err error) (ok bool, detail string) {
	switch {
	case err != nil:
		return false, "couldn't read its status (" + err.Error() + ")"
	case strings.Contains(strings.ToLower(d.AMRunningMode), "passive"):
		return true, "passive: another antivirus registered with Windows scans files"
	case !d.AMServiceEnabled || !d.AntivirusEnabled:
		return false, "OFF: nothing scans files as they're opened (ABA doesn't do that). Turn it on in Windows Security"
	case !d.RealTimeProtectionEnabled:
		return false, "real-time protection OFF: turn it on in Windows Security > Virus & threat protection"
	case d.AntivirusSignatureAge > 7:
		return false, fmt.Sprintf("on, but its virus definitions are %d days old: update Windows", d.AntivirusSignatureAge)
	}
	return true, "real-time protection on"
}

func parseDefender(b []byte) (Defender, error) {
	var d Defender
	err := json.Unmarshal(b, &d)
	return d, err
}

// defenderCache keeps the last reading for an hour: reading it starts a
// process, which is too much for every 5-minute health check.
type defenderCache struct {
	mu   sync.Mutex
	at   time.Time
	ok   bool
	text string
}

func (c *defenderCache) get(read func() (Defender, error)) (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) > time.Hour {
		d, err := read()
		c.ok, c.text = defenderHealth(d, err)
		c.at = time.Now()
	}
	return c.ok, c.text
}
