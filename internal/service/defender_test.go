package service

import (
	"errors"
	"strings"
	"testing"
)

func TestDefenderHealth(t *testing.T) {
	for _, c := range []struct {
		json string
		err  error
		ok   bool
		want string
	}{
		{`{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"AntivirusSignatureAge":0,"AMRunningMode":"Normal"}`, nil, true, "real-time protection on"},
		{`{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"AMRunningMode":"Normal"}`, nil, false, "real-time protection OFF"},
		{`{"AMServiceEnabled":false,"AntivirusEnabled":false,"RealTimeProtectionEnabled":false}`, nil, false, "OFF: nothing scans files"},
		{`{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":false,"AMRunningMode":"Passive Mode"}`, nil, true, "passive"},
		{`{"AMServiceEnabled":true,"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"AntivirusSignatureAge":12,"AMRunningMode":"Normal"}`, nil, false, "12 days old"},
		{``, errors.New("exit status 1"), false, "couldn't read"},
	} {
		d, perr := parseDefender([]byte(c.json))
		if c.err != nil {
			perr = c.err
		}
		ok, detail := defenderHealth(d, perr)
		if ok != c.ok || !strings.Contains(detail, c.want) {
			t.Errorf("%s: %v %q, want %v %q", c.json, ok, detail, c.ok, c.want)
		}
	}
	calls := 0
	var cache defenderCache
	read := func() (Defender, error) {
		calls++
		return Defender{AMServiceEnabled: true, AntivirusEnabled: true, RealTimeProtectionEnabled: true}, nil
	}
	cache.get(read)
	cache.get(read)
	if calls != 1 {
		t.Fatalf("read %d times within the hour", calls)
	}
}
