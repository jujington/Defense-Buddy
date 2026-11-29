package notify

import (
	"context"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestSecureURL(t *testing.T) {
	ok := []string{"https://ntfy.sh", "https://discord.com/api/webhooks/1/x", "http://127.0.0.1:8080", "http://localhost/x", "http://[::1]:9",
		"http://192.168.1.5", "http://10.203.0.2:18724", "http://172.16.0.9", "http://[fd00::1]:80"} // your own network
	bad := []string{"http://ntfy.example.com", "http://8.8.8.8", "http://ntfy.lan", "http://[2001:db8::1]", "ftp://ntfy.sh", "ntfy.sh", "", "https://"}
	for _, u := range ok {
		if err := SecureURL(u); err != nil {
			t.Errorf("SecureURL(%q) = %v, want ok", u, err)
		}
	}
	for _, u := range bad {
		if SecureURL(u) == nil {
			t.Errorf("SecureURL(%q) accepted, want refused", u)
		}
	}
}

func TestPlainHTTPRefused(t *testing.T) {
	s := NewSender(config.PhoneConfig{Kind: "ntfy", Ntfy: config.NtfyConfig{Server: "http://ntfy.example.com", Topic: "t"}}, nil)
	if err := s.Send(context.Background(), Message{Title: "x", Body: "y"}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("ntfy over plain http: got %v, want refusal", err)
	}
	s = NewSender(config.PhoneConfig{Kind: "discord", Discord: config.DiscordConfig{WebhookURL: "http://discord.example.com/api/webhooks/1/x"}}, nil)
	if err := s.Send(context.Background(), Message{Title: "x", Body: "y"}); err == nil {
		t.Fatal("discord over plain http was sent")
	}
}

func TestHeaderSafe(t *testing.T) {
	got := headerSafe("evil.exe\r\nBcc: attacker@example.com")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("headerSafe left a line break: %q", got)
	}
}
