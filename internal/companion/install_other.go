//go:build !windows

package companion

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// On Linux and macOS each browser looks for the manifest in a fixed folder
// in your profile, named after the host.
func hostDir(b string) string {
	home, _ := os.UserHomeDir()
	if runtime.GOOS == "darwin" {
		as := filepath.Join(home, "Library", "Application Support")
		return map[string]string{
			"chrome":  filepath.Join(as, "Google", "Chrome", "NativeMessagingHosts"),
			"edge":    filepath.Join(as, "Microsoft Edge", "NativeMessagingHosts"),
			"firefox": filepath.Join(as, "Mozilla", "NativeMessagingHosts"),
		}[b]
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home, ".config")
	}
	return map[string]string{
		"chrome":  filepath.Join(cfg, "google-chrome", "NativeMessagingHosts"),
		"edge":    filepath.Join(cfg, "microsoft-edge", "NativeMessagingHosts"),
		"firefox": filepath.Join(home, ".mozilla", "native-messaging-hosts"),
	}[b]
}

func register(b Browser, m Manifest) (string, error) {
	p := filepath.Join(hostDir(b.Name), HostName+".json")
	return p, writeManifest(p, m)
}

func unregister(b Browser) error {
	err := os.Remove(filepath.Join(hostDir(b.Name), HostName+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Registered reports where each browser would find the host.
func Registered() map[string]string {
	out := map[string]string{}
	for _, b := range Browsers {
		p := filepath.Join(hostDir(b.Name), HostName+".json")
		if _, err := os.Stat(p); err == nil {
			out[b.Name] = p
		}
	}
	return out
}
