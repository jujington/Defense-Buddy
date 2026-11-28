package companion

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// On Windows each browser finds the manifest through a per-user registry
// key whose default value is the manifest's path (no admin rights needed).
var regKeys = map[string]string{
	"chrome":  `Software\Google\Chrome\NativeMessagingHosts\` + HostName,
	"edge":    `Software\Microsoft\Edge\NativeMessagingHosts\` + HostName,
	"firefox": `Software\Mozilla\NativeMessagingHosts\` + HostName,
}

func register(b Browser, m Manifest) (string, error) {
	p := filepath.Join(manifestDir(), HostName+"."+b.Name+".json")
	if err := writeManifest(p, m); err != nil {
		return "", err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, regKeys[b.Name], registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	if err := k.SetStringValue("", p); err != nil {
		return "", err
	}
	return `HKCU\` + regKeys[b.Name], nil
}

func unregister(b Browser) error {
	err := registry.DeleteKey(registry.CURRENT_USER, regKeys[b.Name])
	if errors.Is(err, registry.ErrNotExist) {
		err = nil
	}
	os.Remove(filepath.Join(manifestDir(), HostName+"."+b.Name+".json"))
	return err
}

// Registered reports where each browser would find the host.
func Registered() map[string]string {
	out := map[string]string{}
	for name, key := range regKeys {
		k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v, _, err := k.GetStringValue(""); err == nil {
			out[name] = v
		}
		k.Close()
	}
	return out
}
