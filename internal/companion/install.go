package companion

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Browser is one browser the host can be registered with.
type Browser struct {
	Name    string // "chrome", "edge", "firefox"
	Firefox bool   // uses allowed_extensions instead of allowed_origins
}

var Browsers = []Browser{{Name: "chrome"}, {Name: "edge"}, {Name: "firefox", Firefox: true}}

// Manifest is a native-messaging host manifest.
type Manifest struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Path              string   `json:"path"`
	Type              string   `json:"type"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
	AllowedExtensions []string `json:"allowed_extensions,omitempty"`
}

// ManifestFor builds the manifest for one browser kind.
func ManifestFor(exe string, firefox bool, ids []string) Manifest {
	m := Manifest{Name: HostName, Description: "A Better Antivirus: browser companion (saves logins you approve to your ABA vault inbox)", Path: exe, Type: "stdio"}
	for _, id := range ids {
		if firefox == isFirefoxID(id) {
			if firefox {
				m.AllowedExtensions = append(m.AllowedExtensions, id)
			} else {
				m.AllowedOrigins = append(m.AllowedOrigins, "chrome-extension://"+id+"/")
			}
		}
	}
	return m
}

// Firefox ids are an email-like "name@domain" or a {GUID}; Chromium ids are
// 32 letters a-p.
func isFirefoxID(id string) bool {
	if len(id) == 32 {
		for _, c := range id {
			if c < 'a' || c > 'p' {
				return true
			}
		}
		return false
	}
	return true
}

func manifestDir() string { return filepath.Join(filepath.Dir(DefaultStore().Path), "companion") }

func writeManifest(path string, m Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(path, b, 0o600)
}

// Install registers the host with each browser for the given extension ids
// (the built-in ones when none are given) and allows those ids to pair.
// It returns what it registered, per browser.
func Install(exe string, extra []string) (map[string]string, error) {
	for _, id := range extra {
		if !validID(id) {
			return nil, errors.New("not an extension id: " + id)
		}
	}
	ids := append([]string{ChromiumID, FirefoxID}, extra...)
	done := map[string]string{}
	for _, b := range Browsers {
		p, err := register(b, ManifestFor(exe, b.Firefox, ids))
		if err != nil {
			return done, err
		}
		done[b.Name] = p
	}
	return done, DefaultStore().Update(func(st *State) error {
		st.Allowed = ids
		return nil
	})
}

// Uninstall removes the registrations and forgets every pairing.
func Uninstall() error {
	var first error
	for _, b := range Browsers {
		if err := unregister(b); err != nil && first == nil {
			first = err
		}
	}
	if err := os.Remove(DefaultStore().Path); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
		first = err
	}
	return first
}
