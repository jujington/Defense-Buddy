// Command extension builds the browser companion for each browser:
//
//	go run ./scripts/extension            → extension/dist/chromium (Chrome, Edge) and extension/dist/firefox
//
// The sources are shared; only the manifest differs (Firefox runs the
// background as a script, not a service worker, and needs a gecko id).
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/companion"
)

func main() {
	if err := build("extension"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(root string) error {
	src := filepath.Join(root, "src")
	b, err := os.ReadFile(filepath.Join(src, "manifest.json"))
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if m["key"] != companion.ChromiumKey {
		return fmt.Errorf("manifest key doesn't match companion.ChromiumKey: the native host wouldn't let this extension in")
	}
	for name, mf := range map[string]map[string]any{"chromium": m, "firefox": firefox(m)} {
		dst := filepath.Join(root, "dist", name)
		os.RemoveAll(dst)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		for _, f := range []string{"background.js", "classify.js", "content.js", "popup.html", "popup.js"} {
			b, err := os.ReadFile(filepath.Join(src, f))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(dst, f), b, 0o644); err != nil {
				return err
			}
		}
		out, _ := json.MarshalIndent(mf, "", "  ")
		if err := os.WriteFile(filepath.Join(dst, "manifest.json"), out, 0o644); err != nil {
			return err
		}
		fmt.Println("built", dst)
	}
	return nil
}

func firefox(m map[string]any) map[string]any {
	f := map[string]any{}
	for k, v := range m {
		f[k] = v
	}
	delete(f, "key")
	delete(f, "minimum_chrome_version")
	f["background"] = map[string]any{"scripts": []string{"background.js"}}
	f["browser_specific_settings"] = map[string]any{"gecko": map[string]any{"id": companion.FirefoxID, "strict_min_version": "128.0"}}
	return f
}
