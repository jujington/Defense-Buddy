// Command eval runs ABA's detector evaluation (package eval) and writes the
// results to docs/eval/results.md and docs/eval/results.json.
//
//	go run ./scripts/eval [-version X] [-out docs/eval]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/eval"
)

func main() {
	version := flag.String("version", "dev", "the ABA version being measured")
	out := flag.String("out", filepath.Join("docs", "eval"), "where to write the results")
	flag.Parse()

	f, err := os.Open(filepath.Join("internal", "eval", "corpus", "commands.tsv"))
	if err != nil {
		fail(err)
	}
	cases, err := eval.ReadCases(f)
	f.Close()
	if err != nil {
		fail(err)
	}
	cmd := eval.Commands(cases)
	tmp, err := os.MkdirTemp("", "aba-eval-")
	if err != nil {
		fail(err)
	}
	defer os.RemoveAll(tmp)
	files, err := eval.FilesEval(tmp)
	if err != nil {
		fail(err)
	}
	now := time.Now().UTC()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "results.md"), []byte(eval.Markdown(*version, now, cmd, files)), 0o644); err != nil {
		fail(err)
	}
	j, _ := json.MarshalIndent(map[string]any{"version": *version, "at": now, "commands": cmd, "files": files}, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "results.json"), j, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("commands: %d/%d malicious flagged, %d/%d benign flagged\nfiles:    %d/%d malicious flagged, %d/%d benign flagged\n",
		cmd.TP, cmd.TP+cmd.FN, cmd.FP, cmd.FP+cmd.TN, files.TP, files.TP+files.FN, files.FP, files.FP+files.TN)
	if cmd.FN+cmd.FP+files.FN+files.FP > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "eval:", err)
	os.Exit(2)
}
