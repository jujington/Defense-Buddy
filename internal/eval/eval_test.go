package eval

import (
	"os"
	"path/filepath"
	"testing"
)

// The corpus is a regression guard: every malicious sample flagged, no benign
// one. A change that breaks either fails here, with the samples named.
func TestCommandCorpus(t *testing.T) {
	f, err := os.Open(filepath.Join("corpus", "commands.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cases, err := ReadCases(f)
	if err != nil {
		t.Fatal(err)
	}
	s := Commands(cases)
	if s.TP+s.FN < 20 || s.TN+s.FP < 30 {
		t.Fatalf("corpus too small: %d malicious, %d benign", s.TP+s.FN, s.TN+s.FP)
	}
	for _, m := range s.Misses {
		t.Errorf("missed: %s", m)
	}
	for _, m := range s.FalseAlarms {
		t.Errorf("false alarm: %s", m)
	}
}

func TestFileCorpus(t *testing.T) {
	s, err := FilesEval(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range s.Misses {
		t.Errorf("missed: %s", m)
	}
	for _, m := range s.FalseAlarms {
		t.Errorf("false alarm: %s", m)
	}
}

func BenchmarkCommandFlag(b *testing.B) {
	for i := 0; i < b.N; i++ {
		CommandFlag(`"C:\Users\u\AppData\Local\Discord\Update.exe" --processStart Discord.exe`)
	}
}
