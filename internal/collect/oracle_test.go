package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"provaset/internal/model"
)

// The files in testdata/oracle hold configurations and what the real program
// made of them, recorded in containers. testdata/oracle/README.md says which
// version was asked and how. The tests here check that a parser of this
// package comes to the same answer.

func readOracle(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "oracle", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// baseSystem is a Debian 12 tree with one package, so that os and pkg are
// known, plus the given files.
func baseSystem(files map[string]string) map[string]string {
	out := map[string]string{
		"/etc/os-release":      "ID=debian\nVERSION_ID=\"12\"\n",
		"/var/lib/dpkg/status": "Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 12.4\n\n",
	}
	for p, content := range files {
		out[p] = content
	}
	return out
}

// confReq asks for settings of one file.
func confReq(fact, path, format string, keys ...string) model.FactRequest {
	return model.FactRequest{Fact: fact, Path: path, Format: format, Keys: model.Keys(keys...)}
}
