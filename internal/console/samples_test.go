package console

import (
	"os"
	"path/filepath"
	"testing"
)

// samples are the detections that the tests of this package work with. Their
// pages and numbers are written down in the tests, so a detection that joins
// content/detections does not change them.
var samples = []string{"CVE-2021-23017", "CVE-2021-3156", "CVE-2022-41741", "CVE-2023-4911", "CVE-2024-47176", "CVE-2024-6387", "CVE-2025-26465"}

func sampleFiles() []string {
	var out []string
	for _, id := range samples {
		out = append(out, filepath.Join("../../content/detections", id+".json"))
	}
	return out
}

// copySamples fills the review directory of a console.
func copySamples(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range sampleFiles() {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(file)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
