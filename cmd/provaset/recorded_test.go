package main

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

func TestFactsOfARecordedFile(t *testing.T) {
	dir := "../../internal/document/testdata"
	r := provaset(t, "facts", "--target", "facts:server-2019", "--facts-dir", dir)
	if r.code != model.ExitOK || !strings.Contains(r.stdout, `"version_id": "2019"`) || !strings.Contains(r.stdout, `"not_applicable"`) {
		t.Errorf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = provaset(t, "facts", "--target", "facts:server-2019")
	if r.code == model.ExitOK || !strings.Contains(r.stderr, "--facts-dir") {
		t.Errorf("without a directory: exit %d, %s", r.code, r.stderr)
	}
	r = provaset(t, "facts", "--target", "facts:../x", "--facts-dir", dir)
	if r.code == model.ExitOK || !strings.Contains(r.stderr, "facts:<name>") {
		t.Errorf("a path: exit %d, %s", r.code, r.stderr)
	}
}
