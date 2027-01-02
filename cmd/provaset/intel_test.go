package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// From a signed directory with links to threat reports to the finding, through
// both ways of loading content, and with the links switched off.
func TestScanWithThreatReports(t *testing.T) {
	raw, err := os.ReadFile(repoFile(t, "schema", "testdata", "valid", "intel.links.json"))
	if err != nil {
		t.Fatal(err)
	}
	made := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	raw = []byte(strings.Replace(string(raw), `"feed_time": "2099-01-04T00:00:00Z"`, `"feed_time": "`+made.Format(time.RFC3339)+`"`, 1))
	c := exampleContent(t, 5, func(dir string, idx *model.Index) {
		sum := sha256.Sum256(raw)
		b := model.Bundle{Kind: model.BundleIntel, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(raw)), RawSize: int64(len(raw)), Records: 2,
			Feed: "tti", FeedTime: made, URL: "https://tti.truv.is/", Licence: "Cite and link, do not reproduce"}
		b.Path = model.BundlePath(b)
		write(t, filepath.Join(dir, filepath.FromSlash(b.Path)), raw)
		idx.Bundles = append(idx.Bundles, b)
		idx.SchemaVersion, idx.MinEngine = model.IndexSchema13, model.IndexMinEngine13
	})
	target := "rootfs:" + opensslRoot(t, "3.0.11-1~deb12u1")
	state := filepath.Join(t.TempDir(), "state")
	provaset(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state).want(t, model.ExitOK, "", "")

	reports := func(args ...string) map[string][]model.ThreatReport {
		r := provaset(t, append([]string{"scan", "--target", target}, args...)...).want(t, model.ExitFindings, "", "")
		var rep model.Report
		if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.Targets[0].Findings) != 3 {
			t.Errorf("%v: %d findings", args, len(rep.Targets[0].Findings))
		}
		out := map[string][]model.ThreatReport{}
		for _, f := range rep.Targets[0].Findings {
			if len(f.ThreatReports) > 0 {
				out[f.ID] = f.ThreatReports
			}
		}
		return out
	}
	for name, from := range map[string][]string{"directory": {"--content", c.dir, "--trust", c.trust}, "state": {"--state", state}} {
		got := reports(from...)
		if len(got) != 2 || got["CVE-2099-0001"][0].Report != "TT-20990101-1" || got["CVE-2099-0002"][0].ConfirmedBy != "Jane Example" {
			t.Errorf("%s: %+v", name, got)
		}
		if got := reports(append(from, "--no-threat-reports")...); len(got) != 0 {
			t.Errorf("%s: switched off, and there are %+v", name, got)
		}
	}
	provaset(t, "scan", "--target", target, "--state", state, "--format", "table").want(t, model.ExitFindings,
		"Exploited in the wild, latest activity in the report 2 January 2099, as of 3 January 2099. TRUV.IS TT-20990101-1", "")
}
