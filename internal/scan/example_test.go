package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/report"
	"provaset/internal/spectest"
)

var update = flag.Bool("update", false, "write schema/testdata/valid/report.rows.json and report.makers.json")

// exampleSet loads one of the two bundle examples of schema/testdata through the content
// package, signed with a key made here.
func exampleSet(t *testing.T, name string, edit func(dir string, idx *model.Index)) *content.Set {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "content")
	src := filepath.Join(spectest.RepoRoot(t), "schema", "testdata", name)
	if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, content.IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	var idx model.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	det := detection(t, "CVE-2099-0002", withKV("/etc/demo.conf", "space"))
	if err := os.MkdirAll(filepath.Join(dir, "detections"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "detections", "CVE-2099-0002.json"), det, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(det)
	idx.Entries = []model.IndexEntry{{ID: "CVE-2099-0002", Path: model.EntryPath("CVE-2099-0002"), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(det)), Tier: model.TierT3}}
	if edit != nil {
		edit(dir, &idx)
	}
	pub, priv, err := content.GenerateKeyPair("dev-example")
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := content.SignIndex(out, priv)
	if err != nil {
		t.Fatal(err)
	}
	trust := t.TempDir()
	write := func(path string, v any) {
		data, ok := v.([]byte)
		if !ok {
			if data, err = json.Marshal(v); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, content.IndexFile), out)
	write(filepath.Join(dir, content.SignatureFile), sig)
	write(filepath.Join(trust, "dev-example.json"), pub)
	set, err := content.LoadDirTrusted(dir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Revalidate(Validate); err != nil {
		t.Fatal(err)
	}
	// Loading compares the expiry with today. The example has a fixed date, and
	// Run compares it again with the time that the test gives.
	set.Stale = false
	return set
}

// A report with everything version rows can put into one: an update, a fix
// for subscribers, packages without a fix, a detection whose CVE another
// package has too, a release without support, a release without rows and a
// file that could not be used. It is the fixture report.rows.json, which the
// report package renders. Regenerate it with
//
//	go test ./internal/scan -run TestExampleReport -update
func TestExampleReport(t *testing.T) {
	set := exampleSet(t, "bundles", func(dir string, idx *model.Index) {
		path := filepath.Join(dir, "rows", "rhel-9.jsonl.gz")
		if err := os.WriteFile(path, []byte("damaged on the way"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	set.Source = "https://content.example/content"
	openssl := func(version string) [3]string { return [3]string{"libssl3", version, "openssl"} }
	l := &lab{t: t, hosts: map[string]*fakeHost{
		"ssh://scan@deb": {files: map[string]string{"etc/os-release": debian12, "etc/demo.conf": "Mode closed\n", statusFile: dpkg(
			openssl("3.0.11-1~deb12u1"), [3]string{"libbrotli1", "1.0.9-2", "brotli"}, [3]string{"nodejs", "18.20.4+dfsg-1~deb12u1", ""},
			[3]string{"linux-image-6.1.0-37-amd64", "6.1.140-1", "linux-signed-amd64 (6.1.140+1)"}, [3]string{"demo", "1.0-1", ""})}, offline: true},
		"ssh://scan@ubu": hostWith("ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\n", openssl("3.0.2-0ubuntu1.10"), [3]string{"libbrotli1", "1.0.9-2build6", "brotli"}),
		"ssh://scan@old": hostWith("ID=debian\nVERSION_ID=\"11\"\nPRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\n", openssl("1.1.1w-0+deb11u1")),
	}}
	for _, h := range l.hosts {
		h.offline = true
	}
	now := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)
	rep, err := Run(context.Background(), set, []string{"ssh://scan@deb", "ssh://scan@ubu", "ssh://scan@old"}, Options{openTransport: l.open, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	checkReport(t, rep)
	for i := range rep.Targets {
		rep.Targets[i].FactsSummary.CollectedAt = now
	}
	compareExample(t, rep, "report.rows.json")

	deb := rep.Targets[0]
	f := findingOf(deb, "CVE-2099-0002")
	if f == nil || f.Verdict != model.VerdictExposed || f.Kind != model.FindingRows || !strings.Contains(strings.Join(f.Notes, " "), "affected_not_exposed for demo") {
		t.Errorf("the CVE of the detection: %+v", f)
	}
}

// compareExample holds a report against a fixture below schema/testdata/valid.
func compareExample(t *testing.T, rep *model.Report, name string) {
	t.Helper()
	rep.ScannerVersion = "0.2.0"
	var got bytes.Buffer
	if err := report.WriteJSON(&got, rep); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(spectest.RepoRoot(t), "schema", "testdata", "valid", name)
	if *update {
		if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if equal, diff := spectest.JSONEqual(want, got.Bytes()); !equal {
		t.Errorf("the report differs from %s: %s", name, diff)
	}
}

// A report about everything that is no package of a distribution: a device, a recorded
// machine with Windows, and a host with programs and libraries beside its packages. The
// readers are made here, because the ways in are built after this. It is the fixture
// report.makers.json, regenerated like the one above.
func TestExampleReportOfMakers(t *testing.T) {
	set := exampleSet(t, "makers", nil)
	set.Source = "https://content.example/content"
	asked(t, appliance(model.DeviceFact{Kind: "management", Vendor: "Ivanti", System: "ivanti-epmm", Version: "12.5.0.1", Model: "ER-1", Read: model.ReadAPI, Approved: true}, "12.5.0.1"))
	open := true
	found(t, model.PartProgram, []model.Part{
		{Kind: model.PartProgram, Name: "example-browser", Version: "131.0.1", Place: "/opt/browser", Found: "file-name"},
		{Kind: model.PartProgram, Name: "example-browser", Version: "131.0.1", Place: "/home/demo/browser", Found: "file-name"},
		{Kind: model.PartProgram, Name: "example-server", Version: "9.0.98", Place: "/opt/server", Found: "manifest", Open: &open},
		{Kind: model.PartProgram, Name: "example-player", Version: "32.0", Place: "/opt/player", Found: "file-name"},
	})
	l := &lab{t: t, hosts: map[string]*fakeHost{"ssh://scan@app": hostWith(debian12, [3]string{"demo", "1.0-1", ""})}}
	now := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	rep, err := Run(context.Background(), set, []string{"test://box1", "facts:server-2025-hotpatch", "ssh://scan@app"}, Options{FactsDir: "../document/testdata", openTransport: l.open, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	checkReport(t, rep)
	for i := range rep.Targets {
		rep.Targets[i].FactsSummary.CollectedAt = now
	}
	compareExample(t, rep, "report.makers.json")
	if got := answersOf(rep.Targets[2]); got != "2 affected_not_exposed, CVE-2099-0501 exposed, PROGRAM-EOL-example-player exposed" {
		t.Error(got)
	}
}
