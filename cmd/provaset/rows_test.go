package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
)

// exampleContent signs a copy of the bundle example of schema/testdata.
func exampleContent(t *testing.T, version int64, edit func(dir string, idx *model.Index)) *contentDir {
	t.Helper()
	now := time.Now()
	c := newContent(t, version, now.Add(-time.Hour), now.Add(14*24*time.Hour))
	src := repoFile(t, "schema", "testdata", "bundles")
	raw, err := os.ReadFile(filepath.Join(src, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx model.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	idx.ContentVersion, idx.GeneratedAt, idx.ExpiresAt = version, now.Add(-time.Hour).UTC(), now.Add(14*24*time.Hour).UTC()
	for _, b := range idx.Bundles {
		data, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(b.Path)))
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(c.dir, filepath.FromSlash(b.Path)), data)
	}
	if edit != nil {
		edit(c.dir, &idx)
	}
	c.signIndex(t, &idx)
	return c
}

func (c *contentDir) signIndex(t *testing.T, idx *model.Index) {
	t.Helper()
	data := marshal(t, idx)
	sig, err := content.SignIndex(data, c.priv)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(c.dir, "index.json"), data)
	write(t, filepath.Join(c.dir, "index.json.sig"), marshal(t, sig))
}

func opensslRoot(t *testing.T, version string) string {
	t.Helper()
	root := rootfs(t, sshFixed)
	write(t, filepath.Join(root, "var", "lib", "dpkg", "status"), []byte(
		"Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: "+version+"\nDescription: test\n\n"))
	return root
}

// Content that has version rows and no detection at all is content.
func TestScanWithRows(t *testing.T) {
	c := exampleContent(t, 5, nil)
	target := "rootfs:" + opensslRoot(t, "3.0.11-1~deb12u1")
	r := provaset(t, "scan", "--target", target, "--content", c.dir, "--trust", c.trust).want(t, model.ExitFindings, `"review": "feed data, batch review by Jane Example"`, "")
	var rep model.Report
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Targets[0].Findings) != 3 || len(rep.Content.Bundles) != 6 || rep.SchemaVersion != model.ReportSchemaVersion {
		t.Errorf("%d findings, %d bundles, version %s", len(rep.Targets[0].Findings), len(rep.Content.Bundles), rep.SchemaVersion)
	}
	short := provaset(t, "scan", "--target", target, "--content", c.dir, "--trust", c.trust, "--format", "table").want(t, model.ExitFindings, "update openssl 3.0.11-1~deb12u1 to 3.0.13-1~deb12u1", "")
	if strings.Contains(short.stdout, "CVE-2099-0002") {
		t.Errorf("the short table lists a CVE:\n%s", short.stdout)
	}
	provaset(t, "scan", "--target", target, "--content", c.dir, "--trust", c.trust, "--format", "table", "--all").want(t, model.ExitFindings, "CVE-2099-0002", "")
	// Nothing affected: exit code 0, although there is no detection.
	provaset(t, "scan", "--target", "rootfs:"+rootfs(t, sshFixed), "--content", c.dir, "--trust", c.trust).want(t, model.ExitOK, `"cves_affected": 0`, "")
	// Content with nothing in it is still an error.
	now := time.Now()
	empty := newContent(t, 1, now.Add(-time.Hour), now.Add(time.Hour))
	provaset(t, "scan", "--target", target, "--content", empty.dir, "--trust", empty.trust).want(t, model.ExitError, "", "no usable detection and no version rows")
}

// A bad file in a pull is named by the pull, the status and the scan, and the
// last good copy goes on working.
func TestPullKeepsLastGoodRows(t *testing.T) {
	c := exampleContent(t, 5, nil)
	state := filepath.Join(t.TempDir(), "state")
	pull := func() result {
		return provaset(t, "content", "pull", "--source", c.dir, "--trust", c.trust, "--state", state)
	}
	pull().want(t, 0, "bundles     6 files with 19 version rows, 0 file(s) not as the index lists them", "")
	next := exampleContent(t, 6, func(dir string, idx *model.Index) {
		// A new file by the index. The one the state directory has would be
		// used again without looking at the source.
		idx.Bundles[0].SHA256 = strings.Repeat("ab", 32)
		write(t, filepath.Join(dir, "rows", "debian-12.jsonl.gz"), []byte("damaged on the way"))
	})
	c.dir = next.dir
	pull().want(t, 0, "rows/debian-12.jsonl.gz: the copy from 2026-12-23T18:00:00Z stays in use, the newer file was refused: size mismatch", "")
	provaset(t, "content", "status", "--state", state).want(t, 0, `"status": "last_good"`, "")
	target := "rootfs:" + opensslRoot(t, "3.0.11-1~deb12u1")
	r := provaset(t, "scan", "--target", target, "--state", state).want(t, model.ExitFindings, "CVE-2099-0001", "stays in use, the newer file was refused")
	if !strings.Contains(r.stderr, "incomplete: the version data of debian 12 is from 2026-12-23T18:00:00Z") {
		t.Errorf("stderr: %s", r.stderr)
	}
	// Without a state directory there is no older copy.
	provaset(t, "scan", "--target", target, "--content", c.dir, "--trust", c.trust).want(t, model.ExitOK, `"status": "missing"`, "there is no version data for debian 12")
}
