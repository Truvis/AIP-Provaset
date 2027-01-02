package console

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
)

// signChanged signs the sample of the content, with other version data for Debian 12.
func signChanged(t *testing.T, dir string, key model.PrivateKey, version int64, old, now string) {
	t.Helper()
	signSample(t, dir, key, version)
	if old == now {
		return
	}
	raw := must1(os.ReadFile(filepath.Join(dir, "index.json")))
	var x model.Index
	must1(0, json.Unmarshal(raw, &x))
	for i := range x.Bundles {
		b := &x.Bundles[i]
		if b.Path != "rows/debian-12.jsonl.gz" {
			continue
		}
		file := filepath.Join(dir, b.Path)
		rows := must1(io.ReadAll(must1(gzip.NewReader(bytes.NewReader(must1(os.ReadFile(file)))))))
		if !bytes.Contains(rows, []byte(old)) {
			t.Fatalf("the sample has no %s", old)
		}
		rows = bytes.ReplaceAll(rows, []byte(old), []byte(now))
		var packed bytes.Buffer
		w := gzip.NewWriter(&packed)
		must1(w.Write(rows))
		must1(0, w.Close())
		must1(0, os.WriteFile(file, packed.Bytes(), 0o644))
		b.SHA256, b.Size, b.RawSize = fmt.Sprintf("%x", sha256.Sum256(packed.Bytes())), int64(packed.Len()), int64(len(rows))
	}
	index := must1(json.Marshal(x))
	catalogue := bytes.ReplaceAll(must1(os.ReadFile(filepath.Join(dir, "catalogue.json"))), fmt.Appendf(nil, "%x", sha256.Sum256(raw)), fmt.Appendf(nil, "%x", sha256.Sum256(index)))
	for name, raw := range map[string][]byte{"index.json": index, "catalogue.json": catalogue} {
		must1(0, os.WriteFile(filepath.Join(dir, name), raw, 0o644))
		must1(0, os.WriteFile(filepath.Join(dir, name+".sig"), must1(json.Marshal(must1(content.SignIndex(raw, key)))), 0o644))
	}
}

// TestOnlyTheContentHasChanged: nobody has touched the machine, and the content says now that it
// does not have a flaw. No page and no number says that somebody has repaired it.
func TestOnlyTheContentHasChanged(t *testing.T) {
	dir, cfg := environment(t)
	public, private, err := content.GenerateKeyPair("test-1")
	must1(0, err)
	must1(0, os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), must1(json.Marshal(public)), 0o644))
	cfg.Content.Source = filepath.Join(dir, "content")
	signChanged(t, cfg.Content.Source, private, 1, "", "")
	root := filepath.Join(dir, "mounts", "debian12")
	must1(0, os.CopyFS(root, os.DirFS("../collect/testdata/rootfs/debian12")))
	cfg.Mounts = append(cfg.Mounts, Mount{Name: "debian12", Path: root})
	edit(t, filepath.Join(root, "var/lib/dpkg/status"), func(s string) string {
		return s + "\nPackage: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n"
	})
	e := &estateOf{t: t, dir: dir, r: runWithin(t, cfg, nil, patient)}
	c := signedIn(t, e)
	id, _ := mounted(c, e, "debian12")
	pull := func(version int) {
		t.Helper()
		people := must1(e.r.parts.services.Users.List(context.Background(), core.System("test"), core.Page{}))
		p := core.Principal{Kind: core.KindUser, ID: people.Items[0].ID, UserID: people.Items[0].ID, Name: "anna", Roles: core.Roles{core.RoleAdmin, core.RoleOperator}, ProofAt: time.Now()}
		must1(e.r.parts.services.Content.Pull(context.Background(), p))
		eventually(t, "the new content", func() bool { return at(c.want("/api/v1/content"), "info.content_version") == float64(version) })
	}
	first := scanned(t, c, id)
	c.page("/scans/"+first, "OpenSSL is out of date", "Fixed 0").hasNot("Ruled out")

	const flawed = `"fixed":{"3.0.11-1~deb12u2":["2099-0001"],"3.0.13-1~deb12u1":["2099-0002","2099-0004"]},"unfixed":["2099-0005"],"not_affected":["2099-0006"]`
	signChanged(t, cfg.Content.Source, private, 2, flawed, `"fixed":{"3.0.11-1~deb12u2":["2099-0001"]},"not_affected":["2099-0002","2099-0004","2099-0005","2099-0006"]`)
	pull(2)
	second := scanned(t, c, id)
	c.page("/scans/"+second, "New 0", "Fixed 0", "Ruled out 1", "OpenSSL is out of date", "The content says now that it is not affected").hasNot("is installed").hasNot("1 fixed")
	c.page("/scans?st=done", "0 new 0 fixed").hasNot("1 fixed")
	c.page("/", "0 new, 0 fixed")
	c.page("/machines/"+id+"/history", "OpenSSL is out of date", "The content says now that it is not affected").hasNot("1 fixed").hasNot("Fixed: ")
	news := c.want("/api/v1/scans/" + second + "/news")
	c.page("/vulnerabilities/"+text(news, "ruled_out.0.key"), "Ruled out today", "The vendor lists this platform as not affected: debian12").hasNot("Fixed today").hasNot("debian12 has 3.0.11")
	if x := c.want("/api/v1/scans/" + second); at(x, "things.fixed") != 0.0 || at(x, "things.ruled_out") != 1.0 || at(x, "machines_compared") != 1.0 {
		t.Errorf("the scan: %v", at(x, "things"))
	}
	if len(at(news, "fixed").([]any)) != 0 || text(news, "ruled_out.0.cause") != "content" {
		t.Errorf("%v", news)
	}

	// An update that somebody installs is fixed, as before.
	signChanged(t, cfg.Content.Source, private, 3, "", "")
	pull(3)
	c.page("/scans/"+scanned(t, c, id), "New 1", "known since this content")
	edit(t, filepath.Join(root, "var/lib/dpkg/status"), func(s string) string {
		return strings.ReplaceAll(s, "3.0.11-1~deb12u2", "3.0.13-1~deb12u1")
	})
	c.page("/scans/"+scanned(t, c, id), "Fixed 1", "3.0.13-1~deb12u1 is installed", "1 waits for the maker").hasNot("Ruled out")
	// One more CVE of it waits for its maker. That does not take the update back.
	c.page("/vulnerabilities?st=fixed", "OpenSSL is out of date")
}
