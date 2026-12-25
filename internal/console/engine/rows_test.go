package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/scan"
)

// versionData makes a content set with nothing but rows for Debian 12. digest
// stands for the one of the file, and nil lines make a file that is damaged.
func versionData(t *testing.T, version int64, digest string, lines ...string) *content.Set {
	t.Helper()
	set := contentSet(version)
	yes := true
	e := model.Bundle{Kind: model.BundleRows, Distro: "debian", Release: "12", Complete: &yes, Records: len(lines), SHA256: strings.Repeat(digest, 64),
		Feed: "test-feed", FeedTime: time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC), URL: "https://feed.example/{id}", Licence: "CC0-1.0", Batch: &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("0", 64)}}
	e.Path = model.BundlePath(e)
	loaded := rows.Loaded{Entry: e, Status: model.BundleMissing, Reason: "sha256 mismatch"}
	if len(lines) > 0 {
		head := `{"kind":"rows","schema_version":"1.0","distro":"debian","release":"12","ecosystem":"deb","package_kind":"source","feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0"}`
		f, err := rows.Parse(e, []byte(head+"\n"+strings.Join(lines, "\n")+"\n"))
		no(t, err)
		loaded.File, loaded.Status, loaded.Reason = f, model.BundleCurrent, ""
	}
	set.Index.Bundles = []model.Bundle{e}
	set.Rows = rows.New([]rows.Loaded{loaded}, set.Index)
	return set
}

// TestLifeCycleOfVersionData follows findings that only version data knows, with
// the real scanner and an offline machine.
func TestLifeCycleOfVersionData(t *testing.T) {
	root := filepath.Join(t.TempDir(), "disk")
	b := newBench(t, func(b *bench, o *Options) { o.run, o.Mounts = scan.Run, []string{root} })
	install := func(pkgs ...string) {
		t.Helper()
		var status strings.Builder
		for _, p := range pkgs {
			name, version, _ := strings.Cut(p, " ")
			fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\n\n", name, version)
		}
		for path, text := range map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "var/lib/dpkg/status": status.String()} {
			no(t, os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755))
			no(t, os.WriteFile(filepath.Join(root, path), []byte(text), 0o644))
		}
	}
	install("vim 9-1", "curl 7-1", "tar 1-1")
	vim, curl, tar := `{"package":"vim","fixed":{"9-2":["2099-0001"]}}`, `{"package":"curl","fixed":{"7-2":["2099-0002"]}}`, `{"package":"tar","unfixed":["2099-0003"]}`
	b.set = versionData(t, 1, "a", curl, tar, vim)
	b.start()
	m := core.Machine{ID: core.NewID(), Name: "disk", Kind: core.AccessRootfs, Target: "rootfs:" + root, Tags: []string{}, Enabled: true,
		HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.time()}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })

	is := func(what string, want ...string) {
		t.Helper()
		var got []string
		for id, f := range b.findings(m) {
			s := id + " " + string(f.Status)
			if f.NotChecked {
				s += ", not checked: " + f.NotCheckedReason
			}
			if f.Resolution != "" {
				s += ", " + string(f.Resolution)
			}
			got = append(got, s)
		}
		slices.Sort(got)
		sameLines(t, what, got, want)
	}
	use := func(s *content.Set) {
		t.Helper()
		b.deliver(s)
		no(t, b.content.pullOnce(bg, core.System("content")))
	}

	s := b.scan(m)
	is("the first scan", "CVE-2099-0001 open", "CVE-2099-0002 open", "CVE-2099-0003 open")
	f := b.findings(m)["CVE-2099-0001"]
	if f.Origin != core.OriginFeed || f.ApprovedBy != "Jane Example" || f.Package != "vim" || f.FixedVersion != "9-2" || f.Fix.Kind != core.FixUpdate || f.DetectionSHA256 == "" {
		t.Errorf("the finding: %+v", f)
	}
	if s.ByVersion != 3 || s.Counts.Exposed != 3 || s.NewExposed != 0 {
		t.Errorf("the scan counts %d by version, %+v, %d new exposed", s.ByVersion, s.Counts, s.NewExposed)
	}

	// Another day: the file is new, what it says about vim is not. One CVE is new.
	use(versionData(t, 2, "b", curl, `{"package":"tar","unfixed":["2099-0003","2099-0004"]}`, vim))
	b.scan(m)
	is("the next day", "CVE-2099-0001 open", "CVE-2099-0002 open", "CVE-2099-0003 open", "CVE-2099-0004 open")
	if h := b.history(b.findings(m)["CVE-2099-0001"]); h != "opened by machine (first_scan)" {
		t.Errorf("history of a finding that did not change: %s", h)
	}
	if h := b.history(b.findings(m)["CVE-2099-0004"]); h != "opened by content" {
		t.Errorf("history of a finding that the new data brought: %s", h)
	}

	// The file is damaged. Nobody knows, and nothing is closed.
	use(versionData(t, 3, "c"))
	s = b.scan(m)
	if x := b.targets(s.ID)[0]; len(x.Incomplete) != 2 || !strings.Contains(x.Incomplete[0], "sha256 mismatch") {
		t.Errorf("the machine does not say what was not covered: %q", x.Incomplete)
	}
	const lost = ", not checked: the row data file rows/debian-12.jsonl.gz is not usable: sha256 mismatch"
	is("damaged data", "CVE-2099-0001 open"+lost, "CVE-2099-0002 open"+lost, "CVE-2099-0003 open"+lost, "CVE-2099-0004 open"+lost)

	// vim is updated, curl is removed, and the feed took back one CVE of tar.
	use(versionData(t, 4, "d", curl, `{"package":"tar","unfixed":["2099-0003"]}`, vim))
	install("vim 9-2", "tar 1-1")
	b.scan(m)
	is("repaired", "CVE-2099-0001 resolved, "+string(core.ResolvedFixedVersion), "CVE-2099-0002 resolved, "+string(core.ResolvedPackageGone), "CVE-2099-0003 open", "CVE-2099-0004 retired")
	b.scan(m)
	is("the same again", "CVE-2099-0001 resolved, "+string(core.ResolvedFixedVersion), "CVE-2099-0002 resolved, "+string(core.ResolvedPackageGone), "CVE-2099-0003 open", "CVE-2099-0004 retired")

	// A package from backports is not compared. That is no repair.
	install("vim 9-1", "tar 2-1~bpo12+1")
	b.scan(m)
	got := b.findings(m)
	if f := got["CVE-2099-0003"]; f.Status != core.FindingOpen || !f.NotChecked || !strings.Contains(f.NotCheckedReason, "backports") {
		t.Errorf("a package that cannot be compared: %+v", f)
	}
	if h := b.history(got["CVE-2099-0001"]); h != "opened by machine (first_scan), resolved by machine (fixed_version), reopened by machine" {
		t.Errorf("history of vim: %s", h)
	}
}
