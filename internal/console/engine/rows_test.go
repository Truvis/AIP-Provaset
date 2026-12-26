package engine

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/scan"
)

// versionData makes a content set with nothing but rows for Debian 12. digest
// stands for the one of the file, and nil lines make a file that is damaged.
func versionData(t *testing.T, version int64, digest string, lines ...string) *content.Set {
	t.Helper()
	return versionDataOf(t, version, digest, "debian", "12", "deb", lines...)
}

func versionDataOf(t *testing.T, version int64, digest, distro, release, ecosystem string, lines ...string) *content.Set {
	t.Helper()
	set := contentSet(version)
	yes := true
	e := model.Bundle{Kind: model.BundleRows, Distro: distro, Release: release, Complete: &yes, Records: len(lines), SHA256: strings.Repeat(digest, 64),
		Feed: "test-feed", FeedTime: time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC), URL: "https://feed.example/{id}", Licence: "CC0-1.0", Batch: &model.BatchApproval{ApprovedBy: "Jane Example", ReportSHA256: strings.Repeat("0", 64)}}
	e.Path = model.BundlePath(e)
	loaded := rows.Loaded{Entry: e, Status: model.BundleMissing, Reason: "sha256 mismatch"}
	if len(lines) > 0 {
		head := `{"kind":"rows","schema_version":"1.0","distro":"` + distro + `","release":"` + release + `","ecosystem":"` + ecosystem + `","package_kind":"source",`
		if distro == "ubuntu" {
			head += `"subscription":"Ubuntu Pro",`
		}
		head += `"feed":"test-feed","feed_time":"2026-12-23T18:00:00Z","url":"https://feed.example/{id}","licence":"CC0-1.0"}`
		f, err := rows.Parse(e, []byte(head+"\n"+strings.Join(lines, "\n")+"\n"))
		no(t, err)
		loaded.File, loaded.Status, loaded.Reason = f, model.BundleCurrent, ""
	}
	set.Index.Bundles = []model.Bundle{e}
	set.Rows = rows.New([]rows.Loaded{loaded}, set.Index)
	return set
}

// TestWhyNoUpdateEndsIt holds the words of the scanner against the reasons that
// lists and reports give (core.FixBuild, core.FixUnknown). A new sentence in
// the scanner that this package takes for another build is seen here.
func TestWhyNoUpdateEndsIt(t *testing.T) {
	b := newBench(t)
	root := t.TempDir()
	report := func(set *content.Set, system string, pkgs ...string) *model.TargetReport {
		t.Helper()
		var status strings.Builder
		for _, p := range pkgs {
			name, version, _ := strings.Cut(p, " ")
			name, source, _ := strings.Cut(name, "/")
			fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nSource: %s\nVersion: %s\n\n", name, cmp.Or(source, name), version)
		}
		no(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
		no(t, os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755))
		no(t, os.WriteFile(filepath.Join(root, "etc/os-release"), []byte(system), 0o644))
		no(t, os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte(status.String()), 0o644))
		r, err := scan.Run(bg, set, []string{"rootfs:" + root}, scan.Options{Now: b.time})
		no(t, err)
		if len(r.Targets) != 1 || r.Targets[0].Error != "" {
			t.Fatalf("%+v", r.Targets)
		}
		return &r.Targets[0]
	}
	const debian12 = "ID=debian\nVERSION_ID=\"12\"\n"
	raw, err := os.ReadFile("../../../content/detections/CVE-2024-6387.json")
	no(t, err)
	det, issues := scan.Validate(raw)
	if model.HasErrors(issues) {
		t.Fatal(issues)
	}
	one := contentSet(1)
	one.Detections = []*model.Detection{det}
	both := versionData(t, 1, "a", `{"package":"openssh","fixed":{"1:9.2p1-2+deb12u9":["2024-6387"]}}`)
	both.Detections = one.Detections
	const ubuntu22 = "ID=ubuntu\nVERSION_ID=\"22.04\"\n"
	pro := versionDataOf(t, 1, "a", "ubuntu", "22.04", "deb", `{"package":"redis","fixed_subscription":{"5:6.0.16-1ubuntu1+esm2":["2099-0003"]}}`)
	feed := versionData(t, 1, "a", `{"package":"curl","undetermined":["2099-0002"]}`, `{"package":"vim","fixed":{"9-2":["2099-0001"]}}`)
	for name, tt := range map[string]struct {
		set    *content.Set
		system string
		pkg    string
		want   core.FixKind
		why    core.WhyUnfixed
	}{
		"a release without data":        {one, "ID=debian\nVERSION_ID=\"7\"\n", "openssh-server/openssh 1:9.2p1-1", core.FixUnknown, core.UnfixedNoData},
		"a build of somebody else":      {one, debian12, "openssh-server/openssh 1:9.7p1-2+example1", core.FixBuild, core.UnfixedBuild},
		"a feed, and another builder":   {feed, debian12, "vim 9-3+example1", core.FixBuild, core.UnfixedBuild},
		"a feed that has no answer yet": {feed, debian12, "curl 7-1", core.FixUnknown, core.UnfixedUndecided},
		"two sources that disagree":     {both, debian12, "openssh-server/openssh 1:9.2p1-2+deb12u5", core.FixDisputed, core.UnfixedDisputed},
		"for subscribers, below":        {pro, ubuntu22, "redis-server/redis 5:6.0.16-1ubuntu1", core.FixSubscription, core.UnfixedSubscription},
		"for subscribers, above":        {pro, ubuntu22, "redis-server/redis 5:6.0.16-1ubuntu1.2", core.FixSubscription, core.UnfixedSubscription},
		"a newer one for everybody":     {pro, ubuntu22, "redis-server/redis 5:7.0.1-1ubuntu1", core.FixNewer, core.UnfixedNewer},
		"an update":                     {feed, debian12, "vim 9-1", core.FixUpdate, ""},
	} {
		r := report(tt.set, tt.system, tt.pkg)
		if len(r.Findings) != 1 {
			t.Errorf("%s: %d findings", name, len(r.Findings))
			continue
		}
		f := &r.Findings[0]
		fix := core.FixOf(f, false)
		why, _ := core.WhyUnfixedOf(core.Finding{Fix: fix, Verdict: f.Verdict})
		if fix.Kind != tt.want || why != tt.why {
			t.Errorf("%s: %s, %q, for %s %q", name, fix.Kind, why, f.Verdict, f.Notes)
		}
	}

	// The update is there, and what runs is from before it.
	yes := true
	f, err := eval.EvaluateContext(bg, det, &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"},
		Pkg:       map[string]model.PkgFact{"openssh-server": {Version: "1:9.2p1-2+deb12u9", Manager: model.ManagerDpkg, Source: "openssh"}},
		Unit:      map[string]model.UnitFact{"ssh.service": {Enabled: &yes, Active: &yes}},
		Instances: map[string][]model.Instance{"sshd": {{Start: model.StartSystemd, Name: "ssh.service", Enabled: &yes, Running: &yes, Exe: "/usr/sbin/sshd", Replaced: &yes}}}}, eval.Options{})
	no(t, err)
	if fix := core.FixOf(f, false); f.Verdict != model.VerdictVersionUnknown || fix.Kind != core.FixRestart {
		t.Errorf("an old program: %s, for %s %q", fix.Kind, f.Verdict, f.Notes)
	}

	// A live patch of Red Hat for the kernel that runs.
	patched := versionDataOf(t, 1, "a", "rhel", "9.4", "rpm", `{"package":"kernel","fixed":{"0:5.14.0-427.168.1.el9_4":["2099-0004"]}}`, `{"package":"kpatch-patch-5_14_0-427_126_1","fixed":{"0:1-18.el9_4":["2099-0004"]}}`).Rows
	redHat := func(source, version string) model.PkgFact {
		return model.PkgFact{Version: version, Manager: model.ManagerRPM, Source: source, Vendor: "Red Hat, Inc."}
	}
	const release, version = "5.14.0-427.126.1.el9_4.x86_64", "5.14.0-427.126.1.el9_4"
	host := patched.Host(&model.Facts{OS: &model.OSFact{ID: "rhel", VersionID: "9.4"},
		Kernel: &model.KernelFact{Release: release, Package: "kernel-core", PackageVersion: version, Installed: []model.KernelImage{{Package: "kernel-core", Version: version, Vendor: "Red Hat, Inc."}}},
		Pkg:    map[string]model.PkgFact{"kernel-core": redHat("kernel", version), "kpatch-patch-5_14_0-427_126_1": redHat("kpatch-patch-5_14_0-427_126_1", "1-18.el9_4")}})
	if f := patched.Finding(host, "CVE-2099-0004", nil); f == nil || core.FixOf(f, false).Kind != core.FixLivePatch {
		t.Errorf("a live patch: %+v", f)
	} else if why, _ := core.WhyUnfixedOf(core.Finding{Fix: core.FixOf(f, false), Verdict: f.Verdict}); why != core.UnfixedLivePatch {
		t.Errorf("a live patch: %s, for %q", why, f.Notes)
	}

	// The sentence about a package that was kept from an older release.
	if !core.OfOlderRelease(&model.Finding{Notes: []string{"coreutils 9.1-1 is from Debian 12" + rows.KeptNote}}) || core.OfOlderRelease(&model.Finding{Notes: []string{"another sentence"}}) || core.OfOlderRelease(nil) {
		t.Error("a package of an older release is not recognised")
	}

	// The package was removed, and its program goes on, also where the account is
	// not told from which file.
	for name, exe := range map[string]string{"told": "/usr/sbin/sshd", "not told": ""} {
		i := model.Instance{Start: model.StartProcess, Name: "sshd", Running: &yes, Exe: exe}
		if exe != "" {
			i.Replaced = &yes
		}
		facts := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Pkg: map[string]model.PkgFact{"base-files": {Version: "12", Manager: model.ManagerDpkg}}, Instances: map[string][]model.Instance{"sshd": {i}}}
		f, err := eval.EvaluateContext(bg, det, facts, eval.Options{})
		no(t, err)
		if fix := core.FixOf(f, false); f.Verdict != model.VerdictVersionUnknown || fix.Kind != core.FixStop {
			t.Errorf("%s: a program without its package: %s, for %s %q", name, fix.Kind, f.Verdict, f.Notes)
		}
		if got := oldPrograms([]*model.Detection{det}, facts); !slices.Equal(got, []core.OldProgram{{Name: "sshd", Removed: true}}) {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// Nobody can say what is installed. That is no other build.
	for name, facts := range map[string]*model.Facts{
		"packages": {OS: &model.OSFact{ID: "debian", VersionID: "12"}, Unknown: []model.UnknownFact{{Path: model.UnknownPkg, Reason: "permission denied"}}},
		"release":  {Pkg: map[string]model.PkgFact{"openssh-server": {Version: "1:9.2p1-2+deb12u2", Manager: model.ManagerDpkg, Source: "openssh"}}, Unknown: []model.UnknownFact{{Path: model.UnknownOS, Reason: "no file"}}},
	} {
		f, err := eval.EvaluateContext(bg, det, facts, eval.Options{})
		no(t, err)
		why, _ := core.WhyUnfixedOf(core.Finding{Fix: core.FixOf(f, false), Verdict: f.Verdict})
		if fix := core.FixOf(f, false); f.Verdict != model.VerdictVersionUnknown || fix.Kind != core.FixUnread || why != core.UnfixedUnread {
			t.Errorf("without the %s: %s, for %s %q", name, fix.Kind, f.Verdict, f.Notes)
		}
	}
}

// TestOldPrograms: a program that runs since before its update is kept with the
// machine, until a scan sees the new one.
func TestOldPrograms(t *testing.T) {
	yes, no1 := true, false
	facts := func(old *bool) *model.Facts {
		return &model.Facts{Kernel: &model.KernelFact{Release: "6.1.0-13-amd64", NewerInstalled: old}, Instances: map[string][]model.Instance{
			"sshd":  {{Name: "ssh.service", Replaced: old}, {Name: "ssh.service", Replaced: old}, {Name: "old.service"}},
			"nginx": {{Name: "nginx", Replaced: old}},
		}}
	}
	want := []core.OldProgram{{Name: core.KernelProgram, Unit: "6.1.0-13-amd64"}, {Name: "nginx"}, {Name: "sshd", Unit: "ssh.service"}}
	if got := oldPrograms(nil, facts(&yes)); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	for name, f := range map[string]*model.Facts{"nothing": nil, "no facts": {}, "nothing is old": facts(&no1), "nobody knows": facts(nil)} {
		if got := oldPrograms(nil, f); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}

	b := newBench(t)
	b.start()
	m := b.machine("web")
	now := facts(&yes)
	reads := func(ctx context.Context, set *content.Set, o scan.Options) answer {
		o.OnFacts(m.Target, now)
		return finds()(ctx, set, o)
	}
	b.host(m, reads)
	b.scan(m)
	of := func() []core.OldProgram {
		return ask(b, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, m.ID) }).OldPrograms
	}
	waits := func() int {
		x := ask(b, func(r core.Reader) (core.MachineHealth, error) { return r.MachineHealth(bg) })
		list := ask(b, func(r core.Reader) (core.List[core.Machine], error) {
			return r.Machines(bg, core.MachineFilter{WaitsForRestart: true}, "", core.Ascending, core.Page{})
		})
		if len(list.Items) != x.WaitForRestart {
			t.Errorf("%d machines in the list, %d counted", len(list.Items), x.WaitForRestart)
		}
		return x.WaitForRestart
	}
	if got := of(); !slices.Equal(got, want) || waits() != 1 {
		t.Errorf("after the scan: %+v, %d machines", got, waits())
	}
	b.wait(time.Hour)
	b.host(m, fails("ssh: connection refused"))
	b.scan(m)
	if got := of(); !slices.Equal(got, want) {
		t.Errorf("a failed scan has seen nothing: %+v", got)
	}
	b.wait(time.Hour)
	now = facts(&no1)
	b.host(m, reads)
	b.scan(m)
	if got := of(); len(got) != 0 || waits() != 0 {
		t.Errorf("after the restart: %+v, %d machines", got, waits())
	}
}

// TestAScanSaysWhatItRead: the access page of a machine is never behind its
// last good scan, and a scan that fails leaves what the good one said.
func TestAScanSaysWhatItRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "disk")
	no(t, os.CopyFS(root, os.DirFS("../../collect/testdata/rootfs/debian12")))
	b := newBench(t, func(b *bench, o *Options) { o.run, o.facts, o.Mounts = scan.Run, nil, []string{root} })
	raw, err := os.ReadFile("../../../content/detections/CVE-2024-6387.json")
	no(t, err)
	det, issues := scan.Validate(raw)
	if model.HasErrors(issues) {
		t.Fatal(issues)
	}
	b.set = contentSet(7)
	b.set.Detections = []*model.Detection{det}
	b.start()
	m := core.Machine{ID: core.NewID(), Name: "disk", Kind: core.AccessRootfs, Target: "rootfs:" + root, Tags: []string{}, Enabled: true,
		HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: b.time()}
	b.update(func(tx core.Tx) error { return tx.InsertMachine(bg, m) })
	result := func() core.AccessResult {
		t.Helper()
		return ask(b, func(r core.Reader) (core.AccessResult, error) { return r.AccessResult(bg, m.ID) })
	}
	read := func(x core.AccessResult, fact string) core.AccessSource {
		i := slices.IndexFunc(x.Sources, func(s core.AccessSource) bool { return s.Fact == fact })
		if i < 0 {
			t.Fatalf("%s is not among the sources: %+v", fact, x.Sources)
		}
		return x.Sources[i]
	}
	b.scan(m)
	first := result()
	if x := read(first, "sshd"); !x.Read || x.N == 0 || !slices.Contains(x.Detections, "CVE-2024-6387") {
		t.Errorf("the settings of sshd: %+v", x)
	}
	if x := read(first, "proc"); x.Read || x.Reason == "" {
		t.Errorf("no program runs on a disk: %+v", x)
	}
	if first.Error != "" || first.ContentVersion != 7 || !first.CheckedAt.Equal(b.time()) || first.FactsSummary == nil || len(first.Unknown) == 0 || len(first.Needed) == 0 {
		t.Errorf("after the first scan: %+v", first)
	}
	// An access check that follows says the same.
	x, err := b.engine.CheckAccess(bg, m)
	no(t, err)
	if !reflect.DeepEqual(x.Sources, first.Sources) || !slices.Equal(x.Needed, first.Needed) || !slices.Equal(x.Affected, first.Affected) {
		t.Errorf("the scan: %+v\nthe access check: %+v", first, x)
	}

	b.wait(time.Hour)
	no(t, os.Remove(filepath.Join(root, "etc/ssh/sshd_config")))
	b.scan(m)
	if x := read(result(), "sshd"); x.Read || x.Reason == "" {
		t.Errorf("the settings of sshd are gone: %+v", x)
	}
	last := result()
	b.wait(time.Hour)
	no(t, os.RemoveAll(root))
	b.scan(m)
	if x := result(); !reflect.DeepEqual(x, last) {
		t.Errorf("a scan that failed: %+v", x)
	}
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

	scan := func() core.Scan { b.wait(time.Hour); return b.scan(m) }
	s := scan()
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
	scan()
	is("the next day", "CVE-2099-0001 open", "CVE-2099-0002 open", "CVE-2099-0003 open", "CVE-2099-0004 open")
	if h := b.history(b.findings(m)["CVE-2099-0001"]); h != "opened by machine (first_scan)" {
		t.Errorf("history of a finding that did not change: %s", h)
	}
	if h := b.history(b.findings(m)["CVE-2099-0004"]); h != "opened by content" {
		t.Errorf("history of a finding that the new data brought: %s", h)
	}

	// The file is damaged. Nobody knows, and nothing is closed.
	use(versionData(t, 3, "c"))
	scan()
	if v := b.read(m).Versions; v == nil || !v.Open() || !strings.Contains(strings.Join(v.Reasons, "\n"), "sha256 mismatch") {
		t.Errorf("the machine does not say what was not covered: %+v", v)
	}
	const lost = ", not checked: the version data rows/debian-12.jsonl.gz cannot be used: sha256 mismatch"
	is("damaged data", "CVE-2099-0001 open"+lost, "CVE-2099-0002 open"+lost, "CVE-2099-0003 open"+lost, "CVE-2099-0004 open"+lost)

	// vim is updated, curl is removed, and the feed took back one CVE of tar.
	use(versionData(t, 4, "d", curl, `{"package":"tar","unfixed":["2099-0003"]}`, vim))
	install("vim 9-2", "tar 1-1")
	scan()
	is("repaired", "CVE-2099-0001 resolved, "+string(core.ResolvedFixedVersion), "CVE-2099-0002 resolved, "+string(core.ResolvedPackageGone), "CVE-2099-0003 open", "CVE-2099-0004 retired")
	scan()
	is("the same again", "CVE-2099-0001 resolved, "+string(core.ResolvedFixedVersion), "CVE-2099-0002 resolved, "+string(core.ResolvedPackageGone), "CVE-2099-0003 open", "CVE-2099-0004 retired")

	// A version that nobody can compare is no repair.
	install("vim 9-1", "tar x:2-1")
	scan()
	got := b.findings(m)
	if f := got["CVE-2099-0003"]; f.Status != core.FindingOpen || !f.NotChecked || !strings.Contains(f.NotCheckedReason, "tar could not be compared") {
		t.Errorf("a package that cannot be compared: %+v", f)
	}
	if h := b.history(got["CVE-2099-0001"]); h != "opened by machine (first_scan), resolved by machine (fixed_version), reopened by machine" {
		t.Errorf("history of vim: %s", h)
	}
}
