package core

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

const rowsFile = "rows/debian-12.jsonl.gz"

// rowResult is what the scanner says about a flaw that only the version data
// has.
// The page of a machine names what was not compared, and why.
func TestVersionGapNamesPackages(t *testing.T) {
	not := func(names ...string) (out []model.NotChecked) {
		for _, n := range names {
			out = append(out, model.NotChecked{Package: n, Reason: n + " is a program that Debian 12 does not have"})
		}
		return out
	}
	for _, c := range []struct {
		v    VersionCheck
		want string
	}{
		{VersionCheck{State: VersionPartial}, "The version data covers this system only in part."},
		{VersionCheck{State: VersionPartial, Reasons: []string{"the version of a snap is not read, so nothing is known about firefox"}},
			"The version data covers this system only in part. The version of a snap is not read, so nothing is known about firefox."},
		{VersionCheck{State: VersionPartial, NotCheckedN: 1, NotChecked: not("php7.4"), Reasons: []string{"1 installed package(s) could not be compared with the version data"}},
			"1 installed package could not be compared with the version data: php7.4. About php7.4: php7.4 is a program that Debian 12 does not have."},
		{VersionCheck{State: VersionPartial, NotCheckedN: 2, NotChecked: not("php7.4", "python2.7")}, "2 installed packages could not be compared with the version data: php7.4 and python2.7. About php7.4: php7.4 is a program that Debian 12 does not have."},
		{VersionCheck{State: VersionPartial, NotCheckedN: 9, NotChecked: not("a", "b", "c", "d", "e", "f", "g", "h", "i")}, "9 installed packages could not be compared with the version data: a, b, c, d, e and 4 more. About a: a is a program that Debian 12 does not have."},
	} {
		if got := c.v.Text(); got != c.want {
			t.Errorf("%q\nwant %q", got, c.want)
		}
	}
}

func rowResult(v model.Verdict, installed, fixed, digest string) *model.Finding {
	row := &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Fixed: fixed, Status: model.StatusFixed}
	f := &model.Finding{ID: det, Kind: model.FindingRows, Title: "from the feed", Verdict: v, Basis: model.BasisUnconditional, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Tier: model.TierT2,
		Package: "openssh-server", InstalledVersion: installed, FixedVersion: fixed, MatchedRow: row, Origin: &model.RowOrigin{ApprovedBy: "Jane Example", Digest: digest, Row: row}}
	if v == model.VerdictExposed {
		f.Affected = []model.AffectedPackage{{Source: "openssh", Ecosystem: model.EcosystemDeb, Package: "openssh-server", InstalledVersion: installed, FixedVersion: fixed}}
	}
	return f
}

// TestLifeCycleOfVersionData follows one flaw through the scans of a machine.
func TestLifeCycleOfVersionData(t *testing.T) {
	inventory := func(version string) *Inventory {
		return &Inventory{Packages: []InstalledPackage{{Name: "openssh-client", Version: version, Source: "openssh"}, {Name: "openssh-server", Version: version, Source: "openssh"}}}
	}
	current := map[string]Finding{}
	var previous *GoodScan
	at := t0
	scan := func(r DetectionResult, file string, inv *Inventory, inContent ...string) FindingChange {
		t.Helper()
		at = at.Add(24 * time.Hour)
		res := MachineResult{State: TargetCompleted, Files: map[string]string{rowsFile: file}, Inventory: inv, Results: []DetectionResult{r}}
		content := func(id string) (ContentEntry, bool) {
			return ContentEntry{SHA256: oldID, Setting: true}, slices.Contains(inContent, id)
		}
		changes := ApplyScan(machine, current, res, ScanStamp{ScanID: "s", At: at, Compare: vercmp.Compare, Content: content, Previous: previous}, NewID)
		previous = &GoodScan{At: at, Evaluated: res.Evaluated(content), Inventory: inv}
		if len(changes) == 0 {
			return FindingChange{}
		}
		current[det] = changes[0].Finding
		return changes[0]
	}
	feed := func(v model.Verdict, installed, fixed, digest string) DetectionResult {
		return NewDetectionResult(det, rowResult(v, installed, fixed, digest), "", false)
	}
	last := func(c FindingChange) string {
		if len(c.Events) == 0 {
			return "nothing"
		}
		e := c.Events[len(c.Events)-1]
		return strings.TrimSpace(string(e.Kind) + " " + string(e.Cause) + " " + e.Reason)
	}
	step := func(name string, c FindingChange, events string, state FindingState, shown model.Verdict) {
		t.Helper()
		f := current[det]
		if got := last(c); got != events || f.State != state || f.Shown() != shown {
			t.Errorf("%s: %q, %s, %s", name, got, f.State, f.Shown())
		}
	}
	exposed := model.VerdictExposed

	step("first scan", scan(feed(exposed, "1.0", "1.5", "d1"), "monday", inventory("1.0")), "opened machine first_scan", FindingOpen, ExposedByVersion)
	if f := current[det]; f.Origin != OriginFeed || f.ApprovedBy != "Jane Example" || f.DetectionSHA256 != "d1" || StoredFix(f.Fix) != "update|deb|debian|12|openssh" || f.Reviewed {
		t.Errorf("the finding %+v", f)
	}
	if want := (DetectionSet{rowsFile: "monday"}); !reflect.DeepEqual(previous.Evaluated, want) {
		t.Errorf("the set of the scan is %v, want only the file", previous.Evaluated)
	}
	c := scan(feed(exposed, "1.0", "1.5", "d1"), "tuesday", inventory("1.0"))
	step("the file is new and the row is not", c, "nothing", FindingOpen, ExposedByVersion)
	if !c.OnlySeen {
		t.Error("the same answer is written like a change")
	}
	step("another fixed version", scan(feed(exposed, "1.0", "1.6", "d2"), "wednesday", inventory("1.0")), "changed content", FindingOpen, ExposedByVersion)
	step("not looked at", scan(DetectionResult{DetectionID: det, Reason: "openssh could not be compared"}, "wednesday", inventory("1.0")), "nothing", FindingOpen, ExposedByVersion)
	if f := current[det]; !f.NotChecked || f.NotCheckedReason != "openssh could not be compared" {
		t.Errorf("not checked: %+v", f)
	}
	step("without any answer", scan(DetectionResult{DetectionID: "CVE-2000-0001", Reason: "x"}, "wednesday", inventory("1.0")), "nothing", FindingOpen, ExposedByVersion)
	step("updated", scan(feed(model.VerdictNotAffected, "1.6", "1.6", "d2"), "wednesday", inventory("1.6")), "resolved machine fixed_version", FindingResolved, ExposedByVersion)
	step("still fixed", scan(feed(model.VerdictNotAffected, "1.6", "1.6", "d2"), "thursday", inventory("1.6")), "nothing", FindingResolved, ExposedByVersion)
	step("a closed one that was not looked at", scan(DetectionResult{DetectionID: det, Reason: "no data"}, "thursday", inventory("1.6")), "nothing", FindingResolved, ExposedByVersion)
	if current[det].NotChecked {
		t.Error("a closed finding got a mark")
	}
	step("the vendor found out more", scan(feed(exposed, "1.6", "1.7", "d3"), "friday", inventory("1.6")), "reopened content", FindingOpen, ExposedByVersion)

	// Somebody writes a detection for the flaw, and takes it back later.
	own := func(v model.Verdict) DetectionResult {
		f := result(v, model.LevelHigh, "1.6")
		f.Kind = model.FindingDetection
		return NewDetectionResult(det, f, "", false)
	}
	step("from the feed to a detection", scan(own(model.VerdictAffectedNotExposed), "friday", inventory("1.6"), det), "changed content", FindingOpen, model.VerdictAffectedNotExposed)
	if f := current[det]; f.Origin != OriginDetection || f.ApprovedBy != "" || f.DetectionSHA256 != oldID {
		t.Errorf("of a detection: %+v", f)
	}
	step("and exposed", scan(own(exposed), "friday", inventory("1.6"), det), "changed machine", FindingOpen, exposed)
	step("from the detection to the feed", scan(feed(exposed, "1.6", "1.7", "d3"), "friday", inventory("1.6")), "changed content", FindingOpen, ExposedByVersion)
	step("the row is gone", scan(DetectionResult{DetectionID: det, Reason: "no longer named", Gone: true}, "saturday", inventory("1.6")), "retired content no longer named", FindingRetired, ExposedByVersion)
	step("still gone", scan(DetectionResult{DetectionID: det, Reason: "no longer named", Gone: true}, "saturday", inventory("1.6")), "nothing", FindingRetired, ExposedByVersion)
	step("the package was removed", scan(NewDetectionResult(det, &model.Finding{ID: det, Kind: model.FindingRows, Verdict: model.VerdictNotApplicable, Basis: model.BasisVersion}, "", false), "saturday", &Inventory{}),
		"resolved machine package_gone", FindingResolved, ExposedByVersion)
}

// TestCauseOfANewRow: the files of the feeds are new every day. A new finding
// must not look like news of the feed when somebody has installed an old
// package, and the other way round.
func TestCauseOfANewRow(t *testing.T) {
	with := func(kernel string, packages ...string) *Inventory { // "openssh-server 1.0"
		inv := &Inventory{Kernel: kernel}
		for _, p := range packages {
			name, version, _ := strings.Cut(p, " ")
			inv.Packages = append(inv.Packages, InstalledPackage{Name: name, Version: version})
		}
		return inv
	}
	kernel := rowResult(model.VerdictExposed, "6.1", "6.2", "d")
	kernel.Package, kernel.MatchedRow.Package = "linux-image-6.1", "linux"
	server := rowResult(model.VerdictExposed, "1.0", "1.5", "d")
	for _, c := range []struct {
		name        string
		f           *model.Finding
		before      DetectionSet
		file        string
		was, is     *Inventory
		cause       Cause
		firstReason string
	}{
		{"the same file", server, DetectionSet{rowsFile: "a"}, "a", with("", "openssh-server 1.0"), with("", "openssh-server 1.0"), CauseMachine, ""},
		{"a new file, the same package", server, DetectionSet{rowsFile: "a"}, "b", with("", "openssh-server 1.0"), with("", "openssh-server 1.0"), CauseContent, ""},
		{"a new file, another version", server, DetectionSet{rowsFile: "a"}, "b", with("", "openssh-server 1.1"), with("", "openssh-server 1.0"), CauseMachine, ""},
		{"a new file, a new package", server, DetectionSet{rowsFile: "a"}, "b", with(""), with("", "openssh-server 1.0"), CauseMachine, ""},
		{"nobody knows what was installed", server, DetectionSet{rowsFile: "a"}, "b", nil, with("", "openssh-server 1.0"), CauseContent, ""},
		{"no version data before", server, DetectionSet{det: "x"}, "b", with("", "openssh-server 1.0"), with("", "openssh-server 1.0"), CauseContent, ""},
		{"another kernel runs", kernel, DetectionSet{rowsFile: "a"}, "b", with("6.0", "linux-image-6.1 6.1"), with("6.1", "linux-image-6.1 6.1"), CauseMachine, ""},
		{"the same kernel runs", kernel, DetectionSet{rowsFile: "a"}, "b", with("6.1", "linux-image-6.1 6.1"), with("6.1", "linux-image-6.1 6.1"), CauseContent, ""},
	} {
		res := MachineResult{State: TargetCompleted, Files: map[string]string{rowsFile: c.file}, Inventory: c.is, Results: []DetectionResult{NewDetectionResult(det, c.f, "", false)}}
		changes := ApplyScan(machine, map[string]Finding{}, res, ScanStamp{ScanID: "s", At: t1, Previous: &GoodScan{Evaluated: c.before, Inventory: c.was}}, NewID)
		if len(changes) != 1 || changes[0].Events[0].Cause != c.cause || changes[0].Events[0].Reason != "" {
			t.Errorf("%s: %+v", c.name, changes)
		}
	}
}

// TestEndOf: the package that is hardest to fix stands for the finding, or an
// update would promise to close what it does not close.
func TestEndOf(t *testing.T) {
	affected := func(list ...string) *model.Finding { // "openssl 1.0 1.1", "nodejs 18 -", "glibc 2 3 Pro"
		f := &model.Finding{MatchedRow: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12"}}
		for i, x := range list {
			p := strings.Fields(x)
			a := model.AffectedPackage{Source: p[0], Ecosystem: model.EcosystemDeb, Package: "lib" + p[0], InstalledVersion: p[1], FixedVersion: strings.Trim(p[2], "-")}
			if len(p) > 3 {
				a.Subscription = p[3]
			}
			f.Affected = append(f.Affected, a)
			if i == 0 {
				f.MatchedRow.Package, f.MatchedRow.Fixed = a.Source, a.FixedVersion
				f.Package, f.InstalledVersion, f.FixedVersion = a.Package, a.InstalledVersion, a.FixedVersion
			}
		}
		return f
	}
	outside := func(fixed string) *model.Finding { // as rows.MakerFinding writes it
		return &model.Finding{Kind: model.FindingRows, Verdict: model.VerdictExposed, Package: "tomcat", InstalledVersion: "9.0.80", FixedVersion: fixed,
			Affected: []model.AffectedPackage{{Source: "tomcat", Ecosystem: model.EcosystemProgram, Package: "tomcat", InstalledVersion: "9.0.80", FixedVersion: fixed, Place: "/opt/tomcat"}},
			Origin:   &model.RowOrigin{Row: &model.Row{Ecosystem: model.EcosystemProgram, Distro: "maker-tomcat", Release: "all", Package: "tomcat"}}}
	}
	for _, c := range []struct {
		name    string
		f       *model.Finding
		setting bool
		want    string
	}{
		{"an update", affected("openssl 1.0 1.1"), true, "update|deb|debian|12|openssl libopenssl 1.0 1.1"},
		{"for subscribers", affected("openssl 1.0 1.1 Pro"), false, "subscription|deb|debian|12|openssl libopenssl 1.0 1.1"},
		{"no fix", affected("openssl 1.0 -"), false, "no_fix|deb|debian|12|openssl libopenssl 1.0 "},
		{"no fix, and a setting helps", affected("openssl 1.0 -"), true, "setting|deb|debian|12|openssl libopenssl 1.0 "},
		{"two updates", affected("firefox 1 2", "thunderbird 3 4"), false, "update|deb|debian|12|firefox libfirefox 1 2"},
		{"the second has no fix", affected("firefox 1 2", "thunderbird 3 -"), false, "no_fix|deb|debian|12|thunderbird libthunderbird 3 "},
		{"the second needs a subscription", affected("firefox 1 2", "thunderbird 3 4 Pro"), false, "subscription|deb|debian|12|thunderbird libthunderbird 3 4"},
		{"the first has no fix", affected("firefox 1 -", "thunderbird 3 4"), false, "no_fix|deb|debian|12|firefox libfirefox 1 "},
		{"the feed has no answer", &model.Finding{Kind: model.FindingRows, Package: "libx", InstalledVersion: "1", Origin: &model.RowOrigin{Row: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "x"}}}, false, "unknown|deb|debian|12|x libx 1 "},
		{"a program outside of packages", outside("9.0.125"), false, "update|program|maker-tomcat|all|tomcat tomcat 9.0.80 9.0.125"},
		{"a program without a repair", outside(""), false, "no_fix|program|maker-tomcat|all|tomcat tomcat 9.0.80 "},
		{"the release has no support", &model.Finding{Kind: model.FindingPlatform, Origin: &model.RowOrigin{Row: &model.Row{Distro: "debian", Release: "10"}}}, false, "release||debian|10|   "},
		{"installed, and the old one runs", &model.Finding{Kind: model.FindingDetection, Verdict: model.VerdictVersionUnknown, Package: "openssh-client", InstalledVersion: "3", Notes: []string{"openssh-client 3 has the fix on disk, and sshd still runs from a program file of before the update: it has to be restarted"},
			Origin: &model.RowOrigin{Row: &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh", Fixed: "3"}}}, true, "restart|deb|debian|12|openssh openssh-client 3 3"},
	} {
		fix, pkg, installed, fixed := EndOf(c.f, c.setting)
		if got := StoredFix(fix) + " " + pkg + " " + installed + " " + fixed; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestVersionCheckOf(t *testing.T) {
	os := &model.FactsSummary{OS: &model.OSFact{ID: "debian", VersionID: "12"}}
	rows := &model.RowData{Files: []string{rowsFile}, Packages: 80, CVEsWithoutRow: 3}
	open := &model.RowData{Files: []string{rowsFile}, NotChecked: []model.NotChecked{{Package: "a", Reason: "module"}, {Package: "b\x1b[1m", Reason: "x"}}}
	eol := []model.Finding{{ID: model.PlatformEOLID, Kind: model.FindingPlatform, Title: model.PlatformEOLTitle, Notes: []string{"debian 10 has had no security fixes for everybody since 2024-06-30. Flaws found after that day get no fix."}}}
	read := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	bundles := []model.BundleInfo{{Path: rowsFile, FeedTime: read}, {Path: "rows/debian-11.jsonl.gz"}}
	for _, c := range []struct {
		name  string
		tr    *model.TargetReport
		state VersionState
		open  bool
		text  string
	}{
		{"everything", &model.TargetReport{FactsSummary: os, RowData: rows}, VersionFull, false, ""},
		{"a program without support", &model.TargetReport{FactsSummary: os, RowData: rows, Findings: []model.Finding{{ID: model.ProgramEOLID + "-example", Kind: model.FindingPlatform, Title: "Example has had no security fixes since 2020-10-13"}}}, VersionFull, false, ""},
		{"no data", &model.TargetReport{FactsSummary: os, RowData: &model.RowData{}, Incomplete: []string{"there is no row data for debian 12"}}, VersionNone, true, "no version data for Debian 12"},
		{"an old scanner result", &model.TargetReport{FactsSummary: os}, VersionNone, true, "no version data"},
		{"two packages", &model.TargetReport{FactsSummary: os, RowData: open, Incomplete: []string{"2 packages"}}, VersionPartial, true, "2 installed packages could not be compared"},
		{"an old copy of the file", &model.TargetReport{FactsSummary: os, RowData: rows, Incomplete: []string{"the row data is from last week"}}, VersionPartial, true, "only in part"},
		{"no support", &model.TargetReport{FactsSummary: os, RowData: rows, Findings: eol, Incomplete: []string{"later flaws are not in the feeds"}}, VersionFull, true, "Debian 12 has had no free security fixes since 30 June 2024."},
		{"no support and more", &model.TargetReport{FactsSummary: os, RowData: rows, Findings: eol, Incomplete: []string{"x", "later flaws are not in the feeds"}}, VersionPartial, true, "Debian 12 has had no free security fixes since 30 June 2024."},
		{"a web address", &model.TargetReport{Transport: model.TransportHTTP, DetectionsEvaluated: 2}, VersionUnused, false, ""},
		{"a web server without a version", &model.TargetReport{Transport: model.TransportHTTP, Incomplete: []string{"1 of 1"}}, VersionUndecided, true, "shows no version"},
		{"one that answered one of two", &model.TargetReport{Transport: model.TransportHTTP, DetectionsEvaluated: 1, Incomplete: []string{"1 of 2"}}, VersionPartial, true, "not every detection an answer"},
		{"packages not read", &model.TargetReport{FactsSummary: os, Unknown: []model.UnknownFact{{Path: "pkg", Reason: "permission denied"}}, Incomplete: []string{"rows were not checked"}}, VersionUnread, true, "list of installed packages could not be read"},
		{"release not read", &model.TargetReport{FactsSummary: &model.FactsSummary{}, Unknown: []model.UnknownFact{{Path: "os", Reason: "no file"}}, Incomplete: []string{"rows were not checked"}}, VersionUnread, true, "release of the system could not be read"},
		{"a failed scan", &model.TargetReport{Error: "x"}, VersionUnused, false, ""},
	} {
		v := VersionCheckOf(c.tr, bundles)
		if v.State != c.state || v.Open() != c.open || !strings.Contains(v.Text(), c.text) || (v.Text() == "") != (c.text == "") {
			t.Errorf("%s: %+v, %q", c.name, v, v.Text())
		}
	}
	v := VersionCheckOf(&model.TargetReport{FactsSummary: os, RowData: open}, bundles)
	if !v.ReadAt.Equal(read) || v.NotCheckedN != 2 || strings.ContainsRune(v.NotChecked[1].Package, '\x1b') {
		t.Errorf("%+v", v)
	}
	// A machine with something open has never the mark of one without findings.
	if (MachineMark{Checked: true, Uncovered: true}).Kind() == MachineNothing || (ScanTarget{State: TargetCompleted, VersionState: VersionNone}).Mark() == MarkNone || (ScanTarget{State: TargetCompleted, VersionState: VersionPartial}).Mark() == MarkNone {
		t.Error("a machine that was not compared looks clean")
	}
}

// TestContainersAreNoVersionData: a machine with containers was compared in full,
// and is still none without problems.
func TestContainersAreNoVersionData(t *testing.T) {
	gap := func(c *model.Containers) *model.TargetReport {
		return &model.TargetReport{RowData: &model.RowData{Files: []string{rowsFile}, NotChecked: []model.NotChecked{{Package: model.RunningContainers, Reason: c.Reason()}}}, Containers: c, Incomplete: []string{c.Gap()}}
	}
	for name, c := range map[string]*model.Containers{"some": {Count: 2}, "not known": {Unknown: "x\x1b[1m"}} {
		v := VersionCheckOf(gap(c), nil)
		if v.State != VersionFull || v.NotCheckedN != 0 || len(v.Reasons) != 0 || v.Text() != "" {
			t.Errorf("%s: %+v", name, v)
		}
		got := ContainersOf(gap(c))
		if got == nil || got.Count != c.Count || strings.ContainsRune(got.Unknown, '\x1b') {
			t.Errorf("%s: %+v", name, got)
		}
		if (ScanTarget{State: TargetCompleted, VersionState: VersionFull, Containers: got}).Mark() == MarkNone {
			t.Errorf("%s: the machine looks clean", name)
		}
	}
	// A package that was not compared counts as before, next to them.
	tr := gap(&model.Containers{Count: 1})
	tr.RowData.NotChecked, tr.Incomplete = append(tr.RowData.NotChecked, model.NotChecked{Package: "tar", Reason: "x"}), append(tr.Incomplete, "1 installed package(s) could not be compared")
	if v := VersionCheckOf(tr, nil); v.State != VersionPartial || v.NotCheckedN != 1 || v.NotChecked[0].Package != "tar" {
		t.Errorf("%+v", v)
	}
	for name, tr := range map[string]*model.TargetReport{"nothing": nil, "an older engine": {}, "a failed scan": {Error: "x", Containers: &model.Containers{Count: 1}}} {
		if got := ContainersOf(tr); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// To have looked and found none is something else than not to have looked.
	if got := ContainersOf(&model.TargetReport{Containers: &model.Containers{}}); got == nil || got.Open() || got.Text() != "" || got.Engines == nil {
		t.Errorf("none: %+v", got)
	}
}

func TestInstalledFor(t *testing.T) {
	inv := &Inventory{Packages: []InstalledPackage{{Name: "kernel-core", Version: "5", Source: "kernel"}, {Name: "libssl3", Version: "3", Source: "openssl"}, {Name: "nginx", Version: "1"}, {Name: "openssl", Version: "3"}, {Name: "python3-ldap", Version: "3", Source: "python-ldap"}}}
	fix := func(eco model.Ecosystem, name string) Fix { return Fix{Kind: FixUpdate, Ecosystem: eco, Package: name} }
	got := inv.InstalledFor([]Fix{fix("deb", "openssl"), fix("rpm", "python3-ldap"), fix("product", "nginx"), fix("deb", "gone"), {Kind: FixUnknown}})
	want := map[string][]string{"update|deb|||openssl": {"libssl3", "openssl"}, "update|rpm|||python3-ldap": {"python3-ldap"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	big := &Inventory{}
	for i := range MaxInstalled + 1 {
		big.Packages = append(big.Packages, InstalledPackage{Name: "p" + strings.Repeat("a", i), Source: "s"})
	}
	if got := big.InstalledFor([]Fix{fix("deb", "s")}); len(got) != 0 {
		t.Errorf("a command with %d packages", len(got["update|deb|||s"]))
	}
	if got := (*Inventory)(nil).InstalledFor([]Fix{fix("deb", "s")}); len(got) != 0 {
		t.Errorf("without an inventory: %v", got)
	}
}
