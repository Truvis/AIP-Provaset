package scan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect"
	"provaset/internal/content"
	"provaset/internal/device"
	"provaset/internal/model"
	"provaset/internal/rows"
)

const (
	makerHead = `{"kind":"rows","schema_version":"1.3","distro":%q,"release":"all","ecosystem":%q,"package_kind":"binary","scheme":%q%s,"feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use"}` + "\n"
	epmm      = `{"package":"ivanti-epmm","ranges":[{"introduced":"12.5.0.0","fixed":"12.5.0.9","ids":["2099-0001","2099-0002"]}],"repaired":[{"from":"12.5.0.9","ids":["2099-0001"]}],"else_unknown":["2099-0003"],"listed":{"11.2.0.0":["2099-0003"]},` +
		`"unless":[{"patch":"RPM 2026-01","where":"in the list of packages of the appliance","ids":["2099-0002"]}],"undetermined":["2099-0004"]}` + "\n"
)

func makerFile(distro, ecosystem, scheme, name, lines string) string {
	if name != "" {
		name = fmt.Sprintf(`,"name":%q`, name)
	}
	return fmt.Sprintf(makerHead, distro, ecosystem, scheme, name) + lines
}

// asked replaces the ways in with one that answers with the given facts.
func asked(t *testing.T, facts func() (*model.Facts, error)) {
	t.Helper()
	t.Cleanup(device.ReplaceWays([]device.Way{{
		Prefix: "test://", Transport: model.TransportAPI,
		Check: func(target string) error {
			if strings.Contains(target, " ") {
				return errors.New("a blank in the target")
			}
			return nil
		},
		Read: func(context.Context, string, device.Options) (*model.Facts, error) { return facts() },
	}}))
}

func appliance(d model.DeviceFact, version string) func() (*model.Facts, error) {
	return func() (*model.Facts, error) {
		f := &model.Facts{Target: &model.TargetInfo{ID: "box1", Transport: model.TransportAPI}}
		f.SetDevice(d, version)
		if version == "" {
			f.AddUnknown("device.version", "the device did not answer the question for its version")
		}
		return f, nil
	}
}

func scanDevice(t *testing.T, set *content.Set, edit ...func(*Options)) model.TargetReport {
	t.Helper()
	opts := Options{Now: func() time.Time { return time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC) }}
	for _, e := range edit {
		e(&opts)
	}
	rep, err := Run(context.Background(), set, []string{"test://box1"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return checked(t, rep).Targets[0]
}

func TestADevice(t *testing.T) {
	d := model.DeviceFact{Kind: "management", Vendor: "Ivanti", System: "ivanti-epmm", Version: "12.5.0.1", Model: "virtual", Read: model.ReadAPI, Approved: true}
	for _, c := range []struct {
		name       string
		change     func(*model.DeviceFact)
		version    string
		want       string // the flaws 1 to 4
		clean      int
		confidence model.Confidence
		says       string
		unless     int
	}{
		{"with an approved certificate", nil, "12.5.0.1", "1 exposed, 2 exposed, 3 version_unknown, 4 version_unknown", 0, model.ConfidenceVendorAPI, "", 1},
		{"nobody has approved who answers", func(d *model.DeviceFact) { d.Approved = false }, "12.5.0.1", "1 potential, 2 potential, 3 version_unknown, 4 version_unknown", 0, model.ConfidenceRemoteBuild, "", 1},
		{"the patch is there", func(d *model.DeviceFact) { d.Hotfixes = []string{"RPM 2026-01"} }, "12.5.0.1", "1 exposed, 3 version_unknown, 4 version_unknown", 1, model.ConfidenceVendorAPI, "", 0},
		{"there is no patch", func(d *model.DeviceFact) { d.Hotfixes = []string{} }, "12.5.0.1", "1 exposed, 2 exposed, 3 version_unknown, 4 version_unknown", 0, model.ConfidenceVendorAPI, "", 0},
		{"repaired", nil, "12.5.0.9", "3 version_unknown, 4 version_unknown", 2, model.ConfidenceVendorAPI, "", 0},
		{"repaired, says somebody whom nobody has approved", func(d *model.DeviceFact) { d.Approved = false }, "12.5.0.9", "3 version_unknown, 4 version_unknown", 0, model.ConfidenceRemoteBuild, `They are not called "not affected"`, 0},
		{"called out to everybody", func(d *model.DeviceFact) { d.Read = model.ReadAnnounce }, "12.5.0.9", "3 version_unknown, 4 version_unknown", 0, model.ConfidenceRemoteBuild, `They are not called "not affected"`, 0},
		{"no version", nil, "", "", 0, "", "the version of Ivanti ivanti-epmm 12.5.0.1 is not known (the device did not answer", 0},
		{"a version that cannot be read", nil, "12.5", "1 version_unknown, 2 version_unknown, 3 version_unknown, 4 version_unknown", 0, model.ConfidenceVendorAPI, "", 0},
		{"another system", func(d *model.DeviceFact) { d.System = "fortios" }, "7.4.1", "", 0, "", "there is no version data for Ivanti fortios", 0},
	} {
		x := d
		if c.change != nil {
			c.change(&x)
		}
		asked(t, appliance(x, c.version))
		tr := scanDevice(t, &content.Set{Detections: contentSet(t, detection(t, "CVE-2099-0077")).Detections, Rows: makerFiles(t, nil, makerFile("ivanti-epmm", "device", "ivanti", "", epmm))})
		said := strings.Join(tr.Incomplete, "\n")
		if tr.Error != "" || answersOf(tr) != c.want || tr.Counts.NotAffected != c.clean || !strings.Contains(said, c.says) || tr.Counts.NotApplicable != 1 || tr.Transport != model.TransportAPI {
			t.Errorf("%s: %q %q, %+v\n%s", c.name, tr.Error, answersOf(tr), tr.Counts, said)
		}
		unless := 0
		for _, f := range tr.Findings {
			unless += len(f.Unless)
			if f.Confidence != c.confidence || f.Kind != model.FindingRows || !slices.ContainsFunc(f.Evidence, func(v model.FactValue) bool { return v.Path == "device.read" }) {
				t.Errorf("%s: %+v", c.name, f)
			}
			if len(f.Unless) > 0 && !strings.Contains(strings.Join(f.Notes, "\n"), `affected, unless the patch "RPM 2026-01" is in place`) {
				t.Errorf("%s: %q", c.name, f.Notes)
			}
			if f.Verdict != model.VerdictVersionUnknown && f.FixedVersion != "12.5.0.9" {
				t.Errorf("%s: %s should be repaired in %q", c.name, f.ID, f.FixedVersion)
			}
		}
		if unless != c.unless {
			t.Errorf("%s: %d findings with a patch, want %d", c.name, unless, c.unless)
		}
	}
}

func TestADeviceThatGivesNoAnswer(t *testing.T) {
	asked(t, func() (*model.Facts, error) { return nil, errors.New("the login was refused") })
	if tr := scanDevice(t, &content.Set{}); tr.Error != "the login was refused" || len(tr.Findings) != 0 {
		t.Errorf("%+v", tr)
	}
	// A reader that forgets the version fails, and its device does not look clean.
	asked(t, func() (*model.Facts, error) {
		f, _ := appliance(model.DeviceFact{System: "fortios", Read: model.ReadSNMP}, "")()
		f.Unknown = nil
		return f, nil
	})
	if tr := scanDevice(t, &content.Set{}); !strings.Contains(tr.Error, "does not say why") {
		t.Errorf("%q", tr.Error)
	}
	if err := CheckTarget("test://a b"); err == nil || !errors.Is(err, ErrTarget) {
		t.Error(err)
	}
	if err := CheckTarget("nothing://box"); err == nil || !strings.Contains(err.Error(), "test://") {
		t.Error(err)
	}
}

// What gets no security fixes any more has one finding. It names no flaw, and it does not
// say "affected".
func TestWithoutSupport(t *testing.T) {
	idx := &model.Index{
		Platforms: []model.PlatformSupport{{Distro: "netscaler", Release: "13.0", EndOfSupport: "2024-07-15", URL: "https://example.org/eos", Attacked: []string{"2023-3519", "2025-5777"}}},
		Retired: []model.Retired{
			{ID: "d-link-dir-823x", Kind: model.RetiredModel, Name: "D-Link DIR-823X", Matches: []string{"DIR-823X"}, URL: "https://example.org/a", Attacked: []string{"2025-29635"}},
			{ID: "later", Kind: model.RetiredModel, Name: "Box 9", Matches: []string{"Box 9"}, EndOfSupport: "2030-01-01", URL: "https://example.org/b"},
			{ID: "flash-player", Kind: model.RetiredProgram, Name: "Adobe Flash Player", Matches: []string{"flash-player"}, EndOfSupport: "2020-12-31", URL: "https://example.org/c"},
		},
	}
	set := &content.Set{Rows: makerFiles(t, idx, makerFile("netscaler", "device", "netscaler", "", `{"package":"netscaler","undetermined":["2099-0001"]}`+"\n"))}
	for _, c := range []struct {
		device  model.DeviceFact
		version string
		id      string
		title   string
		first   string // the first sentence of the notes says which one it is about
		note    string
	}{
		{model.DeviceFact{System: "dir", Model: "dir-823x", Read: model.ReadAnnounce}, "1.0", model.ModelEOLID, model.ModelEOLTitle, "D-Link DIR-823X gets no security fixes any more", "names it once"},
		{model.DeviceFact{System: "box", Model: "Box 9", Read: model.ReadAPI, Approved: true}, "1.0", "", "", "", ""},
		{model.DeviceFact{System: "box", Model: "DIR-823X rev B", Read: model.ReadAPI, Approved: true}, "1.0", "", "", "", ""}, // another hardware revision is another device
		{model.DeviceFact{Vendor: "Citrix", System: "netscaler", Version: "13.0-92.1", Read: model.ReadSSH, Approved: true}, "13.0-92.1", model.PlatformEOLID, model.PlatformEOLTitle, "Citrix netscaler 13.0-92.1 has had no security fixes for everybody since 2024-07-15", "names it 2 times"},
		{model.DeviceFact{Vendor: "Citrix", System: "netscaler", Version: "13.1-59.19", Read: model.ReadSSH, Approved: true}, "13.1-59.19", "", "", "", ""},
	} {
		asked(t, appliance(c.device, c.version))
		tr := scanDevice(t, set)
		var got *model.Finding
		for i := range tr.Findings {
			if tr.Findings[i].Kind == model.FindingPlatform {
				got = &tr.Findings[i]
			}
		}
		if (got == nil) != (c.id == "") {
			t.Errorf("%+v: %+v", c.device, tr.Findings)
			continue
		}
		if got == nil {
			continue
		}
		text := got.Title + " " + strings.Join(got.Notes, " ")
		if got.ID != c.id || got.Title != c.title || rows.FirstSentence(got) != c.first || !slices.ContainsFunc(tr.Incomplete, func(s string) bool { return strings.HasPrefix(s, c.first+": ") }) || !strings.Contains(text, c.note) || strings.Contains(text, "CVE-") || strings.Contains(text, "affected") {
			t.Errorf("%s: %s", got.ID, text)
		}
		if tr.RowData.CVEsAffected != 0 {
			t.Errorf("%s counts as a found flaw", got.ID)
		}
	}
	// A Linux host with a program that is out of support.
	f := &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}, Parts: []model.Part{{Kind: model.PartProgram, Name: "flash-player", Version: "32.0.0.465", Place: "/opt/flash", Found: "file-name"}}}
	s := newScanner(nil, Options{})
	s.data, s.started = set.Rows, time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	j := newJudged(s)
	j.parts(t.Context(), f)
	if x := j.findings["PROGRAM-EOL-flash-player"]; x == nil || x.Title != "Adobe Flash Player has had no security fixes since 2020-12-31" {
		t.Errorf("%+v", j.findings)
	}
}

// found gives every target the same parts.
func found(t *testing.T, kind model.PartKind, parts []model.Part, unknown ...model.UnknownFact) *[]string {
	t.Helper()
	asked := &[]string{}
	t.Cleanup(collect.ReplacePartReaders([]collect.PartReader{{Kind: kind, Read: func(_ context.Context, _ collect.Transport, facts *model.Facts, want func(string) bool) ([]model.Part, []model.UnknownFact, error) {
		if facts.OS == nil || facts.Pkg == nil {
			t.Error("a reader is asked before the system and its packages are known")
		}
		for _, p := range parts {
			*asked = append(*asked, fmt.Sprintf("%s %v", p.Name, want(p.Name)))
		}
		return parts, unknown, nil
	}}}))
	return asked
}

const confluence = `{"package":"confluence","name":"Confluence","ranges":[{"introduced":"8.0.0","fixed":"8.5.2","ids":["2099-0001","2099-0002"]}]}` + "\n"

func TestProgramsBesideThePackagesOfAHost(t *testing.T) {
	debianRows := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0002"],"2.0-1":["2099-0003"]}}`}}
	host := func() *fakeHost { return hostWith(debian12, [3]string{"demo", "1.0-1", ""}) }
	part := func(version, place string) model.Part {
		return model.Part{Kind: model.PartProgram, Name: "confluence", Version: version, Place: place, Found: "configuration"}
	}
	set := func() *content.Set {
		s := withRows(t, contentSet(t), nil, debianRows)
		s.Rows = both(t, debianRows, makerFile("maker-x", "program", "early2", "", confluence))
		return s
	}
	for _, c := range []struct {
		name    string
		parts   []model.Part
		unknown []model.UnknownFact
		want    string
		clean   int
		places  int
		says    string
	}{
		{"nothing beside the packages", nil, nil, "3 exposed", 1, 0, ""},
		// The package has the repair of flaw 2, and the program does not.
		{"an old program", []model.Part{part("8.5.1", "/opt/a")}, nil, "1 exposed, 2 exposed, 3 exposed", 0, 1, ""},
		{"a repaired one", []model.Part{part("8.5.2", "/opt/a")}, nil, "3 exposed", 2, 0, ""},
		{"two side by side, and one is repaired", []model.Part{part("8.5.2", "/opt/a"), part("8.5.1", "/opt/b")}, nil, "1 exposed, 2 exposed, 3 exposed", 0, 1, ""},
		{"two side by side, and both are old", []model.Part{part("8.4.0", "/opt/a"), part("8.5.1", "/opt/b")}, nil, "1 exposed, 2 exposed, 3 exposed", 0, 2, ""},
		{"files of a package", []model.Part{{Kind: model.PartProgram, Name: "confluence", Version: "8.5.1", Package: "confluence", Found: "manifest"}}, nil, "3 exposed", 1, 0, ""},
		{"a version that could not be read", []model.Part{{Kind: model.PartProgram, Name: "confluence", Why: "the file is empty", Place: "/opt/a", Found: "version-file"}}, nil, "3 exposed", 1, 0, "the version of confluence in /opt/a is not known: the file is empty"},
		{"a directory that the account may not enter", nil, []model.UnknownFact{{Path: model.UnknownParts(model.PartProgram, "confluence"), Reason: "/opt/a: permission denied"}}, "3 exposed", 1, 0, "nobody could look for confluence: /opt/a: permission denied"},
		// The second installation is not known, and the report says so whatever it knows about the first one.
		{"a repaired one beside one whose version cannot be read", []model.Part{part("8.5.2", "/opt/a"), {Kind: model.PartProgram, Name: "confluence", Why: "the file is empty", Place: "/opt/b", Found: "version-file"}}, nil,
			"3 exposed", 1, 0, "confluence in /opt/a: by its version it has the repairs of 2 CVEs. They are not called \"not affected\": the version of confluence in /opt/b is not known: the file is empty"},
		{"an old one, and a directory that the account may not enter", []model.Part{part("8.5.1", "/opt/a")}, []model.UnknownFact{{Path: model.UnknownParts(model.PartProgram, "confluence"), Reason: "/opt/b: permission denied"}},
			"1 exposed, 2 exposed, 3 exposed", 0, 1, "nobody could look for confluence: /opt/b: permission denied"},
		{"a repaired one, and a directory that the account may not enter", []model.Part{part("8.5.2", "/opt/a")}, []model.UnknownFact{{Path: model.UnknownParts(model.PartProgram, "confluence"), Reason: "/opt/b: permission denied"}},
			"3 exposed", 1, 0, "confluence in /opt/a: by its version it has the repairs of 2 CVEs. They are not called \"not affected\": /opt/b: permission denied"},
	} {
		found(t, model.PartProgram, c.parts, c.unknown...)
		rep := run(t, set(), &lab{hosts: map[string]*fakeHost{"ssh://scan@host": host()}}, []string{"ssh://scan@host"})
		tr := checked(t, rep).Targets[0]
		if answersOf(tr) != c.want || tr.Counts.NotAffected != c.clean || tr.Counts.Total() != len(tr.Findings)+tr.Counts.NotAffected || !strings.Contains(strings.Join(tr.Incomplete, "\n"), c.says) {
			t.Errorf("%s: %s, counts %+v\n%q", c.name, answersOf(tr), tr.Counts, tr.Incomplete)
		}
		for _, f := range tr.Findings {
			places := 0
			for _, a := range f.Affected {
				if a.Place != "" {
					places++
				}
			}
			if f.ID == "CVE-2099-0001" && places != c.places {
				t.Errorf("%s: %+v", c.name, f.Affected)
			}
		}
		if (c.says != "") != (len(tr.RowData.NotChecked) > 0) {
			t.Errorf("%s: %+v", c.name, tr.RowData.NotChecked)
		}
	}
}

// Two files made from the CVE List can name one program, and each of them leaves out the
// flaws that the program has on the other system.
func TestAProgramOfTwoSystems(t *testing.T) {
	chrome := func(ids string) string {
		return `{"package":"google-chrome","name":"Google Chrome","ranges":[{"introduced":"0","fixed":"134.0.6998.177","ids":[` + ids + `]}],"repaired":[{"from":"134.0.6998.177","ids":[` + ids + `]}]}` + "\n"
	}
	files := []string{
		makerFile("programs", "program", "dotted", "", chrome(`"2099-0001","2099-0002"`)),
		makerFile("windows-programs", "program", "dotted", "", chrome(`"2099-0001","2099-0003"`)),
		makerFile("maker-x", "program", "dotted", "", `{"package":"google-chrome","ranges":[{"introduced":"0","fixed":"135.0.0.0","ids":["2099-0004"]}]}`+"\n"),
	}
	part := model.Part{Kind: model.PartProgram, Name: "google-chrome", Version: "134.0.6998.100", Place: "the package google-chrome-stable", Found: "metadata"}
	found(t, model.PartProgram, []model.Part{part})
	set := contentSet(t)
	set.Rows = both(t, map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0009"]}}`}}, files...)
	tr := run(t, set, &lab{hosts: map[string]*fakeHost{"ssh://scan@host": hostWith(debian12, [3]string{"demo", "1.0-1", ""})}}, []string{"ssh://scan@host"}).Targets[0]
	if got := answersOf(tr); got != "1 exposed, 2 exposed, 4 exposed" || !slices.Contains(tr.RowData.Files, "rows/programs-all.jsonl.gz") || slices.Contains(tr.RowData.Files, "rows/windows-programs-all.jsonl.gz") {
		t.Errorf("on Linux: %s, %v", got, tr.RowData.Files)
	}
	for _, c := range []struct {
		kind model.PartKind
		want []string
	}{{model.PartProgram, []string{"programs", "maker-x"}}, {model.PartWindowsProgram, []string{"windows-programs", "maker-x"}}} {
		var got []string
		for _, m := range set.Rows.About(c.kind, "google-chrome") {
			got = append(got, m.Entry.Distro)
		}
		slices.Sort(got)
		slices.Sort(c.want)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.kind, got)
		}
	}
	// Rows about the other system alone are no reason to look for programs.
	for kind, want := range map[model.PartKind]bool{model.PartProgram: false, model.PartWindowsProgram: true} {
		if got := makerFiles(t, nil, files[1]).HasParts(kind); got != want {
			t.Errorf("%s: %v", kind, got)
		}
	}
}

// One file holds many programs. That it names a flaw without a repair in one of them says
// nothing about the others, and the report says so.
func TestAFileIsSilentAboutSomeOfItsPrograms(t *testing.T) {
	lines := `{"package":"jenkins","ranges":[{"introduced":"0","fixed":"2.442","ids":["2099-0001"]}]}` + "\n" + `{"package":"teamcity","ranges":[{"introduced":"0","ids":["2099-0002"]}]}` + "\n"
	found(t, model.PartProgram, []model.Part{{Kind: model.PartProgram, Name: "jenkins", Version: "2.440", Found: "manifest"}, {Kind: model.PartProgram, Name: "teamcity", Version: "2023.11.3", Found: "manifest"}})
	set := contentSet(t)
	set.Rows = both(t, map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0009"]}`}}, makerFile("programs", "program", "early2", "", lines))
	tr := scanOne(t, set, hostWith(debian12, [3]string{"demo", "1.0-1", ""}))
	if want := []string{rows.NoOpenText("jenkins")}; !slices.Equal(tr.Incomplete, want) {
		t.Errorf("%q", tr.Incomplete)
	}
}

// A reader is asked only about kinds and names that the content speaks about.
func TestReadersAreAskedForWhatRowsSpeakAbout(t *testing.T) {
	list := found(t, model.PartMaven, []model.Part{{Kind: model.PartMaven, Name: "a:b", Version: "1.0", Found: "manifest"}, {Kind: model.PartMaven, Name: "c:d", Version: "1.0", Found: "manifest"}})
	rows := map[string][]string{"debian 12": {`{"package":"demo","unfixed":["2099-0009"]}`}}
	for name, c := range map[string]struct {
		file  string
		asked string
	}{
		"rows about programs only": {makerFile("maker-x", "program", "early2", "", confluence), ""},
		"rows about jars":          {makerFile("maven", "lib", "early2", "", `{"package":"a:b","ranges":[{"introduced":"0","fixed":"2.0","ids":["2099-0001"]}]}`+"\n"), "a:b true, c:d false"},
	} {
		*list = nil
		set := contentSet(t)
		set.Rows = both(t, rows, c.file)
		tr := run(t, set, &lab{hosts: map[string]*fakeHost{"ssh://scan@host": hostWith(debian12, [3]string{"demo", "1.0-1", ""})}}, []string{"ssh://scan@host"}).Targets[0]
		if got := strings.Join(*list, ", "); got != c.asked {
			t.Errorf("%s: asked for %q", name, got)
		}
		if c.asked == "" {
			continue
		}
		f := tr.Findings[0]
		if f.Verdict != model.VerdictPotential || f.Confidence != model.ConfidenceLibraryOnDisk {
			t.Errorf("a library that nobody is known to use: %s, %s", f.Verdict, f.Confidence)
		}
	}
	found(t, model.PartMaven, []model.Part{{Kind: model.PartMaven, Name: "a:b", Version: "1.0", Found: "manifest", Open: model.Bool(true)}})
	set := contentSet(t)
	set.Rows = both(t, rows, makerFile("maven", "lib", "early2", "", `{"package":"a:b","ranges":[{"introduced":"0","fixed":"2.0","ids":["2099-0001"]}]}`+"\n"))
	if f := scanOne(t, set, hostWith(debian12, [3]string{"demo", "1.0-1", ""})).Findings[0]; f.Verdict != model.VerdictExposed {
		t.Errorf("a library that a process has open: %s", f.Verdict)
	}
}

// What the index takes back is taken back here too.
func TestRowsOfMakersThatAreTakenBack(t *testing.T) {
	asked(t, appliance(model.DeviceFact{Vendor: "Ivanti", System: "ivanti-epmm", Version: "12.5.0.1", Read: model.ReadAPI, Approved: true}, "12.5.0.1"))
	idx := &model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2099-0001", Reason: "rejected"}}, RevokedRows: []model.RevokedRow{{ID: "CVE-2099-0002", Distro: "ivanti-epmm", Release: "all", Package: "ivanti-epmm"}, {ID: "CVE-2099-0003", Distro: "other", Release: "all", Package: "ivanti-epmm"}}}
	tr := scanDevice(t, &content.Set{Rows: makerFiles(t, idx, makerFile("ivanti-epmm", "device", "ivanti", "", epmm))})
	if got := answersOf(tr); got != "3 version_unknown, 4 version_unknown" {
		t.Error(got)
	}
}

// Somebody who follows findings hears what became of each one.
func TestWhatBecameOfAnEarlierFindingOfADevice(t *testing.T) {
	set := &content.Set{Rows: makerFiles(t, nil, makerFile("ivanti-epmm", "device", "ivanti", "", epmm))}
	earlier := func(string) []Earlier {
		return []Earlier{{ID: "CVE-2099-0001", Distro: "ivanti-epmm", Release: "all", Feed: true}, {ID: "CVE-2099-0004", Distro: "ivanti-epmm", Release: "all", Feed: true}, {ID: "CVE-2099-0055", Distro: "ivanti-epmm", Release: "all", Feed: true}}
	}
	for version, want := range map[string]string{
		"12.5.0.9": "CVE-2099-0001 not_affected, CVE-2099-0003 version_unknown, CVE-2099-0004 version_unknown, CVE-2099-0055 gone",
		"12.5.0.1": "CVE-2099-0001 exposed, CVE-2099-0002 exposed, CVE-2099-0003 version_unknown, CVE-2099-0004 version_unknown, CVE-2099-0055 gone",
		"":         "CVE-2099-0001 ?, CVE-2099-0004 ?, CVE-2099-0055 ?",
	} {
		asked(t, appliance(model.DeviceFact{System: "ivanti-epmm", Read: model.ReadAPI, Approved: true}, version))
		var got []string
		scanDevice(t, set, func(o *Options) {
			o.Earlier = earlier
			o.OnResult = func(_ string, r Result) { got = append(got, became(r)) }
		})
		slices.Sort(got)
		if strings.Join(got, ", ") != want {
			t.Errorf("%q: %v", version, got)
		}
	}
}

// The same for a program beside the packages of a host, and for what is without support.
// A finding ends when somebody looked and it is not there, and never because nobody looked.
func TestWhatBecameOfAnEarlierFindingOfAProgram(t *testing.T) {
	debianRows := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0001"]}}`}}
	earlier := []Earlier{{ID: "CVE-2099-0001", Distro: "maker-x", Release: "all", Packages: []string{"confluence"}, Feed: true}, {ID: "PROGRAM-EOL-flash-player", Distro: "flash-player", Release: "all"}}
	idx := &model.Index{Retired: []model.Retired{{ID: "flash-player", Kind: model.RetiredProgram, Name: "Flash Player", Matches: []string{"flash-player"}, URL: "https://example.org/c"}}}
	part := func(name, version string) model.Part {
		return model.Part{Kind: model.PartProgram, Name: name, Version: version, Place: "/opt/" + name, Found: "manifest"}
	}
	for _, c := range []struct {
		name    string
		parts   []model.Part
		unknown []model.UnknownFact
		reader  bool
		want    string
	}{
		// The package of the same flaw is repaired in all of these. That says nothing about the program.
		{"nobody looks for programs any more", nil, nil, false, "CVE-2099-0001 ?, PROGRAM-EOL-flash-player ?"},
		{"both are gone", nil, nil, true, "CVE-2099-0001 gone, PROGRAM-EOL-flash-player gone"},
		{"both are there", []model.Part{part("confluence", "8.5.1"), part("flash-player", "32")}, nil, true, "CVE-2099-0001 exposed, CVE-2099-0002 exposed, PROGRAM-EOL-flash-player exposed"},
		{"repaired", []model.Part{part("confluence", "8.5.2")}, nil, true, "CVE-2099-0001 not_affected, PROGRAM-EOL-flash-player gone"},
		{"one place is not readable", []model.Part{part("confluence", "8.5.2")}, []model.UnknownFact{{Path: model.UnknownParts(model.PartProgram, "confluence"), Reason: "/srv: permission denied"}}, true, "CVE-2099-0001 ?, PROGRAM-EOL-flash-player ?"},
		{"nothing could be read", nil, []model.UnknownFact{{Path: model.UnknownParts(model.PartProgram, ""), Reason: "no process list"}}, true, "CVE-2099-0001 ?, PROGRAM-EOL-flash-player ?"},
		{"the version is not known", []model.Part{{Kind: model.PartProgram, Name: "confluence", Why: "empty file", Found: "manifest"}}, nil, true, "CVE-2099-0001 ?, PROGRAM-EOL-flash-player ?"},
	} {
		undo := collect.ReplacePartReaders(nil)
		if c.reader {
			found(t, model.PartProgram, c.parts, c.unknown...)
		}
		set := contentSet(t)
		set.Rows = rows.New(append(packageFiles(t, debianRows), makerLoaded(t, makerFile("maker-x", "program", "early2", "", confluence))...), idx)
		var got []string
		scanOne(t, set, hostWith(debian12, [3]string{"demo", "1.0-1", ""}), func(o *Options) {
			o.Earlier = func(string) []Earlier { return earlier }
			o.OnResult = func(_ string, r Result) { got = append(got, became(r)) }
		})
		slices.Sort(got)
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
		undo()
	}
}

func became(r Result) string {
	switch {
	case r.Finding != nil:
		return r.DetectionID + " " + string(r.Finding.Verdict)
	case r.Gone:
		return r.DetectionID + " gone"
	}
	return r.DetectionID + " ?"
}

// A detection clears the package, and a program beside it has the flaw: the finding stays.
func TestADetectionDoesNotClearAProgram(t *testing.T) {
	found(t, model.PartProgram, []model.Part{{Kind: model.PartProgram, Name: "confluence", Version: "8.5.1", Place: "/opt/a", Found: "manifest"}})
	debianRows := map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0001"]}}`}}
	set := contentSet(t, detection(t, "CVE-2099-0001", withKV("/etc/demo.conf", "space")))
	set.Rows = both(t, debianRows, makerFile("maker-x", "program", "early2", "", confluence))
	var got []string
	tr := scanOne(t, set, hostWith(debian12, [3]string{"demo", "2.0-1", ""}), func(o *Options) {
		o.OnResult = func(_ string, r Result) { got = append(got, became(r)) }
	})
	if !slices.Contains(got, "CVE-2099-0001 exposed") || tr.Counts.Exposed != 2 || tr.Counts.Total() != 2 {
		t.Errorf("%v, %+v", got, tr.Counts)
	}
}

func TestWhatBecameOfTheEndOfSupport(t *testing.T) {
	idx := &model.Index{
		Platforms: []model.PlatformSupport{{Distro: "netscaler", Release: "13.0", EndOfSupport: "2024-07-15", URL: "https://example.org/eos"}, {Distro: "netscaler", Release: "14.1", EndOfSupport: "2030-01-01", URL: "https://example.org/eos"}},
		Retired:   []model.Retired{{ID: "box-9", Kind: model.RetiredModel, Name: "Box 9", Matches: []string{"Box 9"}, URL: "https://example.org/b"}},
	}
	set := &content.Set{Rows: makerFiles(t, idx, makerFile("netscaler", "device", "netscaler", "", `{"package":"netscaler","undetermined":["2099-0001"]}`+"\n"))}
	earlier := []Earlier{{ID: model.PlatformEOLID, Distro: "netscaler", Release: "13.0"}, {ID: model.ModelEOLID, Distro: "box-9", Release: "all"}}
	for _, c := range []struct{ version, model, want string }{
		{"13.0-92.1", "Box 9", "CVE-2099-0001 version_unknown, MODEL-EOL exposed, PLATFORM-EOL exposed"},
		{"14.1-73.64", "Box 10", "CVE-2099-0001 version_unknown, MODEL-EOL not_affected, PLATFORM-EOL not_affected"},
		{"", "", "MODEL-EOL ?, PLATFORM-EOL ?"},
	} {
		asked(t, appliance(model.DeviceFact{System: "netscaler", Model: c.model, Read: model.ReadSSH, Approved: true}, c.version))
		var got []string
		scanDevice(t, set, func(o *Options) {
			o.Earlier = func(string) []Earlier { return earlier }
			o.OnResult = func(_ string, r Result) { got = append(got, became(r)) }
		})
		slices.Sort(got)
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%q: %v", c.version, got)
		}
	}
	// The release stands before a dot, a letter, a bracket or a blank, whatever the maker.
	for version, want := range map[string]string{
		"13.0-92.1": "13.0", "10.2.4-h16": "10.2", "21.4R3-S5.4": "21.4", "R80.40 Take 94": "R80.40", "R81 Take 44": "R81", "9.12(4)52": "9.12", "2.7 Patch 4": "2.7", "6.7.0-19832247": "6.7",
		"9.1R18.9": "9.1", "7.2-69057": "7.2", "6.49.21": "6.49", "15.2(7)E0a": "15.2",
	} {
		if got := releaseOfDevice(version); !model.ReleaseMatches(want, got) || model.ReleaseMatches(strings.TrimSuffix(want, want[len(want)-1:]), got) {
			t.Errorf("%s is %s, and not of %s", version, got, want)
		}
	}
	if got := releaseOfDevice("12.1-55.330 FIPS"); model.ReleaseMatches("12.1", got) {
		t.Errorf("%s has ended", got)
	}
	// Without an approved identity nothing ends as "not affected".
	for _, c := range []struct{ read, want string }{
		{model.ReadAPI, "CVE-2099-0001 version_unknown, MODEL-EOL ?, PLATFORM-EOL ?"},
		{model.ReadAnnounce, "CVE-2099-0001 version_unknown, MODEL-EOL gone, PLATFORM-EOL ?"},
	} {
		asked(t, appliance(model.DeviceFact{System: "netscaler", Model: "Box 10", Read: c.read}, "14.1-73.64"))
		var got []string
		scanDevice(t, set, func(o *Options) {
			o.Earlier = func(string) []Earlier { return earlier }
			o.OnResult = func(_ string, r Result) { got = append(got, became(r)) }
		})
		slices.Sort(got)
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %v", c.read, got)
		}
	}
	// The end of support by an identity that nobody has approved is a guess.
	asked(t, appliance(model.DeviceFact{System: "netscaler", Read: model.ReadSNMP}, "13.0-92.1"))
	for _, f := range scanDevice(t, set).Findings {
		if f.ID == model.PlatformEOLID && f.Verdict != model.VerdictPotential {
			t.Errorf("%+v", f)
		}
	}
}

func TestEveryKindHasWords(t *testing.T) {
	for _, kind := range model.PartKinds() {
		if kindWords[kind] == "" {
			t.Errorf("%s has no words for a report", kind)
		}
	}
}

// Many makers repair their newest branch only. The update leads there, and a note says that
// the installed branch gets none.
func TestTheUpdateLeadsToANewerBranch(t *testing.T) {
	lines := `{"package":"teamcity","ranges":[{"introduced":"0","fixed":"2024.03","ids":["2099-0001"]},{"introduced":"0","ids":["2099-0002"]}],"repaired":[{"from":"2024.03","ids":["2099-0001"]}]}` + "\n"
	found(t, model.PartProgram, []model.Part{{Kind: model.PartProgram, Name: "teamcity", Version: "2023.11.3", Found: "manifest"}})
	set := contentSet(t)
	set.Rows = both(t, map[string][]string{"debian 12": {`{"package":"demo","fixed":{"0.5-1":["2099-0009"]}}`}}, makerFile("programs", "program", "early2", "", lines))
	tr := scanOne(t, set, hostWith(debian12, [3]string{"demo", "1.0-1", ""}))
	if len(tr.Findings) != 2 {
		t.Fatalf("%+v", tr.Findings)
	}
	newer, none := tr.Findings[0], tr.Findings[1]
	if newer.FixedVersion != "2024.03" || newer.Affected[0].FixedVersion != "2024.03" || !strings.Contains(strings.Join(newer.Notes, "\n"), "no repaired version is named for this branch of teamcity. The first one of a newer branch is 2024.03") {
		t.Errorf("%q %q", newer.FixedVersion, newer.Notes)
	}
	if none.FixedVersion != "" || !strings.Contains(strings.Join(none.Notes, "\n"), "no source names a repaired version") {
		t.Errorf("%q %q", none.FixedVersion, none.Notes)
	}
}
