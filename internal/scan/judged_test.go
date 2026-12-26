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
)

const (
	makerHead = `{"kind":"rows","schema_version":"1.2","distro":%q,"release":"all","ecosystem":%q,"package_kind":"binary","scheme":%q%s,"feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use"}` + "\n"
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
		{"no version", nil, "", "", 0, "", "the version of Ivanti ivanti-epmm 12.5.0.1 is not known (the device did not answer", 0},
		{"a version that cannot be read", nil, "12.5", "1 version_unknown, 2 version_unknown, 3 version_unknown, 4 version_unknown", 0, model.ConfidenceVendorAPI, "", 0},
		{"another system", func(d *model.DeviceFact) { d.System = "fortios" }, "7.4.1", "", 0, "", "there is no row data for Ivanti fortios", 0},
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
		note    string
	}{
		{model.DeviceFact{System: "dir", Model: "dir-823x", Read: model.ReadAnnounce}, "1.0", model.ModelEOLID, "D-Link DIR-823X gets no security fixes any more", "names it once"},
		{model.DeviceFact{System: "box", Model: "Box 9", Read: model.ReadAPI, Approved: true}, "1.0", "", "", ""},
		{model.DeviceFact{System: "box", Model: "DIR-823X rev B", Read: model.ReadAPI, Approved: true}, "1.0", "", "", ""}, // another hardware revision is another device
		{model.DeviceFact{Vendor: "Citrix", System: "netscaler", Version: "13.0-92.1", Read: model.ReadSSH, Approved: true}, "13.0-92.1", model.PlatformEOLID, "Citrix netscaler 13.0-92.1 has had no security fixes since 2024-07-15", "names it 2 times"},
		{model.DeviceFact{Vendor: "Citrix", System: "netscaler", Version: "13.1-59.19", Read: model.ReadSSH, Approved: true}, "13.1-59.19", "", "", ""},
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
		if got.ID != c.id || got.Title != c.title || !strings.Contains(text, c.note) || strings.Contains(text, "CVE-") || strings.Contains(text, "affected") {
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
	j.parts(f)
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
			o.OnResult = func(_ string, r Result) {
				switch {
				case r.Finding != nil:
					got = append(got, r.DetectionID+" "+string(r.Finding.Verdict))
				case r.Gone:
					got = append(got, r.DetectionID+" gone")
				default:
					got = append(got, r.DetectionID+" ?")
				}
			}
		})
		slices.Sort(got)
		if strings.Join(got, ", ") != want {
			t.Errorf("%q: %v", version, got)
		}
	}
}
