package rows

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// A finding of an earlier scan is closed only when somebody looked.
func TestAbout(t *testing.T) {
	const id = "CVE-2099-0001"
	kernel := model.PkgFact{Version: "6.1.76-1", Source: "linux-signed-amd64", SourceVersion: "6.1.76+1"}
	file := func(t *testing.T, lines ...string) *Data { return data(nil, parseRows(t, "debian", "12", lines...)) }
	line := `{"package":"openssl","fixed":{"3.0-2":["2099-0001"]}}`
	other := `{"package":"vim","fixed":{"9-2":["2099-0001"]}}`
	pkgs := func(list ...any) map[string]model.PkgFact {
		out := map[string]model.PkgFact{}
		for i := 0; i < len(list); i += 2 {
			out[list[i].(string)] = list[i+1].(model.PkgFact)
		}
		return out
	}
	back := &model.Index{RevokedRows: []model.RevokedRow{{ID: id, Distro: "debian", Release: "12", Package: "openssl"}}}
	ssl := func(v string) model.PkgFact { return pkg(v, "openssl", "") }
	for _, c := range []struct {
		name  string
		data  func(t *testing.T) *Data
		idx   *model.Index
		facts *model.Facts
		about []string
		want  string // the verdict, "withdrawn" or a part of the reason
	}{
		{"the fix is installed", func(t *testing.T) *Data { return file(t, line) }, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-2"))), []string{"libssl3", "openssl"}, "not_affected"},
		{"still affected, and another result was used", func(t *testing.T) *Data { return file(t, line) }, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3", "openssl"}, "another result was used"},
		{"the package is gone", func(t *testing.T) *Data { return file(t, line) }, nil, hostFacts("debian", "12", pkgs("vim", pkg("9-1", "vim", ""))), []string{"libssl3", "openssl"}, "not_applicable"},
		{"the package is there and only a row for another one is left", func(t *testing.T) *Data { return file(t, other) }, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3", "openssl"}, "says nothing about this CVE"},
		{"the package cannot be compared, another one has the fix", func(t *testing.T) *Data { return file(t, line, other) }, nil,
			hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-2~bpo12+1"), "vim", pkg("9-2", "vim", ""))), []string{"libssl3", "openssl"}, "comes from backports"},
		{"another package with the flaw cannot be compared", func(t *testing.T) *Data { return file(t, line, other) }, nil,
			hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-2"), "vim", pkg("9-2~bpo12+1", "vim", ""))), []string{"libssl3", "openssl"}, "comes from backports"},
		{"the feed does not name the CVE any more", func(t *testing.T) *Data { return file(t, `{"package":"openssl","fixed":{"3.0-2":["2099-0009"]}}`) }, nil,
			hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3", "openssl"}, "withdrawn"},
		{"only another release has it now", func(t *testing.T) *Data {
			return data(nil, parseRows(t, "debian", "12", `{"package":"vim","unfixed":["2099-0009"]}`), parseRows(t, "debian", "13", line))
		}, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3", "openssl"}, "says nothing about this CVE"},
		{"the feed was not read in full", func(t *testing.T) *Data {
			f := parseRows(t, "debian", "12", other)
			f.Entry.Complete = boolean(false)
			return data(nil, f)
		}, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3", "openssl"}, "not read in full"},
		{"the index takes the row back", func(t *testing.T) *Data {
			return data(back, parseRows(t, "debian", "12", line), parseRows(t, "debian", "13", line))
		},
			back, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3"}, "withdrawn"},
		{"a release without data", func(t *testing.T) *Data { return file(t, line) }, nil, hostFacts("debian", "13", pkgs("libssl3", ssl("3.0-1"))), []string{"libssl3"}, "no row data for debian 13"},
		{"the packages could not be read", func(t *testing.T) *Data { return file(t, line) }, nil, &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "12"}}, []string{"libssl3"}, "list of installed packages is unknown"},
		{"the file is damaged", func(t *testing.T) *Data {
			return New([]Loaded{{Entry: rowsEntry("debian", "12", 1), Status: model.BundleMissing, Reason: "sha256 mismatch"}}, nil)
		}, nil, hostFacts("debian", "12", pkgs("libssl3", ssl("3.0-2"))), []string{"libssl3"}, "not usable"},
		{"the kernel is gone and its headers are left", func(t *testing.T) *Data { return file(t, `{"package":"linux","fixed":{"6.1.80-1":["2099-0001"]}}`) }, nil,
			hostFacts("debian", "12", pkgs("linux-libc-dev", pkg("6.1.76-1", "linux", ""))), []string{"linux-image-6.1.0-18-amd64", "linux"}, "not_applicable"},
		{"a kernel of somebody else runs", func(t *testing.T) *Data { return file(t, `{"package":"linux","fixed":{"6.1.70-1":["2099-0001"]}}`) }, nil,
			func() *model.Facts {
				f := hostFacts("debian", "12", pkgs("linux-image-6.1.0-18-amd64", kernel))
				f.Kernel = &model.KernelFact{Release: "6.9.1-custom"}
				return f
			}(), []string{"linux-image-6.1.0-18-amd64", "linux"}, "running kernel was not compared"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := c.data(t)
			got := d.Ask(d.Host(c.facts), c.facts, c.idx).About(id, c.about...)
			is := got.Reason
			switch {
			case got.Finding != nil && got.Reason == "" && !got.Withdrawn:
				is = string(got.Finding.Verdict)
			case got.Withdrawn && got.Reason == "":
				is = "withdrawn"
			}
			if is == "" || !strings.Contains(is, c.want) {
				t.Errorf("got %+v, want %q", got, c.want)
			}
		})
	}
	if (*Data)(nil).Ask(nil, nil, nil) != nil {
		t.Error("an answer without data")
	}
}

func TestAboutNamesTheRow(t *testing.T) {
	d := data(nil, parseRows(t, "debian", "12", `{"package":"openssl","fixed":{"3.0-2":["2099-0001"]},"not_affected":["2099-0002"]}`))
	facts := hostFacts("debian", "12", map[string]model.PkgFact{"libssl3": pkg("3.0-2+b1", "openssl", "3.0-2"), "openssl": pkg("3.0-2+b1", "openssl", "3.0-2")})
	a := d.Ask(d.Host(facts), facts, nil)
	f := a.About("CVE-2099-0001", "openssl", "openssl").Finding
	if f == nil || f.Package != "openssl" || f.InstalledVersion != "3.0-2" || f.MatchedRow == nil || f.MatchedRow.Fixed != "3.0-2" || f.MatchedRow.Status != model.StatusFixed {
		t.Errorf("%+v", f)
	}
	if f := a.About("CVE-2099-0002", "libssl3").Finding; f == nil || f.MatchedRow == nil || f.MatchedRow.Status != model.StatusNotAffected {
		t.Errorf("%+v", f)
	}
	if files := a.Files(); len(files) != 1 || files["rows/debian-12.jsonl.gz"] != d.tables[0].File.Entry.SHA256 {
		t.Errorf("files %v", files)
	}
}

func TestAboutTheEndOfSupport(t *testing.T) {
	d := data(&model.Index{Platforms: []model.PlatformSupport{{Distro: "debian", Release: "12", EndOfSupport: "2028-06-30"}}}, parseRows(t, "debian", "12", `{"package":"vim","unfixed":["2099-0009"]}`))
	ask := func(facts *model.Facts) About { return d.Ask(d.Host(facts), facts, nil).About(model.PlatformEOLID) }
	if got := ask(hostFacts("debian", "12", nil)); got.Finding == nil || got.Finding.Verdict != model.VerdictNotAffected {
		t.Errorf("a supported release: %+v", got)
	}
	if got := ask(hostFacts("debian", "11", nil)); got.Finding != nil || got.Withdrawn || got.Reason == "" {
		t.Errorf("a release that the table does not have: %+v", got)
	}
	if got := ask(&model.Facts{}); got.Finding != nil || got.Reason == "" {
		t.Errorf("an unknown system: %+v", got)
	}
}

func TestWhoApprovedAndWhatChanged(t *testing.T) {
	f := &model.Finding{Review: "feed data, batch review by Jane Example"}
	if ApprovedBy(f) != "Jane Example" {
		t.Error(ApprovedBy(f))
	}
	f.Review += "; feed data, no one approved the batch"
	if ApprovedBy(f) != "" || ApprovedBy(&model.Finding{Review: "feed data, no one approved the batch"}) != "" {
		t.Error("an approval for rows that nobody approved")
	}
	a, b := &model.Finding{MatchedRow: &model.Row{Package: "a", Fixed: "1"}}, &model.Finding{MatchedRow: &model.Row{Package: "a", Fixed: "2"}}
	if Digest(a) == Digest(b) || Digest(a) != Digest(&model.Finding{MatchedRow: &model.Row{Package: "a", Fixed: "1"}}) || len(Digest(a)) != 64 {
		t.Error("digests")
	}
}
