package web

import (
	"context"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// instead gives a page another finding than the sample has.
type instead struct {
	core.Findings
	change func(d *core.FindingDetail)
}

func (i instead) Get(ctx context.Context, p core.Principal, id string) (core.FindingDetail, error) {
	d, err := i.Findings.Get(ctx, p, id)
	if err == nil {
		r := *d.Result
		d.Result, d.Detection = &r, nil
		i.change(&d)
		f := &d.Finding
		f.Fix, f.Origin = core.FixOf(d.Result, false), core.OriginFeed
		f.DetectionID, f.Package, f.InstalledVersion, f.FixedVersion, f.Verdict = d.Result.ID, d.Result.Package, d.Result.InstalledVersion, d.Result.FixedVersion, d.Result.Verdict
	}
	return d, err
}

// A program outside of packages, a device and Windows have findings without a row of a
// package, and the page of one has to stand all the same.
func TestPageOfAFindingAboutAProgram(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	program := func(d *core.FindingDetail) {
		*d.Result = model.Finding{ID: "CVE-2099-0002", Kind: model.FindingRows, Title: "A flaw in Confluence", Verdict: model.VerdictExposed, Basis: model.BasisVersion, Package: "confluence", InstalledVersion: "8.5.1", FixedVersion: "8.5.2",
			Affected: []model.AffectedPackage{{Source: "confluence", Ecosystem: "program", Package: "confluence", InstalledVersion: "8.5.1", FixedVersion: "8.5.2", Place: "/opt/atlassian/confluence"}},
			Origin:   &model.RowOrigin{Row: &model.Row{Ecosystem: "program", Distro: "maker-atlassian", Release: model.ReleaseAll, Package: "confluence"}}}
	}
	for name, c := range map[string]struct {
		change func(d *core.FindingDetail)
		has    []string
		not    []string
	}{
		"with a repair": {program, []string{"Install confluence", "8.5.2"}, []string{"apt-get"}},
		"a repair of Extended LTS": {func(d *core.FindingDetail) {
			row := &model.Row{Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "11", Package: "php7.4", PackageKind: model.PackageSource, Fixed: "7.4.33-1+deb11u13", Source: model.RowSource{Name: "debian-elts"}}
			*d.Result = model.Finding{ID: "CVE-2099-0003", Kind: model.FindingRows, Title: "A flaw in php7.4", Verdict: model.VerdictExposed, Basis: model.BasisVersion, Package: "php7.4-cli", InstalledVersion: "7.4.33-1+deb11u5", FixedVersion: row.Fixed, MatchedRow: row,
				Affected: []model.AffectedPackage{{Source: "php7.4", Package: "php7.4-cli", InstalledVersion: "7.4.33-1+deb11u5", FixedVersion: row.Fixed}}, Origin: &model.RowOrigin{Row: row}}
		}, []string{"Install php7.4", "only the repository of Freexian has it", "Debian 11 had ended"}, nil},
		"an unknown version": {func(d *core.FindingDetail) {
			program(d)
			d.Result.Verdict, d.Result.Basis, d.Result.FixedVersion, d.Result.Affected = model.VerdictVersionUnknown, model.BasisUndetermined, "", nil
			d.Result.Notes = []string{"confluence in /opt/atlassian/confluence: the data of Provaset has no statement about this version. That does not mean that it is fine"}
		}, []string{"Nothing is known about this version.", "has no statement about this version"}, []string{"Ask who built it"}},
		"a program without support": {func(d *core.FindingDetail) {
			*d.Result = model.Finding{ID: "PROGRAM-EOL-example-player", Kind: model.FindingPlatform, Title: "Example Player has had no security fixes since 2020-12-31", Verdict: model.VerdictExposed, Basis: model.BasisRetired,
				Notes: []string{"Its maker publishes no repairs any more. Flaws that are found now stay open. Replace it."}, Origin: &model.RowOrigin{Row: &model.Row{Distro: "example-player", Release: model.ReleaseAll}}}
		}, []string{"This program gets no security fixes any more.", "Replace it, remove it"}, []string{"This release", "Move to a release"}},
	} {
		v.s.opts.Services.Findings = instead{demo.Services(v.w).Findings, c.change}
		v.get("/findings/"+findingID("CVE-2024-6387", "bastion-02")).has(t, 200, c.has...).hasNot(t, c.not...)
		if t.Failed() {
			t.Fatal(name)
		}
	}
}
