package demo

import (
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// One server, as people have it who begin: Debian 13, scanned every night since three weeks.
// The kernel alone has 1,178 open CVEs, and eight packages wait for an update. The names, the
// titles and the ratings in sample/one.json are those of public records: the Debian security
// tracker (https://security-tracker.debian.org) and the CVE list (https://www.cve.org).

// oneFile is sample/one.json. A flaw is [id, title, severity, fixed version].
type oneFile struct {
	Kernel [][]any
	Other  map[string]onePackage
}

type onePackage struct {
	Binary, Installed string
	Flaws             [][]any
}

const oneName = "log-01"

var (
	oneRunning = "6.12.90-2"  // the kernel that runs
	oneNewest  = "6.12.122-1" // what the distribution has
)

// kernelPackage is the package of one build of the kernel.
func kernelPackage(version string) string {
	release, _, _ := strings.Cut(version, "-")
	return "linux-image-" + release + "+deb13-amd64"
}

// buildOne makes the server. With waits the kernel is current, so that nothing can be fixed.
func (w *World) buildOne(waits bool) {
	s := load()
	last := lastNight
	m := w.addMachine(sampleMachine{Name: oneName, Address: "10.20.0.31", OS: "Debian 13", Platform: "debian-13", Tag: "logs", Owner: "Platform", How: "SSH", Last: &last,
		Packages: map[string][2]string{"linux-image-amd64": {oneRunning, "linux"}, kernelPackage(oneRunning): {oneRunning, "linux"}}})
	m.picturePackages()
	m.Containers = &model.Containers{Count: 4, Engines: []model.ContainerEngine{{Name: model.EngineDocker, Count: 4}}}
	first := at(2026, 12, 4, 14, 22)
	m.CreatedAt = first.Add(-20 * time.Minute)
	row := func(source, fixed string) *model.Row {
		r := &model.Row{ID: "debian-13", Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "13", Package: source, PackageKind: "source", Fixed: fixed, Status: model.StatusFixed,
			Source: model.RowSource{Name: "debian-security-tracker", URL: "https://security-tracker.debian.org/tracker/", Licence: "unstated"}}
		if fixed == "" {
			r.Status = model.StatusUnfixed
		}
		return r
	}
	add := func(source, binary, installed string, x []any) {
		id, title, level, fixed := x[0].(string), x[1].(string), model.Level(x[2].(string)), x[3].(string)
		if level == "" {
			level = model.LevelUnknown
		}
		r := model.Finding{ID: id, Title: title, Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Confidence: model.ConfidenceLocal, Severity: model.Severity{Label: level}, Priority: level,
			Tier: model.TierT2, KEV: len(x) > 4, Package: binary, InstalledVersion: installed, FixedVersion: fixed, MatchedRow: row(source, fixed),
			Evidence:   []model.FactValue{{Path: "os.id", Value: "debian"}, {Path: "os.version_id", Value: "13"}, {Path: "pkg." + binary + ".version", Value: installed}, {Path: "pkg." + binary + ".source", Value: source}},
			References: []model.Reference{{URL: "https://www.cve.org/CVERecord?id=" + id, Kind: model.RefCVE}}}
		f := w.addFinding(m, r, first, core.OriginFeed)
		if fixed != "" {
			rule, days := ruleOf(f.Finding)
			f.setDue(first.AddDate(0, 0, days), rule, days)
		}
	}
	for _, x := range s.one.Kernel {
		switch fixed := x[3].(string); {
		case !waits:
			add("linux", kernelPackage(oneRunning), oneRunning, x)
		case fixed == "":
			add("linux", kernelPackage(oneNewest), oneNewest, x)
		}
	}
	if waits {
		m.packages = map[string][2]string{"linux-image-amd64": {oneNewest, "linux"}, kernelPackage(oneNewest): {oneNewest, "linux"}}
	}
	for _, source := range slices.Sorted(maps.Keys(s.one.Other)) {
		x := s.one.Other[source]
		m.packages[x.Binary] = [2]string{x.Installed, source}
		for _, f := range x.Flaws {
			add(source, x.Binary, x.Installed, f)
		}
	}
	machines := []*machine{m}
	w.scans = append(w.scans, w.pastScan("nightly 25", lastNight, 74*time.Second, core.TriggerSchedule, core.Actor{}, machines, nil),
		w.pastScan("first", first.Add(-time.Minute), time.Minute, core.TriggerManual, w.person("j.hale"), machines, nil))
	w.countThings(w.scans...)
}
