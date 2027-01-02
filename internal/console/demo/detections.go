package demo

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The detections of the content: seven that were studied one by one, and with
// 500 machines the version data of twelve releases.

// flawRow is one flaw of the version data.
type flawRow struct {
	core.DetectionRow
	cvss    float64
	fixed   map[string]string // the first fixed version by platform
	summary string
}

// rowsOfFeeds is how many flaws only the version data has. Few of them are on
// the machines of the sample. The rest are entries without a meaning, so that
// a list has the length that a real one has. Their numbers do not exist.
const rowsOfFeeds = 62_484

var releases = []struct {
	platform, distro, release         string
	fixes, exploited, unfixed, inside int
	source                            model.RowSource
	read                              time.Time
}{
	{"debian 12", "debian", "12", 49120, 231, 5172, 3151, debianTracker, at(2026, 12, 24, 18, 0)},
	{"debian 13", "debian", "13", 54199, 234, 2741, 3093, debianTracker, at(2026, 12, 24, 18, 0)},
	{"ubuntu 22.04", "ubuntu", "22.04", 22102, 80, 14221, 2020, ubuntuNotices, at(2026, 12, 24, 18, 20)},
	{"ubuntu 24.04", "ubuntu", "24.04", 19213, 46, 13827, 1778, ubuntuNotices, at(2026, 12, 24, 18, 20)},
	{"ubuntu 26.04", "ubuntu", "26.04", 6120, 11, 9214, 1204, ubuntuNotices, at(2026, 12, 24, 18, 20)},
	{"rhel 8", "rhel", "8", 7881, 88, -1, 605, redHat, at(2026, 12, 24, 17, 40)},
	{"rhel 9", "rhel", "9", 8874, 60, -1, 510, redHat, at(2026, 12, 24, 17, 40)},
	{"rhel 10", "rhel", "10", 2310, 9, -1, 402, redHat, at(2026, 12, 24, 17, 40)},
	{"alpine 3.22", "alpine", "3.22", 3021, 12, -1, 740, alpineSecdb, at(2026, 12, 24, 18, 5)},
	{"alpine 3.23", "alpine", "3.23", 3044, 12, -1, 742, alpineSecdb, at(2026, 12, 24, 18, 5)},
	{"alpine 3.24", "alpine", "3.24", 3060, 12, -1, 745, alpineSecdb, at(2026, 12, 24, 18, 5)},
	{"alpine 3.25", "alpine", "3.25", 3071, 12, -1, 748, alpineSecdb, at(2026, 12, 24, 18, 5)},
}

var (
	debianTracker = model.RowSource{Name: "debian-security-tracker", URL: "https://security-tracker.debian.org/tracker/", Licence: "unstated"}
	ubuntuNotices = model.RowSource{Name: "ubuntu-osv", URL: "https://ubuntu.com/security/", Licence: "CC-BY-SA-4.0"}
	redHat        = model.RowSource{Name: "redhat-security-data-api", URL: "https://access.redhat.com/security/cve/", Licence: "CC-BY-4.0"}
	alpineSecdb   = model.RowSource{Name: "alpine-secdb", URL: "https://secdb.alpinelinux.org/", Licence: "unstated"}
)

// batchName is who approved the version data of the sample.
var batchName = "R. Lindqvist"

// expatFixes are the fixed versions of one flaw on every release, so that one
// page of the version data is complete. The release without a fix is one that no
// machine of the sample runs.
var expatFixes = map[string]string{"debian 12": "2.5.0-1+deb12u6", "debian 13": "2.8.3-1~deb13u1", "ubuntu 22.04": "2.4.7-1ubuntu0.10", "ubuntu 24.04": "2.6.1-2ubuntu0.7", "ubuntu 26.04": "", "rhel 8": "2.5.0-10.el8_10",
	"rhel 9": "2.5.0-9.el9_9.8", "rhel 10": "2.7.3-2.el10_3.8", "alpine 3.22": "2.10.0-r0", "alpine 3.23": "2.10.0-r0", "alpine 3.24": "2.10.0-r0", "alpine 3.25": "2.10.0-r0"}

// flaws are the rows of the version data, by id and in the order of the ids,
// the newest first.
var flaws = sync.OnceValues(func() (map[string]*flawRow, []*flawRow) {
	by := map[string]*flawRow{}
	studied := load().detections
	for _, g := range load().more.Feed {
		platform := major(g.OS)
		for _, x := range g.Flaws {
			if studied[x.ID] != nil {
				continue
			}
			f := by[x.ID]
			if f == nil {
				f = &flawRow{DetectionRow: core.DetectionRow{ID: x.ID, Title: x.Title, Severity: x.Priority, KEV: x.KEV, Tier: model.TierT2, Origin: core.OriginFeed, ApprovedBy: batchName}, cvss: x.CVSS, fixed: map[string]string{}, summary: x.Title}
				by[x.ID] = f
			}
			if f.fixed[platform] = x.Fixed; !slices.Contains(f.Packages, g.Package) {
				f.Packages = append(f.Packages, g.Package)
			}
		}
	}
	if f := by["CVE-2026-115506"]; f != nil {
		f.fixed = maps.Clone(expatFixes)
	}
	// A CVE that a detection has among its aliases.
	by["CVE-2022-41742"] = &flawRow{DetectionRow: core.DetectionRow{ID: "CVE-2022-41742", Title: "nginx ngx_http_mp4_module memory disclosure when reading a crafted mp4 file", Severity: model.LevelHigh, Tier: model.TierT2,
		Origin: core.OriginFeed, ApprovedBy: batchName, Packages: []string{"nginx"}, AnsweredBy: "CVE-2022-41741"}, cvss: 7.1, fixed: map[string]string{"debian 12": "1.22.1-1", "debian 13": "1.22.1-1", "ubuntu 22.04": "1.18.0-6ubuntu14.3"}}
	for _, f := range by {
		f.Platforms = platformsOf(f.fixed)
	}
	names := []string{"bash", "busybox", "coreutils", "file", "freetype", "gawk", "gzip", "less", "libpng1.6", "ncurses", "pcre2", "xz-utils", "zlib"}
	levels := []model.Level{model.LevelMedium, model.LevelLow, model.LevelHigh, model.LevelUnknown, model.LevelMedium, model.LevelCritical}
	for i := 1; len(by) < rowsOfFeeds; i++ {
		pkg := names[i%len(names)]
		f := &flawRow{DetectionRow: core.DetectionRow{ID: fmt.Sprintf("CVE-1999-%d", 7_000_000+i), Title: "Entry " + itoa(i) + " of the sample, in the package " + pkg, Severity: levels[i%len(levels)], KEV: i%631 == 0,
			Tier: model.TierT2, Origin: core.OriginFeed, ApprovedBy: batchName, Packages: []string{pkg}, Platforms: []string{releases[i%len(releases)].platform}}}
		f.fixed = map[string]string{f.Platforms[0]: "1." + itoa(i%40) + "-1"}
		by[f.ID] = f
	}
	list := slices.SortedFunc(maps.Values(by), func(a, b *flawRow) int { return newestFirst(a.ID, b.ID) })
	return by, list
})

// newestFirst orders CVE ids by year and number.
func newestFirst(a, b string) int {
	return cmp.Or(strings.Compare(b[:min(8, len(b))], a[:min(8, len(a))]), len(b)-len(a), strings.Compare(b, a))
}

// major is the platform of version data for a system: "rhel 9" for "RHEL 9.4".
func major(os string) string {
	distro, release := platform(os)
	return strings.TrimSpace(distro + " " + release)
}

func platformsOf(fixed map[string]string) []string {
	out := []string{}
	for _, r := range releases {
		if _, ok := fixed[r.platform]; ok {
			out = append(out, r.platform)
		}
	}
	return out
}

// openBy counts the machines with an open finding by detection.
func (w *World) openBy() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	list, _ := w.matching(w.openOnes())
	for _, f := range list {
		if out[f.DetectionID] == nil {
			out[f.DetectionID] = map[string]bool{}
		}
		out[f.DetectionID][f.Machine.ID] = true
	}
	return out
}

func rowOf(d *model.Detection) core.DetectionRow {
	r := core.DetectionRow{ID: d.ID, Title: d.Title, Severity: d.Severity.Label, KEV: d.KEV, Tier: d.Validation.Tier, Reviewed: d.Provenance.Reviewed(), ReviewedBy: d.Provenance.ReviewedBy, Origin: core.OriginDetection,
		Conditions: d.Exposure != nil, Mitigations: len(d.Mitigations), Probe: len(d.Probes) > 0, Platforms: []string{}, Packages: []string{}}
	for _, row := range d.Applicability.Rows {
		if name := cmp.Or(core.Fix{Distro: row.Distro, Release: row.Release}.Platform(), row.Package); !slices.Contains(r.Platforms, name) {
			r.Platforms = append(r.Platforms, name)
		}
		if !slices.Contains(r.Packages, row.Package) {
			r.Packages = append(r.Packages, row.Package)
		}
	}
	return r
}

// lastRows is the last list of detections. An export reads the same 62,000
// rows page by page.
type lastRows struct {
	key  string
	rows []core.DetectionRow
	open map[string]map[string]bool
}

// detections are the rows that a filter leaves, those that hit most machines
// first.
func (w *World) detections(f core.DetectionFilter) ([]core.DetectionRow, map[string]map[string]bool) {
	hits, _ := w.matching(w.openOnes())
	sum := len(hits)
	for _, x := range hits {
		sum = sum*31 + x.place
	}
	key := core.EncodeDetectionFilter(f).Encode() + "#" + strconv.Itoa(sum)
	if w.rows.key != key {
		rows, open := w.findDetections(f)
		w.rows = lastRows{key, rows, open}
	}
	return w.rows.rows, w.rows.open
}

func (w *World) findDetections(f core.DetectionFilter) ([]core.DetectionRow, map[string]map[string]bool) {
	open, attacks := w.openBy(), w.attackData().AttacksAt(w.now())
	flag := func(want *bool, is bool) bool { return want == nil || *want == is }
	fits := func(r *core.DetectionRow) bool {
		r.OpenFindings = len(open[r.ID])
		r.Attacks = attacks.Mark(r.ID, true).Answer
		return (f.Attacks == "" || f.Attacks == r.Attacks) && (f.Origin == "" || f.Origin == r.Origin) && (f.Severity == "" || f.Severity == r.Severity) && (f.Tier == "" || f.Tier == r.Tier) &&
			flag(f.KEV, r.KEV) && flag(f.Reviewed, r.Reviewed) && flag(f.Automatic, r.Automatic) && flag(f.Probe, r.Probe) && flag(f.Conditions, r.Conditions || r.Mitigations > 0) && flag(f.Found, r.OpenFindings > 0 || len(open[r.AnsweredBy]) > 0) &&
			(f.Platform == "" || slices.Contains(r.Platforms, f.Platform)) &&
			(f.Query == "" || contains(r.ID, f.Query) || contains(r.Title, f.Query) || alsoCalled(r.ID, f.Query) || slices.ContainsFunc(r.Packages, func(p string) bool { return contains(p, f.Query) }))
	}
	out := []core.DetectionRow{}
	for _, id := range load().ids {
		if r := w.checkRow(id); fits(&r) {
			out = append(out, w.hostileRow(r))
		}
	}
	if w.opts.Size == Large {
		_, list := flaws()
		for _, x := range list {
			if r := x.DetectionRow; fits(&r) {
				out = append(out, w.hostileRow(r))
			}
		}
	}
	slices.SortStableFunc(out, func(a, b core.DetectionRow) int { return b.OpenFindings - a.OpenFindings })
	return out, open
}

// alsoCalled reports whether an alias of a detection has the text in it.
func alsoCalled(id, text string) bool {
	d := load().detections[id]
	return d != nil && slices.ContainsFunc(d.Aliases, func(a string) bool { return contains(a, text) })
}

// hostileRow is a row as content under attack would have it.
func (w *World) hostileRow(r core.DetectionRow) core.DetectionRow {
	if w.opts.Hostile {
		r.Title += Hostile
		r.Packages = append(slices.Clone(r.Packages), "pkg"+Hostile)
		r.ApprovedBy += Hostile
	}
	return r
}

func (s content) Detections(ctx context.Context, p core.Principal, f core.DetectionFilter, pg core.Page) (core.List[core.DetectionRow], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.DetectionRow]{}, err
	}
	list, _ := w.detections(f)
	return page("detections", list, pg)
}

func (s content) Counts(ctx context.Context, p core.Principal, f core.DetectionFilter) (core.DetectionCounts, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DetectionCounts{}, err
	}
	list, open := w.detections(f)
	out := core.DetectionCounts{All: len(list), Platforms: map[string]int{}}
	packages, machines := map[string]bool{}, map[string]bool{}
	for _, r := range list {
		out.KEV += btoi(r.KEV)
		out.Reviewed += btoi(r.Reviewed)
		out.Conditions += btoi(r.Conditions || r.Mitigations > 0)
		out.Probe += btoi(r.Probe)
		out.Found += btoi(r.OpenFindings > 0)
		out.Studied += btoi(r.Origin == core.OriginDetection)
		for _, x := range r.Platforms {
			out.Platforms[x]++
		}
		for _, x := range r.Packages {
			packages[x] = true
		}
		for id := range open[r.ID] {
			machines[id] = true
		}
	}
	out.Packages, out.Machines = len(packages), len(machines)
	return out, nil
}

// systems counts the enabled machines that the console can read by their
// system.
func (w *World) systems() map[string]int {
	out := map[string]int{}
	for _, m := range w.machines {
		if m.Enabled && m.OS != "" {
			out[cmp.Or(strings.TrimSuffix(m.OS, Hostile), Hostile)]++
		}
	}
	return out
}

// Words are empty lists: the sample content has no catalogue, and the page then
// offers no fields for them.
func (s content) Words(_ context.Context, p core.Principal) (core.DetectionWords, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DetectionWords{}, err
	}
	none := []core.DetectionWord{}
	return core.DetectionWords{Groups: none, Products: none, Types: none, Tags: none, Platforms: none}, nil
}

func (s content) Coverage(ctx context.Context, p core.Principal) (core.Coverage, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.Coverage{}, err
	}
	out := core.Coverage{Platforms: []core.PlatformCoverage{}, Products: []core.ProductCoverage{}, Without: []core.SystemMachines{}}
	mine := map[string]int{}
	covered := map[string]bool{}
	if w.opts.Size == Large {
		for _, r := range releases {
			covered[r.platform] = true
		}
	}
	for os, n := range w.systems() {
		if covered[major(os)] {
			mine[major(os)] += n
			out.Covered += n
			continue
		}
		x := core.SystemMachines{System: os, Machines: n}
		for _, id := range load().ids {
			x.Studied += btoi(rowFor(load().detections[id], os) != nil)
		}
		out.Without = append(out.Without, x)
	}
	slices.SortFunc(out.Without, func(a, b core.SystemMachines) int {
		return cmp.Or(b.Machines-a.Machines, cmp.Compare(a.System, b.System))
	})
	if w.opts.Size == Large {
		for _, r := range releases {
			x := core.PlatformCoverage{Platform: r.platform, Distro: r.distro, Release: r.release, Machines: mine[r.platform], FixKnown: r.fixes, Exploited: r.exploited, Packages: r.inside, Source: r.source, ReadAt: r.read}
			if r.unfixed >= 0 {
				x.NoFix = &r.unfixed
			}
			out.Platforms = append(out.Platforms, x)
		}
		slices.SortStableFunc(out.Platforms, func(a, b core.PlatformCoverage) int { return b.Machines - a.Machines })
	}
	// The products of the detections that were studied. nginx is one product,
	// whatever its package is called.
	list, open := w.detections(core.DetectionFilter{})
	place := map[string]int{}
	name := func(pkg string) string {
		if strings.HasPrefix(pkg, "nginx") {
			return "nginx"
		}
		return pkg
	}
	machines := map[string]map[string]bool{}
	for _, r := range list {
		seen := map[string]bool{}
		for _, pkg := range r.Packages {
			n := name(pkg)
			i, known := place[n]
			if seen[n] || r.Origin == core.OriginFeed && !known {
				continue
			}
			seen[n] = true
			if !known {
				i = len(out.Products)
				place[n], machines[n] = i, map[string]bool{}
				out.Products = append(out.Products, core.ProductCoverage{Name: n})
			}
			x := &out.Products[i]
			if r.Origin == core.OriginFeed {
				x.ByVersion++
			} else {
				x.Studied++
				x.Conditions += btoi(r.Conditions || r.Mitigations > 0)
				x.Probe = x.Probe || r.Probe
			}
			for id := range open[r.ID] {
				machines[n][id] = true
			}
		}
	}
	for i := range out.Products {
		out.Products[i].Machines = len(machines[out.Products[i].Name])
	}
	slices.SortStableFunc(out.Products, func(a, b core.ProductCoverage) int { return cmp.Or(b.Machines-a.Machines, cmp.Compare(a.Name, b.Name)) })
	return out, nil
}

// rowFor is the row of a detection for a system: the exact release first.
func rowFor(d *model.Detection, os string) *model.Row {
	name, version, _ := strings.Cut(os, " ")
	whole, _, _ := strings.Cut(version, ".")
	for _, release := range []string{version, whole} {
		for i := range d.Applicability.Rows {
			if r := &d.Applicability.Rows[i]; r.Distro == strings.ToLower(name) && r.Release == release {
				return r
			}
		}
	}
	return nil
}

func (s content) Detection(ctx context.Context, p core.Principal, id string) (core.DetectionDetail, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DetectionDetail{}, err
	}
	open := w.openBy()[id]
	openOn := func(fits func(os string) bool) (n int) {
		for m := range open {
			n += btoi(fits(strings.TrimSuffix(w.machineAt[m].OS, Hostile)))
		}
		return n
	}
	if d := w.det(id); d != nil {
		if w.opts.Hostile {
			d = hostileDetection(d)
		}
		out := core.DetectionDetail{Row: w.checkRow(id), Detection: d, Severity: d.Severity, Summary: d.Summary, References: d.References, SHA256: digestOf(load().detections[id]), Platforms: []core.DetectionPlatform{},
			First: &core.ContentMark{Version: 29, At: at(2026, 11, 2, 13, 30)}, Changed: &core.ContentMark{Version: 41, At: at(2026, 12, 13, 13, 30)}}
		out.Row.OpenFindings, out.Row.Attacks = len(open), w.attackData().AttacksAt(w.now()).Mark(id, true).Answer
		for _, t := range d.Tests {
			out.Tests = append(out.Tests, model.TestResult{Name: t.Name, Passed: true, Want: t.Expect})
		}
		for i := range d.Applicability.Rows {
			row := &d.Applicability.Rows[i]
			fits := func(os string) bool { r := rowFor(d, os); return r != nil && r.ID == row.ID }
			x := core.DetectionPlatform{Row: *row, Listed: true, Open: openOn(fits)}
			for os, n := range w.systems() {
				if fits(os) {
					x.Machines += n
				}
			}
			out.Platforms = append(out.Platforms, x)
		}
		return out, nil
	}
	var f *flawRow
	if w.opts.Size == Large {
		by, _ := flaws()
		f = by[id]
	}
	if f == nil {
		return core.DetectionDetail{}, core.NotFoundf("The active content has no detection with this number. That says nothing about your machines: they were not checked for it.")
	}
	out := core.DetectionDetail{Row: w.hostileRow(f.DetectionRow), Severity: model.Severity{Label: f.Severity}, Summary: f.Title, Platforms: []core.DetectionPlatform{}, First: &core.ContentMark{Version: 42, At: signed},
		References: []model.Reference{{URL: "https://www.cve.org/CVERecord?id=" + id, Kind: model.RefCVE}, {URL: "https://security-tracker.debian.org/tracker/" + id, Kind: model.RefTracker}}}
	if f.cvss > 0 {
		out.Severity.CVSSv3 = &f.cvss
	}
	if w.opts.Hostile {
		out.Summary += Hostile
		out.References = append(out.References, model.Reference{URL: HostileLink, Kind: Hostile})
	}
	out.Row.OpenFindings, out.Row.Attacks = len(open), w.attackData().AttacksAt(w.now()).Mark(id, true).Answer
	for _, r := range releases {
		x := core.DetectionPlatform{Row: model.Row{Distro: r.distro, Release: r.release, Package: f.Packages[0], Source: r.source}, ReadAt: r.read}
		if !strings.HasPrefix(r.source.Name, "alpine") {
			x.Row.Source.URL += id
		}
		if v, ok := f.fixed[r.platform]; ok {
			x.Listed, x.Row.Fixed, x.Row.Status = true, v, model.StatusFixed
			if v == "" {
				x.Row.Status = model.StatusUnfixed
			}
		}
		fits := func(os string) bool { return major(os) == r.platform }
		x.Open = openOn(fits)
		for os, n := range w.systems() {
			if fits(os) {
				x.Machines += n
			}
		}
		out.Platforms = append(out.Platforms, x)
	}
	return out, nil
}

// hostileDetection is a detection with Hostile in every text.
func hostileDetection(d *model.Detection) *model.Detection {
	c := *d
	c.Title += Hostile
	c.Summary += Hostile
	c.Aliases = append(slices.Clone(d.Aliases), Hostile)
	c.References = append([]model.Reference{{URL: HostileLink, Kind: Hostile}}, d.References...)
	bad := func(x model.Condition) model.Condition {
		x.Description, x.Expr = Hostile+x.Description, x.Expr+Hostile
		x.Evidence = append([]model.Quote{{Quote: Hostile, URL: HostileLink}}, x.Evidence...)
		return x
	}
	if d.Exposure != nil {
		x := bad(*d.Exposure)
		c.Exposure = &x
	}
	c.Mitigations = nil
	for _, m := range d.Mitigations {
		m.Condition = bad(m.Condition)
		c.Mitigations = append(c.Mitigations, m)
	}
	c.Applicability.Rows = slices.Clone(d.Applicability.Rows)
	for i := range c.Applicability.Rows {
		r := &c.Applicability.Rows[i]
		r.Package += Hostile
		r.Source.URL = HostileLink
		if r.Fixed != "" {
			r.Fixed += Hostile
		}
	}
	c.Tests = slices.Clone(d.Tests)
	for i := range c.Tests {
		c.Tests[i].Name += Hostile
	}
	return &c
}
