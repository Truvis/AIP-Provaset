package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"provaset/internal/model"
)

// Limits of the text table. The JSON report is the complete record. The
// table shortens what would not fit a line.
const (
	tableTextMax     = 300 // any free text cell or line
	tableValueMax    = 100 // one evidence value
	tableEvidenceMax = 8   // evidence lines per finding
)

var (
	updateColumns = []string{"PRIORITY", "PACKAGE", "INSTALLED", "UPDATE TO", "FINDINGS", "KEV"}
	branchColumns = []string{"PRIORITY", "PACKAGE", "INSTALLED", "FIRST REPAIRED IN", "FINDINGS", "KEV"}
	openColumns   = []string{"PRIORITY", "PACKAGE", "INSTALLED", "FINDINGS", "KEV"}
)

var findingColumns = []string{"PRIORITY", "ID", "VERDICT", "BASIS", "PACKAGE", "INSTALLED", "FIXED", "TIER", "KEV", "REVIEWED"}

// TableOptions changes what the table lists.
type TableOptions struct {
	// All lists every finding from version rows under its update. Without
	// it there is one line per update.
	All bool
}

// WriteTable writes the report as fixed-width text for people.
//
// Layout: a header with the scanner version, the generation time, the mode
// (normal or strict), one line with the content version and its age, the
// trust state and the number of detections loaded and skipped. Then plain
// WARNING lines when the content is stale, when its signature was not
// verified, when a target could not be scanned and when a finding comes from
// a detection that no person has reviewed. Then one block per
// target, in report order: the system, the list of things to fix with the most
// urgent first (tofixtable.go), the facts summary, the facts that could not be
// collected, the detections that failed there, a table with one row per
// finding (highest priority first) and a counts line. Under a row, indented
// lines give the title and, when present, the lowering note, the missing
// facts, the mitigations applied, the notes and the evidence. The REVIEWED
// column says NO for a finding whose detection has no reviewer. The report
// ends with a summary line, a counts line over all targets, the targets that
// could not be scanned and the detections that were skipped when the content
// was loaded.
//
// Findings from version rows are not in the table of findings. There can be
// thousands of them, and what ends them is an update of a package. They are
// grouped by it, together with the findings of detections that the same update
// ends: one line per update, then one per package whose fix needs a
// subscription or a newer branch, then one per package without a fix.
// TableOptions.All adds one line per finding. Findings that are only possible
// (verdict "potential") follow in the same form.
//
// A target whose version checks do not cover everything has INCOMPLETE lines,
// and the header counts such targets. A bundle of feed data that is not the
// one the index lists gets a WARNING line.
//
// The column KEV is the CISA catalogue of known exploited vulnerabilities, or
// what a detection says about it. Findings whose exploitation a threat report
// proves are listed under "exploitation" with that report, and they go before
// others of the same priority and verdict like those of the catalogue.
//
// Counts include not_affected and not_applicable, which are never listed as
// rows. Totals are computed from the targets, so the table is consistent
// even when Report.Tally was not called.
//
// Text is made printable before it is written: control characters, invalid
// UTF-8 and invisible formatting characters become "?", so nothing a
// scanned host sent can drive a terminal. The table is built completely
// before anything is written. r is not changed.
func WriteTable(w io.Writer, r *model.Report) error { return WriteTableWith(w, r, TableOptions{}) }

// WriteTableWith is WriteTable with options.
func WriteTableWith(w io.Writer, r *model.Report, opts TableOptions) error {
	if r == nil {
		return errors.New("report.WriteTable: nil report")
	}
	t := table{opts: opts}
	t.header(r)
	widths := columnWidths(r)
	for i := range r.Targets {
		t.target(&r.Targets[i], widths)
	}
	t.footer(r)
	if _, err := io.WriteString(w, t.b.String()); err != nil {
		return fmt.Errorf("report.WriteTable: %w", err)
	}
	return nil
}

type table struct {
	b    strings.Builder
	opts TableOptions
}

// line writes one line without trailing white space.
func (t *table) line(format string, args ...any) {
	t.b.WriteString(strings.TrimRight(fmt.Sprintf(format, args...), " "))
	t.b.WriteByte('\n')
}

func (t *table) blank() { t.b.WriteByte('\n') }

func (t *table) header(r *model.Report) {
	c := &r.Content
	t.line("provaset scan report")
	t.line("  scanner    %s", dash(clean(r.ScannerVersion, 64)))
	t.line("  generated  %s", stamp(r.GeneratedAt))
	if r.Strict {
		t.line("  mode       strict (priority is never lowered)")
	} else {
		t.line("  mode       normal")
	}

	version := fmt.Sprintf("version %d", c.ContentVersion)
	if c.ContentVersion == 0 {
		version += " (no signed index)"
	}
	t.line("  content    %s, age %s, generated %s, expires %s", version, age(c.AgeSeconds), stamp(c.GeneratedAt), stamp(c.ExpiresAt))
	switch {
	case c.Verified && c.KeyID != "":
		t.line("  trust      signature verified, key %s", clean(c.KeyID, 64))
	case c.Verified:
		t.line("  trust      signature verified")
	default:
		t.line("  trust      NOT VERIFIED")
	}
	if c.Source != "" {
		t.line("  source     %s", clean(c.Source, tableTextMax))
	}
	t.line("  loaded     %s, %d skipped", plural(c.DetectionsLoaded, "detection"), len(c.DetectionsSkipped))

	t.feeds(c.Bundles)
	t.automatic(c.Added)

	failed, incomplete, findings, unreviewed, feed := 0, 0, 0, 0, 0
	reviews := map[string]int{}
	for i := range r.Targets {
		if r.Targets[i].Error != "" {
			failed++
		}
		if len(r.Targets[i].Incomplete) > 0 {
			incomplete++
		}
		for j := range r.Targets[i].Findings {
			switch f := &r.Targets[i].Findings[j]; f.Kind {
			case model.FindingRows:
				feed++
				reviews[f.Review]++
			case model.FindingPlatform:
			default:
				findings++
				if !f.Reviewed {
					unreviewed++
				}
			}
		}
	}
	bad := 0
	for _, b := range c.Bundles {
		if b.Status != model.BundleCurrent || len(b.Skipped) > 0 {
			bad++
		}
	}
	if c.Stale || !c.Verified || failed+unreviewed+incomplete+feed+bad > 0 {
		t.blank()
	}
	if c.Stale {
		t.line("WARNING: the content expired on %s and is stale. Strict mode is forced. Recent vulnerabilities may be missing: pull new content.", stamp(c.ExpiresAt))
	}
	if !c.Verified {
		t.line("WARNING: the content signature was not verified. Do not rely on this report outside a lab.")
	}
	if failed > 0 {
		t.line("WARNING: %d of %s could not be scanned. This report says nothing about them.", failed, plural(len(r.Targets), "target"))
	}
	if unreviewed > 0 {
		what := plural(findings, "finding")
		if feed > 0 {
			what += " of detections"
		}
		t.line("WARNING: %d of %s come from detections that no person has reviewed. They say NO in the REVIEWED column.", unreviewed, what)
	}
	if incomplete > 0 {
		t.line("WARNING: the version checks of %d of %s are incomplete. The INCOMPLETE lines say why.", incomplete, plural(len(r.Targets), "target"))
	}
	if c.Tests != nil {
		for _, s := range c.Tests.Problems {
			t.line("WARNING: the real tests of the content are not used: %s", clean(s, tableTextMax))
		}
		if n := len(c.Tests.Skipped); n > 0 {
			t.line("WARNING: %s of the content could not be used. The JSON report says why.", plural(n, "real test"))
		}
	}
	for _, b := range c.Bundles {
		path := clean(b.Path, 256)
		switch {
		case b.Status == model.BundleLastGood:
			t.line("WARNING: %s is an older copy from %s. The newer file was refused: %s", path, stamp(b.FeedTime), clean(b.Reason, tableTextMax))
		case b.Status == model.BundleMissing:
			t.line("WARNING: %s could not be used: %s", path, clean(b.Reason, tableTextMax))
		}
		if n := len(b.Skipped); n > 0 {
			t.line("WARNING: %s of %s could not be used. They are listed at the end.", plural(n, "line"), path)
		}
	}
	texts := make([]string, 0, len(reviews))
	for s := range reviews {
		texts = append(texts, s)
	}
	sort.Strings(texts)
	for _, s := range texts {
		t.line("NOTE: %s: %s. Nobody has reviewed the single rows.", plural(reviews[s], "finding"), dash(clean(s, tableTextMax)))
	}
}

// feeds sums the bundles up: what there is, how old it is, and which kinds of version data are
// missing.
func (t *table) feeds(bundles []model.BundleInfo) {
	releases, rows := 0, 0
	var oldest time.Time
	kinds := map[model.DataKind]bool{}
	for _, b := range bundles {
		if b.Kind != model.BundleRows || b.Status == model.BundleMissing {
			continue
		}
		releases++
		rows += b.Rows
		kinds[model.DataKindOf(b.Distro, b.Feed)] = true
		if oldest.IsZero() || b.FeedTime.Before(oldest) {
			oldest = b.FeedTime
		}
	}
	if releases > 0 {
		t.line("  feed data  %s for %s, the oldest from %s", plural(rows, "version row"), plural(releases, "release"), stamp(oldest))
	}
	for _, kind := range model.DataKinds() {
		if releases > 0 && !kinds[kind] {
			t.line("  no data    about %s", kind.Words())
		}
	}
}

// automatic says what there is of the part that may only add.
func (t *table) automatic(a *model.AddedInfo) {
	if a == nil {
		return
	}
	if a.Status == model.BundleMissing {
		t.line("  automatic  no detections that a program has made: %s", clean(a.Reason, tableTextMax))
		return
	}
	t.line("  automatic  %s that a program has made and no person has read, generated %s, key %s", plural(a.DetectionsLoaded, "detection"), stamp(a.GeneratedAt), dash(clean(a.KeyID, 64)))
	if a.Stale {
		t.line("             WARNING: they were good until %s, and nothing newer came", stamp(a.ExpiresAt))
	}
	if a.Status == model.BundleLastGood {
		t.line("             an older copy is in use: %s", clean(a.Reason, tableTextMax))
	}
}

func (t *table) target(tr *model.TargetReport, widths []int) {
	t.blank()
	about := dash(clean(tr.Transport, 32))
	if tr.ID != "" {
		about += ", id " + clean(tr.ID, 256)
	}
	t.line("target %s (%s)", dash(clean(tr.Target, tableTextMax)), about)

	if tr.Error != "" {
		t.line("  ERROR: not scanned: %s", clean(tr.Error, tableTextMax))
	}
	if s := tr.FactsSummary; s != nil {
		system := "unknown system"
		if s.OS != nil {
			system = clean(strings.TrimSpace(s.OS.ID+" "+s.OS.VersionID), 130)
			if s.OS.PrettyName != "" {
				system = clean(s.OS.PrettyName, 256) + " (" + system + ")"
			}
		}
		if d := s.Device; d != nil && d.Model != "" {
			system += ", model " + clean(d.Model, 128)
		}
		if s.Device == nil && !(&model.Facts{OS: s.OS}).IsWindows() {
			system += ", " + plural(s.Packages, "package")
		}
		if s.Parts > 0 {
			system += fmt.Sprintf(", programs and libraries outside of packages: %d", s.Parts)
		}
		if v := tr.Inventory; v != nil && v.Kernel != nil {
			system += ", kernel " + clean(v.Kernel.Release, 128)
			if v.Kernel.OfHost {
				system += " (that of the machine around this container)"
			}
		}
		t.line("  system: %s", system)
		t.toFixFirst(tr)
		facts := "none"
		if len(s.Facts) > 0 {
			facts = clean(strings.Join(s.Facts, " "), tableTextMax)
		}
		if s.CollectedAt.IsZero() {
			t.line("  facts: %s", facts)
		} else {
			t.line("  facts: %s (collected %s)", facts, stamp(s.CollectedAt))
		}
	}
	if tr.Error == "" || tr.DetectionsEvaluated > 0 || len(tr.DetectionsFailed) > 0 {
		without := ""
		if tr.DetectionsWithoutProbe > 0 {
			without = fmt.Sprintf(", %d not run because they carry no probe", tr.DetectionsWithoutProbe)
		}
		t.line("  detections: %d evaluated, %d failed%s", tr.DetectionsEvaluated, len(tr.DetectionsFailed), without)
	}
	if d := tr.RowData; d != nil && len(d.Files) > 0 {
		t.line("  feed data: %s, %s compared, CVEs: %d affected, %d undetermined, %d not affected, %d without a row for this release",
			clean(strings.Join(d.Files, " "), tableTextMax), compared(tr), d.CVEsAffected, d.CVEsUndetermined, d.CVEsNotAffected, d.CVEsWithoutRow)
	}
	for _, s := range tr.Incomplete {
		t.line("  INCOMPLETE: %s", clean(s, tableTextMax))
	}
	if d := tr.RowData; d != nil {
		var packages []model.NotChecked
		for _, n := range d.NotChecked {
			if n.Package == model.RunningContainers {
				t.line("  not checked: %s  %s", clean(n.Package, 128), clean(n.Reason, tableTextMax))
			} else {
				packages = append(packages, n)
			}
		}
		if len(packages) > 0 {
			t.line("  not compared: %s", plural(len(packages), "package"))
		}
		for _, n := range packages {
			t.line("    %s  %s", clean(n.Package, 128), clean(n.Reason, tableTextMax))
		}
	}
	if n := len(tr.Unknown); n > 0 {
		t.line("  not collected: %s", plural(n, "fact"))
		pathWidth := 0
		for _, u := range tr.Unknown {
			pathWidth = max(pathWidth, width(clean(u.Path, 220)))
		}
		for _, u := range tr.Unknown {
			t.line("    %s  %s", pad(clean(u.Path, 220), pathWidth), clean(u.Reason, tableTextMax))
		}
	}
	if n := len(tr.DetectionsFailed); n > 0 {
		t.line("  failed: %s could not be evaluated on this target", plural(n, "detection"))
		t.skipped("    ", tr.DetectionsFailed)
	}

	t.tried(tr.Tried)

	listed := slices.DeleteFunc(sortedFindings(tr.Findings), func(f *model.Finding) bool { return f.Kind == model.FindingRows })
	switch {
	case len(listed) > 0:
		t.blank()
		t.row(findingColumns, widths)
		for _, f := range listed {
			t.row(findingCells(f), widths)
			t.details(f)
		}
		t.blank()
	case tr.Error != "":
		t.line("  findings: none, because the target was not scanned")
	case len(tr.Findings) > 0: // all of them are below
	default:
		t.line("  findings: none listed")
	}
	if len(listed) < len(tr.Findings) {
		if len(listed) == 0 {
			t.blank()
		}
		if !hasToFix(tr) {
			t.updates(Updates(tr.Findings))
		}
		t.places(tr.Findings)
		t.patches(tr.Findings)
		t.undetermined(tr.Findings)
		if !t.opts.All {
			t.line("  There is one line for each thing to fix. Use --all, or the JSON report, for every CVE.")
		}
	}
	t.conditions(tr)
	t.threats(tr.Findings)
	t.inventory(tr)
	if tr.Error == "" || tr.Counts.Total() > 0 {
		t.line("  counts: %s", counts(tr.Counts))
	}
}

// threats writes, for every finding whose CVE a threat report proves to be
// exploited, what the report says and where it is. The CISA catalogue is named
// beside it when it has the CVE, because each of the two speaks for itself.
func (t *table) threats(findings []model.Finding) {
	list := slices.DeleteFunc(sortedFindings(findings), func(f *model.Finding) bool { return len(f.ThreatReports) == 0 })
	if len(list) == 0 {
		return
	}
	t.line("  exploitation: threat reports prove it for %s", plural(len(list), "finding"))
	for _, f := range list {
		for _, r := range f.ThreatReports {
			t.line("    %s  %s", clean(f.ID, 64), clean(r.Statement(), 2*tableTextMax))
			t.line("      %s", clean(r.URL, 2048))
		}
		if f.Exploited != nil {
			t.line("      CISA list of known exploited vulnerabilities: added %s", clean(f.Exploited.Added, 32))
		}
	}
	t.blank()
}

// hasToFix reports whether a report has the list of things to fix. One of an older engine
// has none, and its findings are grouped here.
func hasToFix(tr *model.TargetReport) bool { return len(tr.ToFix) > 0 }

// toFixFirst writes the list right below the system, and says at once when it is not all.
func (t *table) toFixFirst(tr *model.TargetReport) {
	if !hasToFix(tr) {
		return
	}
	t.toFix(tr)
	if len(tr.Incomplete) > 0 {
		t.line("  The checks do not cover everything here. The reasons stand below, behind INCOMPLETE.")
	}
}

// tried writes what the real tests found out, open doors first.
func (t *table) tried(list []model.Tried) {
	if len(list) == 0 {
		return
	}
	t.line("  real tests: %d", len(list))
	for _, x := range list {
		unread := ""
		if !x.Reviewed {
			unread = ", made automatically and not reviewed"
		}
		text := x.Text
		if x.Result == model.TryNotChecked {
			text = x.Reason
		}
		t.line("    %s  %s (test %s%s)", tryWords[x.Result], clean(text, tableTextMax), clean(x.Test, 64), unread)
		if x.Result != model.TryNotChecked {
			t.line("      tried as %s, from %s, at %s", clean(x.As, 200), clean(x.From, 200), clean(x.To, 300))
			if x.Doubt != "" {
				t.line("      %s", clean(x.Doubt, 200))
			}
		}
		flaws := x.Flaws
		more := ""
		if len(flaws) > 5 {
			more = fmt.Sprintf(" and %d more", len(flaws)-5)
			flaws = flaws[:5]
		}
		t.line("      for %s%s", clean(strings.Join(flaws, ", "), tableTextMax), more)
	}
}

// tryWords are the results as the table writes them, of one width.
var tryWords = map[model.TryResult]string{model.TryOpen: "OPEN       ", model.TryShut: "shut       ", model.TryNotChecked: "not checked"}

// updates writes the findings grouped by what ends them.
func (t *table) updates(groups []*Update) {
	sure := slices.DeleteFunc(slices.Clone(groups), func(u *Update) bool { return u.Potential })
	t.classes(sure)
	if maybe := groups[len(sure):]; len(maybe) > 0 { // Updates puts them behind the others
		t.line("  POSSIBLE ONLY, because nobody has approved the identity of what gave the version, or because no running process is known to use the library:")
		t.classes(maybe)
	}
}

func (t *table) classes(groups []*Update) {
	for _, class := range fixClasses {
		var list []*Update
		ids := map[string]bool{}
		services := map[string]bool{}
		for _, u := range groups {
			if u.Class != class {
				continue
			}
			list = append(list, u)
			for _, f := range u.Findings {
				ids[f.ID] = true
			}
			services[clean(u.Subscription, 64)] = true
		}
		if len(list) == 0 {
			continue
		}
		columns := updateColumns
		switch class {
		case FixUpdate:
			t.line("  updates: %s would end %s", plural(len(list), "update"), plural(len(ids), "finding"))
			if slices.ContainsFunc(list, func(u *Update) bool { return u.Versions > 1 }) {
				t.line("  Where UPDATE TO is a number of versions, nobody can say which one of them is the highest. Take the newest version of the maker, or --all for the version of each finding.")
			}
		case FixBranch:
			columns = branchColumns
			t.line("  no repair for the installed branch: %s in %s. Move to a newer branch, and there to its newest version", plural(len(ids), "finding"), plural(len(list), "package"))
		case FixSubscription:
			names := make([]string, 0, len(services))
			for s := range services {
				names = append(names, s)
			}
			sort.Strings(names)
			t.line("  only with a subscription (%s): %s in %s", strings.Join(names, ", "), plural(len(ids), "finding"), plural(len(list), "package"))
		case FixNone:
			columns = openColumns
			t.line("  no fix published: %s in %s", plural(len(ids), "finding"), plural(len(list), "package"))
		}
		rows := [][]string{columns}
		above := ""
		for _, u := range list {
			name := clean(u.Source, 128)
			if u.Module != "" {
				name += " (" + clean(u.Module, 129) + ")"
			}
			if u.Above {
				above = clean(u.Subscription, 64)
			}
			cells := []string{dash(clean(string(u.Priority), 32)), name, dash(clean(u.InstalledVersion, 64)), updateTo(u), fmt.Sprint(len(u.Findings)), fmt.Sprint(u.KEV)}
			if class == FixNone {
				cells = append(cells[:3], cells[4:]...)
			}
			rows = append(rows, cells)
		}
		widths := make([]int, len(columns))
		for _, cells := range rows {
			for i, c := range cells {
				widths[i] = max(widths[i], width(c))
			}
		}
		for i, cells := range rows {
			t.row(cells, widths)
			if t.opts.All && i > 0 {
				t.members(list[i-1])
			}
		}
		if above != "" {
			t.line("  Where the newest build is named and no version, the installed one is above the first version with the fix. It came out for everybody and does not have it. Its number says nothing.")
		}
		t.blank()
	}
}

// updateTo names the version that ends a group. Several that cannot be compared are not cut in the
// middle: the one that is needed could be missing.
func updateTo(u *Update) string {
	if u.Unread && u.FixedVersion != "" {
		return versionOf(u) + " (not reviewed)"
	}
	return versionOf(u)
}

func versionOf(u *Update) string {
	if u.Above { // the fixed version is below the installed one, and no update leads there
		return "newest build of " + clean(u.Subscription, 64)
	}
	if text := dash(clean(u.FixedVersion, 1<<12)); u.Versions < 2 {
		return clean(text, 64)
	} else if width(text) <= 40 {
		return text
	}
	return fmt.Sprintf("%d versions", u.Versions)
}

// listMost is how many lines a list below the updates has without --all.
const listMost = 10

// places writes where the programs and libraries are that no package manager installed.
// Two installations of one version are one line of the updates, and somebody has to find both.
func (t *table) places(findings []model.Finding) {
	var list []string
	for i := range findings {
		for _, p := range findings[i].Affected {
			if s := clean(p.Source, 128) + " " + clean(p.InstalledVersion, 64) + " in " + clean(p.Place, tableTextMax); p.Place != "" && !slices.Contains(list, s) {
				list = append(list, s)
			}
		}
	}
	sort.Strings(list)
	t.list("outside of packages", list)
}

// patches writes the repairs that leave the version as it was, and that nobody could look
// for. A person who knows that one is in place can set these findings aside.
func (t *table) patches(findings []model.Finding) {
	ids := map[string][]string{}
	for i := range findings {
		f := &findings[i]
		for _, u := range f.Unless {
			key := clean(f.Package, 128) + ": " + clean(u.Patch, 256)
			if u.Where != "" {
				key += " (" + clean(u.Where, tableTextMax) + ")"
			}
			ids[key] = append(ids[key], clean(f.ID, 64))
		}
	}
	list := make([]string, 0, len(ids))
	for key, all := range ids {
		list = append(list, key+" ends "+plural(len(all), "finding"))
	}
	sort.Strings(list)
	t.list("affected, unless one of these patches is in place", list)
}

func (t *table) list(title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	t.line("  %s:", title)
	for i, s := range lines {
		if i == listMost && !t.opts.All {
			t.line("    and %d more", len(lines)-i)
			break
		}
		t.line("    %s", s)
	}
	t.blank()
}

// undetermined writes the CVEs about which the feeds give no answer for this
// target, by package and with the reason. They are neither affected nor clean,
// so no update ends them.
func (t *table) undetermined(findings []model.Finding) {
	ids, attacked := map[string][]string{}, map[string][]string{}
	why := map[string][]string{}
	n := 0
	for i := range findings {
		if f := &findings[i]; f.Kind == model.FindingRows && f.Verdict == model.VerdictVersionUnknown {
			key := clean(f.Package, 128) + " " + clean(f.InstalledVersion, 64)
			ids[key] = append(ids[key], clean(f.ID, 64))
			if f.KEV {
				attacked[key] = append(attacked[key], clean(f.ID, 64))
			}
			if len(f.Notes) > 0 {
				if s := clean(f.Notes[0], 2*tableTextMax); !slices.Contains(why[key], s) {
					why[key] = append(why[key], s)
				}
			}
			n++
		}
	}
	if n == 0 {
		return
	}
	t.line("  undetermined: %s, and the data does not say whether this target has the flaw", plural(n, "CVE"))
	packages := make([]string, 0, len(ids))
	for p := range ids {
		packages = append(packages, p)
	}
	sort.Strings(packages)
	const most = 10
	for _, p := range packages {
		// Those that somebody attacks are all named: a person has to look at each of them.
		if list := attacked[p]; len(list) > 0 {
			slices.Reverse(list)
			t.line("    %s: ATTACKED (KEV): %s", p, strings.Join(list, ", "))
		}
		list, more := slices.DeleteFunc(slices.Clone(ids[p]), func(id string) bool { return slices.Contains(attacked[p], id) }), ""
		slices.Reverse(list) // the newest first
		if len(list) > most && !t.opts.All {
			list, more = list[:most], fmt.Sprintf(" and %d more", len(list)-most)
		}
		if len(list) > 0 {
			t.line("    %s: %s%s", p, strings.Join(list, ", "), more)
		}
		for _, s := range why[p] {
			t.line("      %s", s)
		}
	}
	t.blank()
}

// members writes one line per finding of an update.
func (t *table) members(u *Update) {
	idWidth, fixWidth := 0, 0
	for _, f := range u.Findings {
		idWidth = max(idWidth, width(clean(f.ID, 64)))
		fixWidth = max(fixWidth, width(clean(u.Fixed(f), 64)))
	}
	for _, f := range u.Findings {
		text := pad(clean(string(f.Priority), 32), 8) + "  " + pad(clean(f.ID, 64), idWidth)
		if u.Class != FixNone {
			text += "  " + pad(clean(u.Fixed(f), 64), fixWidth)
		}
		if f.KEV {
			text += "  KEV"
		}
		for _, r := range f.ThreatReports {
			text += "  " + clean(r.Report, 64)
		}
		if f.Verdict != model.VerdictExposed {
			text += "  " + clean(string(f.Verdict), 32)
		}
		t.line("      %s  %s", text, clean(f.Title, tableTextMax))
	}
}

func (t *table) footer(r *model.Report) {
	var total model.Counts
	failed := 0
	for i := range r.Targets {
		total.Merge(r.Targets[i].Counts)
		if r.Targets[i].Error != "" {
			failed++
		}
	}
	t.blank()
	t.line("summary: %s, %d failed", plural(len(r.Targets), "target"), failed)
	t.line("counts: %s", counts(total))
	for i := range r.Targets {
		if tr := &r.Targets[i]; tr.Error != "" {
			t.line("not scanned: %s: %s", dash(clean(tr.Target, tableTextMax)), clean(tr.Error, tableTextMax))
		}
	}
	if n := len(r.Content.DetectionsSkipped); n > 0 {
		t.line("skipped: %s could not be loaded from the content", plural(n, "detection"))
		t.skipped("  ", r.Content.DetectionsSkipped)
	}
	for _, b := range r.Content.Bundles {
		if n := len(b.Skipped); n > 0 {
			t.line("skipped: %s of %s", plural(n, "line"), clean(b.Path, 256))
			for _, l := range b.Skipped {
				t.line("  line %d  %s  %s", l.Line, dash(clean(l.Name, 128)), clean(orNoReason(l.Reason), tableTextMax))
			}
		}
	}
}

// skipped lists detections that were not loaded or not evaluated.
func (t *table) skipped(indent string, list []model.SkippedDetection) {
	idWidth := 0
	for _, s := range list {
		idWidth = max(idWidth, width(dash(clean(s.ID, 128))))
	}
	for _, s := range list {
		reason := clean(s.Reason, tableTextMax)
		if reason == "" {
			reason = noReason
		}
		if s.Path != "" {
			reason += " (" + clean(s.Path, 256) + ")"
		}
		t.line("%s%s  %s", indent, pad(dash(clean(s.ID, 128)), idWidth), reason)
	}
}

// row writes one table row. The last column is not padded.
func (t *table) row(cells []string, widths []int) {
	var b strings.Builder
	b.WriteString("  ")
	for i, c := range cells {
		if i == len(cells)-1 {
			b.WriteString(c)
			break
		}
		b.WriteString(pad(c, widths[i]))
		b.WriteString("  ")
	}
	t.line("%s", b.String())
}

// details writes the indented lines under a finding row.
func (t *table) details(f *model.Finding) {
	const in = "      "
	t.line("%stitle: %s", in, dash(clean(f.Title, tableTextMax)))
	if f.Severity.Label != "" && f.Severity.Label != f.Priority {
		t.line("%sseverity: %s", in, clean(string(f.Severity.Label), 32))
	}
	if f.Lowering != "" {
		t.line("%slowering: %s", in, clean(f.Lowering, tableTextMax))
	}
	if f.Confidence != "" && f.Confidence != model.ConfidenceLocal {
		t.line("%sconfidence: %s", in, clean(string(f.Confidence), 32))
	}
	if len(f.MissingFacts) > 0 {
		t.line("%smissing facts: %s", in, clean(strings.Join(f.MissingFacts, ", "), tableTextMax))
	}
	if len(f.MitigationsApplied) > 0 {
		t.line("%smitigations applied: %s", in, clean(strings.Join(f.MitigationsApplied, ", "), tableTextMax))
	}
	for _, x := range f.Tried {
		if x.Result != model.TryNotChecked {
			unread := ""
			if !x.Reviewed {
				unread = ", made automatically and not reviewed"
			}
			t.line("%stried: %s, %s (%s%s)", in, x.Result, clean(x.Text, tableTextMax), clean(x.Test, 64), unread)
		}
	}
	for _, n := range f.Notes {
		t.line("%snote: %s", in, clean(n, tableTextMax))
	}
	for i, e := range f.Evidence {
		if i == tableEvidenceMax {
			t.line("%sevidence: %d more in the JSON report", in, len(f.Evidence)-i)
			break
		}
		t.line("%sevidence: %s = %s", in, clean(e.Path, 200), value(e.Value))
	}
}

func findingCells(f *model.Finding) []string {
	kev, reviewed := "no", "NO"
	if f.KEV {
		kev = "yes"
	}
	switch {
	case f.Reviewed:
		reviewed = "yes"
	case f.Kind == model.FindingPlatform:
		reviewed = "-" // a table of dates, there is nothing to review
	}
	return []string{
		dash(clean(string(f.Priority), 32)),
		dash(clean(f.ID, 64)),
		dash(clean(string(f.Verdict), 32)),
		dash(clean(string(f.Basis), 32)),
		dash(clean(f.Package, 64)),
		dash(clean(f.InstalledVersion, 64)),
		dash(clean(f.FixedVersion, 64)),
		dash(clean(string(f.Tier), 8)),
		kev,
		reviewed,
	}
}

// columnWidths returns the width of every finding column over the whole
// report, so the tables of all targets line up.
func columnWidths(r *model.Report) []int {
	widths := make([]int, len(findingColumns))
	for i, h := range findingColumns {
		widths[i] = width(h)
	}
	for i := range r.Targets {
		for j := range r.Targets[i].Findings {
			if r.Targets[i].Findings[j].Kind == model.FindingRows {
				continue
			}
			for k, c := range findingCells(&r.Targets[i].Findings[j]) {
				widths[k] = max(widths[k], width(c))
			}
		}
	}
	return widths
}

// sortedFindings orders findings for display without touching the report:
// highest priority first, then the more urgent verdict, then what is known to
// be exploited, whoever says so, then the id.
func sortedFindings(findings []model.Finding) []*model.Finding {
	out := make([]*model.Finding, len(findings))
	for i := range findings {
		out[i] = &findings[i]
	}
	order := map[model.Verdict]int{}
	for i, v := range model.Verdicts() {
		order[v] = i
	}
	rank := func(v model.Verdict) int {
		if i, ok := order[v]; ok {
			return i
		}
		return len(order)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := urgency(a.Priority, a.KnownExploited()), urgency(b.Priority, b.KnownExploited()); ra != rb {
			return ra > rb
		}
		if va, vb := rank(a.Verdict), rank(b.Verdict); va != vb {
			return va < vb
		}
		if ea, eb := a.KnownExploited(), b.KnownExploited(); ea != eb {
			return ea
		}
		return a.ID < b.ID
	})
	return out
}

// counts renders the counts line: every verdict, most urgent first.
func counts(c model.Counts) string {
	parts := make([]string, 0, 7)
	for _, v := range model.Verdicts() {
		parts = append(parts, fmt.Sprintf("%s %d", v, c.Get(v)))
	}
	return strings.Join(parts, ", ")
}

// value renders one evidence value as compact JSON, cut to tableValueMax.
func value(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "(not shown)"
	}
	return clean(string(raw), tableValueMax)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

// age renders a content age in the two largest units.
func age(seconds *int64) string {
	if seconds == nil {
		return "unknown"
	}
	s := max(*seconds, 0)
	d, h, m := s/86400, s%86400/3600, s%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm", m)
	}
	return fmt.Sprintf("%ds", s)
}

// compared says how much of a target the rows were held against.
func compared(tr *model.TargetReport) string {
	n := tr.RowData.Packages
	if s := tr.FactsSummary; s != nil && s.OS != nil && (s.Device != nil || (&model.Facts{OS: s.OS}).IsWindows()) {
		if n == 1 {
			return "1 system or program"
		}
		return fmt.Sprintf("%d systems and programs", n)
	}
	return plural(n, "source package")
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func width(s string) int { return utf8.RuneCountInString(s) }

func pad(s string, w int) string {
	if n := w - width(s); n > 0 {
		return s + strings.Repeat(" ", n)
	}
	return s
}

// clean makes text safe for a terminal and keeps it on one line: every
// character that is not printable becomes "?", line breaks, tabs and runs of
// spaces become one space, and text longer than limit characters is cut and
// ends in "...".
func clean(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case unicode.IsSpace(r):
			r = ' '
		case (r == utf8.RuneError && size <= 1) || !unicode.IsPrint(r):
			r = '?'
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if utf8.RuneCountInString(out) <= limit {
		return out
	}
	n := 0
	for i := range out {
		if n == limit {
			return out[:i] + "..."
		}
		n++
	}
	return out
}
