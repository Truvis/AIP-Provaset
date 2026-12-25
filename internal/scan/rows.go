package scan

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/kernels"
	"provaset/internal/model"
	"provaset/internal/rows"
)

// kernelMatters reports whether the kernel fact can change a result: a kernel
// is installed, and rows for the release or a detection say something about
// kernels.
func (s *scanner) kernelMatters(facts *model.Facts) bool {
	if facts.OS == nil || facts.Kernel != nil || !kernels.Installed(facts.Pkg) {
		return false
	}
	if s.data.Covers(facts.OS) {
		return true
	}
	for _, det := range s.dets {
		for _, r := range det.Applicability.Rows {
			if r.Distro == facts.OS.ID && kernels.IsSource(r.Ecosystem, r.Package) {
				return true
			}
		}
	}
	return false
}

// results brings the answers of single detections and of the feed data for
// one target together.
type results struct {
	data  *rows.Data
	facts *model.Facts
	rows  *rows.HostResult
	// done holds the CVEs a detection has answered.
	done     map[string]bool
	findings []model.Finding
	counts   model.Counts
	// without corrects the number of CVEs without a row: a detection may
	// know one the feeds do not mention, or decide one they leave open.
	without int
}

func newResults(data *rows.Data, facts *model.Facts) *results {
	return &results{data: data, facts: facts, rows: data.Host(facts), done: map[string]bool{}}
}

func (r *results) add(f *model.Finding) {
	r.counts.Add(f.Verdict)
	if f.Verdict.Listed() {
		r.findings = append(r.findings, *f)
	}
}

// detection adds the result of one single detection. The detection decides
// about the packages it has rows for on this platform. When the feed data has
// an affected row for another package, the CVE is affected there too, and the
// more urgent of the two answers is the finding.
func (r *results) detection(det *model.Detection, f *model.Finding) {
	r.data.Mark(f)
	r.done[det.ID] = true
	except := r.decidedBy(det)
	state := r.rows.State(det.ID, except)
	open := r.rows.WithoutRow(det.ID)
	switch {
	case state == rows.Affected, state == rows.Undetermined:
		r.add(r.merged(det, f, r.data.Finding(r.rows, det.ID, except)))
	case state == rows.NotAffected && (f.NoStatement || f.Verdict == model.VerdictNotApplicable):
		// The detection says nothing about the target and the feed does.
		f.Verdict, f.Basis = model.VerdictNotAffected, model.BasisVersion
		r.add(f)
	case f.NoStatement && r.data.Complete(r.facts.OS):
		// The feed was read in full and makes no statement either: counted
		// and not listed.
		if !open {
			r.without++
		}
		return
	default:
		r.add(f)
	}
	if open && f.Verdict != model.VerdictNotApplicable && !f.NoStatement {
		r.without--
	}
}

// decidedBy returns the installed source packages that a detection has rows
// for on this platform. A row of a module stream is about packages of that
// stream only.
func (r *results) decidedBy(det *model.Detection) map[string]bool {
	os := r.facts.OS
	if os == nil {
		return nil
	}
	out := map[string]bool{}
	for _, row := range det.Applicability.Rows {
		if row.Ecosystem == model.EcosystemProduct || row.Distro != os.ID || !model.ReleaseMatches(row.Release, os.VersionID) {
			continue
		}
		for name, p := range r.facts.Pkg {
			source, _ := kernels.Alias(p.EffectiveSource(name), "")
			named := source
			if row.PackageKind == model.PackageBinary {
				named = name
			}
			if named == row.Package && p.Module == row.Module {
				out[source] = true
			}
		}
	}
	return out
}

// merged makes one finding of the answer of a detection and that of a row for
// another package. The row says affected, or that the feed has no answer.
func (r *results) merged(det *model.Detection, f, row *model.Finding) *model.Finding {
	if row == nil {
		return f
	}
	order := model.Verdicts()
	if f.Verdict.Listed() && !f.NoStatement && slices.Index(order, f.Verdict) <= slices.Index(order, row.Verdict) {
		if len(row.Affected) > 0 {
			f.Notes = append(f.Notes, "the feed data lists more affected packages: "+names(row.Affected)+". "+row.Review)
			f.Affected = append(f.Affected, row.Affected...)
		} else {
			f.Notes = append(f.Notes, row.Notes...)
		}
		return f
	}
	// The row is more urgent. It knows nothing about conditions, so the
	// answer of the detection for its own packages goes along.
	row.Title, row.Severity, row.Priority = f.Title, f.Severity, f.Severity.Label
	for _, ref := range f.References {
		if !slices.Contains(row.References, ref) {
			row.References = append(row.References, ref)
		}
	}
	if f.Verdict.Listed() && !f.NoStatement {
		what := f.Package
		if what == "" {
			what = "its packages"
		}
		about := names(row.Affected)
		if about == "" {
			about = row.Package + " " + row.InstalledVersion
		}
		row.Notes = append(row.Notes, fmt.Sprintf("the detection for %s says %s for %s. This finding is about %s, for which it has no row", det.ID, f.Verdict, what, about))
		row.Affected = append(row.Affected, f.Affected...)
	}
	return row
}

func names(list []model.AffectedPackage) string {
	var out []string
	for _, p := range list {
		out = append(out, p.Source+" "+p.InstalledVersion)
	}
	const most = 10
	if len(out) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(out[:most], ", "), len(out)-most)
	}
	return strings.Join(out, ", ")
}

// finish adds the CVEs that only the feed data knows and the finding about
// the release, and writes everything into the target report.
func (r *results) finish(tr *model.TargetReport, now time.Time) {
	for _, id := range r.rows.IDs() {
		if !r.done[id] {
			r.add(r.data.Finding(r.rows, id, nil))
		}
	}
	for _, id := range r.rows.Clean() {
		if !r.done[id] {
			r.counts.Add(model.VerdictNotAffected)
		}
	}
	affected, undetermined, notAffected, without := r.rows.Counts()
	tr.RowData = &model.RowData{
		Files: r.rows.Files, Packages: r.rows.Packages,
		CVEsAffected: affected, CVEsUndetermined: undetermined, CVEsNotAffected: notAffected, CVEsWithoutRow: without + r.without,
		NotChecked: r.rows.NotChecked,
	}
	tr.Incomplete = r.rows.Incomplete
	if f := r.data.PlatformFinding(r.facts, now); f != nil {
		r.add(f)
		tr.Incomplete = append(tr.Incomplete, f.Title+": later flaws are not in the feeds")
	}
	slices.SortStableFunc(r.findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Findings, tr.Counts = r.findings, r.counts
}
