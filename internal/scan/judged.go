package scan

import (
	"fmt"
	"slices"
	"strings"

	"provaset/internal/makers"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/windows"
)

// judged brings together what rows of format 1.2 say about one target: about Windows
// itself, about the system of a device, and about programs and libraries that are no
// packages of a distribution. A Linux host has only the last ones, and results.join puts
// them beside its packages.
type judged struct {
	s        *scanner
	findings map[string]*model.Finding
	good     map[string]bool // CVEs that something has the repair for, when nothing else has them
	files    []string
	looked   int // systems and programs that were compared
	// notChecked and incomplete go into the report.
	notChecked []model.NotChecked
	incomplete []string
}

func newJudged(s *scanner) *judged {
	return &judged{s: s, findings: map[string]*model.Finding{}, good: map[string]bool{}}
}

func (j *judged) say(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(j.incomplete, text) {
		j.incomplete = append(j.incomplete, text)
	}
}

func (j *judged) open(what, why string) {
	n := model.NotChecked{Package: what, Reason: why}
	if !slices.Contains(j.notChecked, n) {
		j.notChecked = append(j.notChecked, n)
	}
}

func (j *judged) used(path string) {
	if !slices.Contains(j.files, path) {
		j.files = append(j.files, path)
	}
}

// add takes one finding. Two installations can have one flaw, and it is one finding then.
func (j *judged) add(f *model.Finding) {
	if have := j.findings[f.ID]; have != nil {
		f = joined(have, f)
	}
	j.findings[f.ID] = f
}

// joined makes one finding of two about the same flaw. The more urgent one is it, and
// it names what the other one is about.
func joined(a, b *model.Finding) *model.Finding {
	order := model.Verdicts()
	if slices.Index(order, b.Verdict) < slices.Index(order, a.Verdict) {
		a, b = b, a
	}
	for _, p := range b.Affected {
		if !slices.Contains(a.Affected, p) {
			a.Affected = append(a.Affected, p)
		}
	}
	for _, n := range b.Notes {
		if !slices.Contains(a.Notes, n) {
			a.Notes = append(a.Notes, n)
		}
	}
	for _, u := range b.Unless {
		if !slices.Contains(a.Unless, u) {
			a.Unless = append(a.Unless, u)
		}
	}
	for _, r := range b.References {
		if !slices.Contains(a.References, r) {
			a.References = append(a.References, r)
		}
	}
	for _, e := range b.Evidence {
		if !slices.ContainsFunc(a.Evidence, func(x model.FactValue) bool { return x.Path == e.Path && x.Value == e.Value }) {
			a.Evidence = append(a.Evidence, e)
		}
	}
	return a
}

// windows decides the flaws of Windows itself.
func (j *judged) windows(facts *model.Facts) {
	file, l := j.s.data.Windows(facts.OS)
	r := windows.Decide(file, facts, windows.Proven)
	j.incomplete = append(j.incomplete, r.Incomplete...)
	if r.Kind == "" {
		j.open("windows", r.Incomplete[0])
		return
	}
	j.used(l.File.Entry.Path)
	if l.Status != model.BundleCurrent {
		j.say("the row data %s is from %s, because the newer file was refused: %s", l.File.Entry.Path, l.File.Entry.FeedTime.UTC().Format("2006-01-02"), l.Reason)
	}
	j.looked++
	if r.Held > 0 {
		j.open("windows", fmt.Sprintf("the build has the repairs of %d CVEs, and %s", r.Held, r.HeldWhy))
	}
	for _, f := range file.Findings(r, facts.OS) {
		id, _ := rows.ParseCVE(f.ID)
		if j.s.data.TakenBack(l.File.Entry, r.Kind, id) {
			continue
		}
		f.Review = rows.Review(l.File.Entry)
		j.s.data.Describe(f)
		j.add(f)
	}
	for _, id := range r.NotAffected {
		j.good[id.String()] = true
	}
	j.say("%s", rows.NoOpenText(facts.OS.PrettyName))
}

// system decides the flaws of the system of a device, or of another system whose maker
// names versions.
func (j *judged) system(facts *model.Facts) {
	os := facts.OS
	what := os.PrettyName
	if what == "" {
		what = os.ID
	}
	m := j.s.data.System(os.ID)
	if m == nil {
		why := "there is no row data for " + what + ": its flaws were not checked"
		j.say("%s", why)
		j.open(os.ID, why)
		return
	}
	if os.VersionID == "" {
		why := "nothing was compared: the version of " + what + " is not known" + reasonOf(facts, "device.version", "device", model.UnknownOS)
		j.say("%s", why)
		j.open(os.ID, why)
		return
	}
	j.looked++
	evidence := []model.FactValue{{Path: "os.id", Value: os.ID}, {Path: "os.version_id", Value: os.VersionID}}
	confidence, approved := model.ConfidenceLocal, true
	q := makers.Question{Version: os.VersionID}
	if d := facts.Device; d != nil {
		q.Patches = d.Hotfixes
		for _, v := range []model.FactValue{{Path: "device.model", Value: d.Model}, {Path: "device.build", Value: d.Build}} {
			if v.Value != "" {
				evidence = append(evidence, v)
			}
		}
		evidence = append(evidence, model.FactValue{Path: "device.read", Value: d.Read}, model.FactValue{Path: "device.approved", Value: d.Approved})
		if approved = d.Approved || d.Read == model.ReadDocument; !approved {
			confidence = model.ConfidenceRemoteBuild
		} else if d.Read == model.ReadSNMP || d.Read == model.ReadAPI {
			confidence = model.ConfidenceVendorAPI
		}
	}
	held := j.compare(m, os.ID, what, q, func(f *model.Finding) {
		f.Evidence, f.Confidence = slices.Clone(evidence), confidence
		if !approved && f.Verdict == model.VerdictExposed {
			f.Verdict = model.VerdictPotential
			f.Notes = append(f.Notes, "nobody has approved the identity of the device that gave this version")
		}
	}, approved)
	if !m.NamesOpen() {
		j.say("%s", rows.NoOpenText(what))
	}
	if held > 0 {
		why := fmt.Sprintf("by its version it has the repairs of %d CVEs. They are not called \"not affected\", because nobody has approved the identity of the device that gave the version", held)
		j.say("%s", why)
		j.open(os.ID, why)
	}
}

// compare asks one file about one system, program or library. finish completes each
// finding. With clears false nothing is "not affected", and the number of the flaws that
// would be is returned.
func (j *judged) compare(m *rows.Maker, name, title string, q makers.Question, finish func(*model.Finding), clears bool) (held int) {
	said, known, err := m.Judge(name, q)
	if text := m.Caveat(); text != "" {
		j.say("%s", text)
	}
	if err != nil {
		j.open(name, err.Error())
		j.say("%s was not compared: %s", title, err)
		return 0
	}
	if !known {
		return 0
	}
	j.used(m.File.Entry.Path)
	for _, s := range said {
		if s.Answer == makers.Good {
			if clears {
				j.good[s.ID.String()] = true
			} else {
				held++
			}
			continue
		}
		f := j.s.data.MakerFinding(m, name, title, q.Version, s)
		finish(f)
		j.s.data.Describe(f)
		f.Normalize()
		j.add(f)
	}
	return held
}

// parts decides the flaws of programs and libraries that are no packages.
func (j *judged) parts(facts *model.Facts) {
	system := "linux"
	switch {
	case facts.IsWindows():
		system = "windows"
	case facts.OS != nil && facts.OS.ID == "macos":
		system = "macos"
	}
	var kbs []string
	if facts.WinUpdate != nil {
		for _, kb := range facts.WinUpdate.KB {
			kbs = append(kbs, strings.TrimPrefix(kb.ID, "KB"))
		}
	}
	var silent []string // programs whose rows name no flaw without a repair
	for _, p := range facts.Parts {
		if p.Package != "" {
			continue // the rows of the distribution decide about its files
		}
		title := p.Name
		if p.Place != "" {
			title += " in " + p.Place
		}
		if r, over := j.s.data.Retired(model.RetiredProgram, p.Name, j.s.started); over {
			f := rows.RetiredFinding(r, []model.FactValue{{Path: partPath(p, "name"), Value: p.Name}, {Path: partPath(p, "place"), Value: p.Place}})
			j.add(f)
		}
		files := j.s.data.About(p.Kind, p.Name)
		if len(files) == 0 {
			continue // nobody can say anything about it, and a reader need not have looked for it
		}
		if p.Version == "" {
			j.open(p.Name, title+": its version is not known: "+p.Why)
			j.say("the version of %s is not known: %s", title, p.Why)
			continue
		}
		j.looked++
		if !slices.ContainsFunc(files, (*rows.Maker).NamesOpen) && !slices.Contains(silent, p.Name) {
			silent = append(silent, p.Name)
		}
		for _, m := range files {
			j.compare(m, p.Name, title, makers.Question{Version: p.Version, Patches: p.Patches, System: system, Branch: p.Instance, KBs: kbs}, func(f *model.Finding) {
				f.Evidence = []model.FactValue{{Path: partPath(p, "version"), Value: p.Version}, {Path: partPath(p, "found"), Value: p.Found}}
				if p.Place != "" {
					f.Evidence = append(f.Evidence, model.FactValue{Path: partPath(p, "place"), Value: p.Place})
				}
				for i := range f.Affected {
					f.Affected[i].Place = p.Place
				}
				if p.Kind.Library() && (p.Open == nil || !*p.Open) {
					f.Confidence = model.ConfidenceLibraryOnDisk
					if f.Verdict == model.VerdictExposed {
						f.Verdict = model.VerdictPotential
						f.Notes = append(f.Notes, "no running process is known to use this library")
					}
				}
			}, true)
		}
	}
	if len(silent) > 0 {
		const most = 10
		if n := len(silent); n > most {
			silent = append(silent[:most], fmt.Sprintf("%d more", n-most))
		}
		j.say("%s", rows.NoOpenText(strings.Join(silent, ", ")))
	}
	for _, u := range facts.Unknown {
		if ref, ok := model.ParseUnknownPath(u.Path); ok && ref.Fact == model.FactParts {
			what := "programs and libraries outside of packages"
			if ref.Param != "" {
				what = "the kind " + ref.Param
			}
			if ref.Key != "" {
				what = ref.Key
			}
			j.open(what, u.Reason)
			j.say("nobody could look for %s: %s", what, u.Reason)
		}
	}
}

func partPath(p model.Part, field string) string {
	return "parts." + string(p.Kind) + "." + p.Name + "." + field
}

// retired adds the finding about a model that gets no security fixes any more.
func (j *judged) retired(facts *model.Facts) {
	if d := facts.Device; d != nil {
		if r, over := j.s.data.Retired(model.RetiredModel, d.Model, j.s.started); over {
			f := rows.RetiredFinding(r, []model.FactValue{{Path: "device.model", Value: d.Model}, {Path: "device.read", Value: d.Read}})
			if !d.Approved && d.Read != model.ReadDocument {
				f.Verdict, f.Confidence = model.VerdictPotential, model.ConfidenceRemoteBuild
			}
			j.add(f)
			j.say("%s: later flaws are not in the feeds", f.Title)
		}
	}
}

func reasonOf(facts *model.Facts, paths ...string) string {
	for _, p := range paths {
		for _, u := range facts.Unknown {
			if u.Path == p {
				return " (" + strings.TrimSuffix(u.Reason, ".") + ")"
			}
		}
	}
	return ""
}

// report writes everything into the report of a target that is no Linux host.
func (j *judged) report(tr *model.TargetReport) {
	// A flaw that one part has and another part has not is there.
	affected, open := 0, 0
	for _, f := range j.findings {
		tr.Findings = append(tr.Findings, *f)
		tr.Counts.Add(f.Verdict)
		switch {
		case f.Kind == model.FindingPlatform:
		case f.Verdict == model.VerdictVersionUnknown:
			open++
		default:
			affected++
		}
	}
	clean := 0
	for id := range j.good {
		if j.findings[id] == nil {
			tr.Counts.Add(model.VerdictNotAffected)
			clean++
		}
	}
	slices.SortStableFunc(tr.Findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Incomplete = append(tr.Incomplete, j.incomplete...)
	tr.RowData = &model.RowData{Files: j.files, Packages: j.looked, CVEsAffected: affected, CVEsUndetermined: open, CVEsNotAffected: clean, NotChecked: j.notChecked}
}

// later decides the findings that the caller knows from earlier scans and that this one
// does not list.
func (j *judged) later(found answers, earlier []Earlier) answers {
	seen := map[string]bool{}
	for _, r := range found {
		seen[r.DetectionID] = true
	}
	for _, e := range earlier {
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		r := Result{DetectionID: e.ID}
		switch {
		case j.good[e.ID]:
			r.Finding = repairedNow(e.ID)
		case len(j.notChecked) > 0:
			r.Reason = j.notChecked[0].Package + " could not be compared: " + j.notChecked[0].Reason
		default:
			r.Gone, r.Reason = true, "the content makes no statement about this flaw on this target any more, or what had it is not there any more"
		}
		found = append(found, r)
	}
	return found
}

func repairedNow(id string) *model.Finding {
	f := &model.Finding{ID: id, Title: id, Kind: model.FindingRows, Verdict: model.VerdictNotAffected, Basis: model.BasisVersion, Confidence: model.ConfidenceLocal,
		Severity: model.Severity{Label: model.LevelUnknown}, Priority: model.LevelUnknown, Tier: model.TierT2}
	f.Normalize()
	return f
}

// join puts the answers about programs and libraries beside those about the packages of a
// Linux host. One CVE counts once: a program can have a flaw that the package of the
// distribution with the same code has repaired.
func (r *results) join(j *judged, tr *model.TargetReport) {
	if len(j.findings)+len(j.good)+len(j.notChecked)+len(j.incomplete) == 0 {
		return
	}
	before := map[string]model.Verdict{}
	for id := range r.done {
		if said, ok := r.said[id]; ok && said.Finding != nil {
			before[id] = said.Finding.Verdict
		}
	}
	for _, id := range r.rows.Clean() {
		if !r.done[id] {
			before[id] = model.VerdictNotAffected
		}
	}
	at := map[string]int{}
	for i := range r.findings {
		at[r.findings[i].ID] = i
		before[r.findings[i].ID] = r.findings[i].Verdict
	}
	for id, f := range j.findings {
		i, both := at[id]
		if both {
			had := r.findings[i]
			r.findings[i] = *joined(&had, f)
			f = &r.findings[i]
		} else {
			r.findings = append(r.findings, *f)
		}
		if old, ok := before[id]; ok {
			r.counts.Take(old)
		}
		r.counts.Add(f.Verdict)
		switch {
		case f.Kind == model.FindingPlatform || both:
		case f.Verdict == model.VerdictVersionUnknown:
			tr.RowData.CVEsUndetermined++
		default:
			tr.RowData.CVEsAffected++
		}
	}
	for id := range j.good {
		if _, ok := before[id]; !ok && j.findings[id] == nil {
			r.counts.Add(model.VerdictNotAffected)
			tr.RowData.CVEsNotAffected++
		}
	}
	slices.SortStableFunc(r.findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Findings, tr.Counts = r.findings, r.counts
	tr.RowData.Files = append(tr.RowData.Files, j.files...)
	tr.RowData.NotChecked = append(tr.RowData.NotChecked, j.notChecked...)
	tr.Incomplete = append(tr.Incomplete, j.incomplete...)
	r.parts = j
}
