package scan

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"provaset/internal/makers"
	"provaset/internal/model"
	"provaset/internal/rows"
	"provaset/internal/windows"
)

// judged brings together what rows of format 1.3 say about one target: about Windows
// itself, about the system of a device, and about programs and libraries that are no
// packages of a distribution. A Linux host has only the last ones, and results.join puts
// them beside its packages.
type judged struct {
	s        *scanner
	findings map[string]*model.Finding
	// CVEs that the system, or a program or library, has the repair for.
	goodSystem, goodPart map[string]bool
	files                []string
	looked               int // systems and programs that were compared
	// notChecked and incomplete go into the report.
	notChecked []model.NotChecked
	incomplete []string
	// Why an earlier finding cannot end: about the system, about one program or library
	// by its name, and about all of them ("").
	openSystem string
	openPart   map[string]string
	// named is how many places stand in all findings, and left how many a finding leaves out.
	named int
	left  map[string]int
}

// Every account of a machine can put copies of a program into its own directories, and each
// copy has every flaw of the program. So a finding does not name all of them.
const (
	// maxVersions is how many versions of one program or library are compared, the lowest first.
	maxVersions = 100
	// maxNamed is how many places one finding names, and maxNamedAll how many all findings
	// name together. From then on each names only fewNamed.
	maxNamed    = 100
	maxNamedAll = 50_000
	fewNamed    = 5
	// maxProofs is how many values stand in the evidence of one finding.
	maxProofs = 15
)

func newJudged(s *scanner) *judged {
	return &judged{s: s, findings: map[string]*model.Finding{}, goodSystem: map[string]bool{}, goodPart: map[string]bool{}, openPart: map[string]string{}, left: map[string]int{}}
}

// clean returns the CVEs that something has the repair for and nothing has the flaw of.
func (j *judged) clean() (ids []string) {
	for _, good := range []map[string]bool{j.goodSystem, j.goodPart} {
		for id := range good {
			if j.findings[id] == nil && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (j *judged) say(format string, args ...any) {
	if text := fmt.Sprintf(format, args...); !slices.Contains(j.incomplete, text) {
		j.incomplete = append(j.incomplete, text)
	}
}

// notSystem and notPart note what could not be compared.
func (j *judged) notSystem(what, why string) {
	if j.openSystem == "" {
		j.openSystem = why
	}
	j.open(what, why)
}

func (j *judged) notPart(name, what, why string) {
	if j.openPart[name] == "" {
		j.openPart[name] = why
	}
	j.open(what, why)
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
	had := 0
	if have := j.findings[f.ID]; have != nil {
		had = len(have.Affected)
		f = joined(have, f)
	}
	most := maxNamed
	if j.named > maxNamedAll {
		most = fewNamed
	}
	if n := len(f.Affected); n > max(most, had) {
		j.left[f.ID] += n - max(most, had)
		f.Affected = f.Affected[:max(most, had)]
	}
	if len(f.Evidence) > maxProofs {
		f.Evidence = f.Evidence[:maxProofs]
	}
	j.named += len(f.Affected) - had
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
		j.notSystem("windows", r.Incomplete[0])
		return
	}
	j.used(l.File.Entry.Path)
	if l.Status != model.BundleCurrent {
		j.say("the version data %s is from %s, because the newer file was refused: %s", l.File.Entry.Path, l.File.Entry.FeedTime.UTC().Format("2006-01-02"), l.Reason)
	}
	j.looked++
	if r.Held > 0 {
		j.notSystem("windows", fmt.Sprintf("the build has the repairs of %d CVEs, and %s", r.Held, r.HeldWhy))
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
		j.goodSystem[id.String()] = true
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
		why := "there is no version data for " + what + ": its flaws were not checked"
		j.say("%s", why)
		j.notSystem(os.ID, why)
		return
	}
	if os.VersionID == "" {
		why := "nothing was compared: the version of " + what + " is not known" + reasonOf(facts, "device.version", "device", model.UnknownOS)
		j.say("%s", why)
		j.notSystem(os.ID, why)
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
		if approved = d.Trusted(); !approved {
			confidence = model.ConfidenceRemoteBuild
		} else if d.Read == model.ReadSNMP || d.Read == model.ReadAPI {
			confidence = model.ConfidenceVendorAPI
		}
	}
	held, why := j.compare(m, os.ID, what, q, j.goodSystem, func(f *model.Finding) {
		f.Evidence, f.Confidence = slices.Clone(evidence), confidence
		if !approved && f.Verdict == model.VerdictExposed {
			f.Verdict = model.VerdictPotential
			f.Notes = append(f.Notes, "nobody has approved the identity of the device that gave this version")
		}
	}, approved)
	if why != "" {
		j.notSystem(os.ID, why)
	}
	if !m.NamesOpen(os.ID) {
		j.say("%s", rows.NoOpenText(what))
	}
	if held > 0 {
		why := fmt.Sprintf("by its version it has the repairs of %d CVEs. They are not called \"not affected\", because nobody has approved the identity of the device that gave the version", held)
		j.say("%s", why)
		j.notSystem(os.ID, why)
	}
}

// compare asks one file about one system, program or library. finish completes each
// finding, and good takes what has the repair. With clears false nothing is "not
// affected", and the number of the flaws that would be is returned. why is not empty when
// the file could not say anything.
func (j *judged) compare(m *rows.Maker, name, title string, q makers.Question, good map[string]bool, finish func(*model.Finding), clears bool) (held int, why string) {
	said, known, err := m.Judge(name, q)
	if text := m.Caveat(); text != "" {
		j.say("%s", text)
	}
	if err != nil {
		j.say("%s was not compared: %s", title, err)
		return 0, err.Error()
	}
	if !known {
		return 0, ""
	}
	j.used(m.File.Entry.Path)
	for _, s := range said {
		if s.Answer == makers.Good {
			if clears {
				good[s.ID.String()] = true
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
	return held, ""
}

// installed is one version of a program or a library and everywhere it is.
type installed struct {
	model.Part
	places []string
}

// installations puts the parts together that have the same answer. Of a program with more
// than maxVersions only the lowest are left: cut has their number, and nothing about the
// program is called repaired then.
func (j *judged) installations(parts []model.Part) (list []*installed, cut map[string]int) {
	type key struct{ kind, name, version, instance, of, why, patches, open string }
	at := map[key]*installed{}
	versions := map[string][]*installed{}
	for _, p := range parts {
		open := "nobody knows"
		if p.Open != nil {
			open = fmt.Sprint(*p.Open)
		}
		k := key{string(p.Kind), p.Name, p.Version, p.Instance, p.Package, p.Why, fmt.Sprintf("%#v", p.Patches), open}
		if at[k] == nil {
			at[k] = &installed{Part: p}
			list = append(list, at[k])
			if p.Version != "" && p.Package == "" {
				versions[partOf(p)] = append(versions[partOf(p)], at[k])
			}
		}
		at[k].places = append(at[k].places, p.Place)
	}
	cut = map[string]int{}
	drop := map[*installed]bool{}
	for name, all := range versions {
		if len(all) <= maxVersions {
			continue
		}
		cut[name] = len(all)
		files := j.s.data.About(all[0].Kind, all[0].Name)
		slices.SortStableFunc(all, func(a, b *installed) int {
			if len(files) > 0 {
				if c, ok := files[0].Order(a.Name, a.Version, b.Version); ok {
					return c
				}
			}
			return strings.Compare(a.Version, b.Version)
		})
		for _, p := range all[maxVersions:] {
			drop[p] = true
		}
	}
	return slices.DeleteFunc(list, func(p *installed) bool { return drop[p] }), cut
}

func partOf(p model.Part) string { return string(p.Kind) + "/" + p.Name }

// parts decides the flaws of programs and libraries that are no packages.
func (j *judged) parts(ctx context.Context, facts *model.Facts) {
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
	// What the facts call unknown about one program holds back its "not affected" too: the
	// files of a SharePoint can be new while its update is not in place.
	// So does a place that nobody could look into: there can be another one that has the flaw.
	unsure, unsureOf := map[string]string{}, map[string]string{} // by the name, and by the kind
	for _, u := range facts.Unknown {
		if ref, ok := model.ParseUnknownPath(u.Path); ok && ref.Fact == model.FactParts && !model.OnlyContainers(u.Reason) {
			if ref.Key != "" && unsure[ref.Key] == "" {
				unsure[ref.Key] = u.Reason
			} else if ref.Key == "" && unsureOf[ref.Param] == "" {
				unsureOf[ref.Param] = u.Reason
			}
		}
	}
	// So does another installation whose version nobody could read: it can have the flaw.
	for _, p := range facts.Parts {
		if p.Version == "" && p.Package == "" && unsure[p.Name] == "" {
			unsure[p.Name] = "the version of " + placed(p) + " is not known: " + p.Why
		}
	}
	heldFor := map[string]string{}  // what the report has said already about a program that was found
	heldOf := map[string][]string{} // what could not be looked at of a whole kind -> the names that it holds back
	unproven := map[string]int{}    // programs of Windows whose place nobody has seen on a real machine
	var silent []string             // programs whose rows name no flaw without a repair
	all, cut := j.installations(facts.Parts)
	for _, p := range all {
		if ctx.Err() != nil {
			return
		}
		if p.Package != "" {
			continue // the rows of the distribution decide about its files
		}
		title := placed(p.Part)
		if n := len(p.places) - 1; n > 0 {
			title += fmt.Sprintf(" and %d more", n)
		}
		if n := cut[partOf(p.Part)]; n > 0 && unsure[p.Name] == "" {
			unsure[p.Name] = fmt.Sprintf("there are %d versions of it, and only the %d lowest ones were compared", n, maxVersions)
			j.say("%s: %s", p.Name, unsure[p.Name])
		}
		if r, over := j.s.data.Retired(model.RetiredProgram, p.Name, j.s.started); over {
			f := rows.RetiredFinding(r, []model.FactValue{{Path: partPath(p.Part, "name"), Value: p.Name}, {Path: partPath(p.Part, "place"), Value: p.Place}})
			j.add(f)
		}
		files := j.s.data.About(p.Kind, p.Name)
		if len(files) == 0 {
			continue // nobody can say anything about it, and a reader need not have looked for it
		}
		if p.Version == "" {
			j.notPart(p.Name, p.Name, title+": its version is not known: "+p.Why)
			j.say("the version of %s is not known: %s", title, p.Why)
			continue
		}
		j.looked++
		if !slices.ContainsFunc(files, func(m *rows.Maker) bool { return m.NamesOpen(p.Name) }) && !slices.Contains(silent, p.Name) {
			silent = append(silent, p.Name)
		}
		hold := cmp.Or(unsure[p.Name], unsureOf[string(p.Kind)], unsureOf[""])
		tried := p.Kind != model.PartWindowsProgram || slices.Contains(windows.Proven.Programs, p.Name)
		held := 0
		for _, m := range files {
			n, why := j.compare(m, p.Name, title, makers.Question{Version: p.Version, Patches: p.Patches, System: system, Branch: p.Instance, KBs: kbs}, j.goodPart, func(f *model.Finding) {
				f.Evidence = []model.FactValue{{Path: partPath(p.Part, "version"), Value: p.Version}, {Path: partPath(p.Part, "found"), Value: p.Found}}
				for _, place := range p.places[:min(len(p.places), fewNamed)] {
					if place != "" {
						f.Evidence = append(f.Evidence, model.FactValue{Path: partPath(p.Part, "place"), Value: place})
					}
				}
				if len(f.Affected) == 1 {
					one := f.Affected[0]
					named := min(len(p.places), maxNamed)
					j.left[f.ID] += len(p.places) - named
					f.Affected = make([]model.AffectedPackage, named)
					for i := range f.Affected {
						f.Affected[i] = one
						f.Affected[i].Place = p.places[i]
					}
				}
				if p.Kind == model.PartProgram && p.Open != nil && !*p.Open {
					f.Notes = append(f.Notes, "no running process is known to belong to "+title)
				}
				if p.Kind.Library() && (p.Open == nil || !*p.Open) {
					f.Confidence = model.ConfidenceLibraryOnDisk
					if f.Verdict == model.VerdictExposed {
						f.Verdict = model.VerdictPotential
						f.Notes = append(f.Notes, "no running process is known to use this library")
					}
				}
			}, hold == "" && tried)
			held += n
			if why != "" {
				j.notPart(p.Name, p.Name, title+": "+why)
			}
		}
		switch {
		case held == 0:
		case unsure[p.Name] == "" && tried:
			j.notPart(p.Name, p.Name, title+": by its version it has the repairs of other CVEs. They are not called \"not affected\": "+hold)
			if !slices.Contains(heldOf[hold], p.Name) {
				heldOf[hold] = append(heldOf[hold], p.Name)
			}
		case heldFor[p.Name] == hold: // said about another version of it
		case unsure[p.Name] != "":
			why := fmt.Sprintf("by its version it has the repairs of %d CVEs. They are not called \"not affected\": %s", held, hold)
			j.say("%s: %s", title, why)
			j.notPart(p.Name, p.Name, title+": "+why)
			heldFor[p.Name] = hold
		default:
			unproven[p.Name] += held
			j.notPart(p.Name, p.Name, title+": nobody has tried on a real machine yet whether the version stands where Provaset reads it")
		}
	}
	for id, n := range j.left {
		if f := j.findings[id]; f != nil && n > 0 {
			f.Notes = append(f.Notes, fmt.Sprintf("the report names only some of the places. It leaves out %d more on this target that have this flaw", n))
		}
	}
	for _, hold := range slices.Sorted(maps.Keys(heldOf)) {
		j.say("by their versions these have the repairs of the other CVEs that are known about them: %s. They are not called \"not affected\", because there can be another installation: %s", strings.Join(slices.Sorted(slices.Values(heldOf[hold])), ", "), hold)
	}
	if len(unproven) > 0 {
		names := slices.Sorted(maps.Keys(unproven))
		j.say("by their versions these programs have the repairs of the other CVEs that are known about them: %s. They are not called \"not affected\", because nobody has tried on a real machine yet whether the version stands where Provaset reads it", strings.Join(names, ", "))
	}
	if len(silent) > 0 {
		const most = 10
		if n := len(silent); n > most {
			silent = append(silent[:most], fmt.Sprintf("%d more", n-most))
		}
		j.say("%s", rows.NoOpenText(strings.Join(silent, ", ")))
	}
	// Several names can be unknown for one reason, and that is one sentence.
	names, reasons := map[string][]string{}, []string{}
	for _, u := range facts.Unknown {
		if ref, ok := model.ParseUnknownPath(u.Path); ok && ref.Fact == model.FactParts {
			what := "programs and libraries outside of packages"
			if ref.Param != "" {
				what = kindWords[model.PartKind(ref.Param)]
			}
			if ref.Key != "" {
				what = ref.Key
				if len(j.s.data.About(model.PartKind(ref.Param), ref.Key)) == 0 {
					continue // nobody can say anything about it
				}
			}
			j.notPart(ref.Key, what, u.Reason)
			if names[u.Reason] == nil {
				reasons = append(reasons, u.Reason)
			}
			names[u.Reason] = append(names[u.Reason], what)
		}
	}
	for _, reason := range reasons {
		// A program that was found can have this reason in a line of its own above. Nothing else is left out: what could
		// not be looked at can be a second installation, and the flaws of the first one say nothing about it.
		missing := slices.DeleteFunc(names[reason], func(what string) bool { return heldFor[what] == reason })
		if len(missing) > 0 {
			j.say("nobody could look for %s: %s", strings.Join(missing, ", "), reason)
		}
	}
}

// kindWords are the kinds in the words of a reader.
var kindWords = map[model.PartKind]string{
	model.PartProgram: "programs outside of packages", model.PartWindowsProgram: "programs on Windows", model.PartMaven: "libraries of Java",
	model.PartPyPI: "Python packages", model.PartNPM: "packages of Node.js", model.PartComposer: "packages of Composer",
}

// placed names a program or a library with its place.
func placed(p model.Part) string {
	if p.Place == "" {
		return p.Name
	}
	return p.Name + " in " + p.Place
}

func partPath(p model.Part, field string) string {
	return "parts." + string(p.Kind) + "." + p.Name + "." + field
}

// retired adds the finding about a model that gets no security fixes any more.
func (j *judged) retired(facts *model.Facts) {
	if d := facts.Device; d != nil {
		if r, over := j.s.data.Retired(model.RetiredModel, d.Model, j.s.started); over {
			f := rows.RetiredFinding(r, []model.FactValue{{Path: "device.model", Value: d.Model}, {Path: "device.read", Value: d.Read}})
			if !d.Trusted() {
				f.Verdict, f.Confidence = model.VerdictPotential, model.ConfidenceRemoteBuild
			}
			j.add(f)
			j.say("%s: later flaws are not in the feeds", rows.FirstSentence(f))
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
	clean := j.clean()
	for range clean {
		tr.Counts.Add(model.VerdictNotAffected)
	}
	slices.SortStableFunc(tr.Findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Incomplete = append(tr.Incomplete, j.incomplete...)
	tr.RowData = &model.RowData{Files: j.files, Packages: j.looked, CVEsAffected: affected, CVEsUndetermined: open, CVEsNotAffected: len(clean), NotChecked: j.notChecked}
}

// later decides the findings that the caller knows from earlier scans and that this one
// does not list. A finding ends only when the thing that it was about was compared, or when
// somebody looked for it and it is not there.
func (j *judged) later(found answers, facts *model.Facts, earlier []Earlier) answers {
	seen := map[string]bool{}
	for _, r := range found {
		seen[r.DetectionID] = true
	}
	for _, e := range earlier {
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		found = append(found, j.became(facts, e))
	}
	return found
}

// aboutPart reports whether an earlier finding was about a program or a library outside of
// packages, and not about the system or a package of it.
//
// On anything but a Linux host, whose facts the caller leaves out, only rows about the
// system itself have its name. So a finding from a file that is gone now is known too.
func (j *judged) aboutPart(facts *model.Facts, e Earlier) bool {
	return strings.HasPrefix(e.ID, model.ProgramEOLID+"-") || j.s.data.IsParts(e.Distro) || facts != nil && facts.OS != nil && e.Distro != "" && e.Distro != facts.OS.ID
}

func (j *judged) became(facts *model.Facts, e Earlier) Result {
	out := Result{DetectionID: e.ID}
	// Whoever answers without an approved identity ends nothing with its answer.
	doubt := facts.Device != nil && !facts.Device.Trusted()
	switch e.ID {
	case model.PlatformEOLID:
		if facts.OS == nil || facts.OS.VersionID == "" {
			out.Reason = "the version of the system is not known"
			return out
		}
		about := *windows.SupportRelease(facts.OS)
		if facts.IsDevice() {
			about.VersionID = releaseOfDevice(about.VersionID)
		}
		if out = stillSupported(j.s.data, &about, e); doubt && out.Finding != nil {
			out.Finding, out.Reason = nil, "nobody has approved the identity of the device that gave the version"
		}
		return out
	case model.ModelEOLID:
		if facts.Device == nil || facts.Device.Model == "" {
			out.Reason = "the model of the device is not known"
			return out
		}
		switch {
		case !j.s.data.HasRetired(e.Distro):
			out.Gone, out.Reason = true, "the content no longer says that this model is without support"
		case facts.Device.Read == model.ReadAnnounce:
			// Nobody can ever approve who announces something, so the line would stay for good.
			out.Gone, out.Reason = true, "the device announces another model now. Nobody has approved who answers"
		case doubt:
			out.Reason = "nobody has approved the identity of the device that gave the model"
		default:
			out.Finding = supported(e.ID, model.BasisRetired)
		}
		return out
	}
	part := j.aboutPart(facts, e)
	good, why := j.goodSystem, j.openSystem
	if part {
		good, why = j.goodPart, j.openPart[""]
		for name, reason := range j.openPart {
			if why == "" && (slices.Contains(e.Packages, name) || len(e.Packages) == 0) {
				why = reason
			}
		}
		if facts.Parts == nil && why == "" {
			why = "nobody looked for programs and libraries outside of packages"
		}
	}
	switch {
	case why != "":
		out.Reason = "it could not be compared: " + why
	case good[e.ID]:
		out.Finding = repairedNow(e.ID)
	default:
		out.Gone, out.Reason = true, "the content makes no statement about this flaw on this target any more, or what had it is not there any more"
	}
	return out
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
	r.parts = j
	if len(j.findings)+len(j.goodPart)+len(j.notChecked)+len(j.incomplete) == 0 {
		return
	}
	before := map[string]model.Verdict{}
	for id := range r.done {
		if said, ok := r.said[id]; ok && said.Finding != nil {
			before[id] = said.Finding.Verdict
		}
	}
	clean := map[string]bool{} // counted as not affected by the rows of the distribution
	for _, id := range r.rows.Clean() {
		clean[id] = true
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
		if clean[id] && !both {
			tr.RowData.CVEsNotAffected--
		}
		switch {
		case f.Kind == model.FindingPlatform || both:
		case f.Verdict == model.VerdictVersionUnknown:
			tr.RowData.CVEsUndetermined++
		default:
			tr.RowData.CVEsAffected++
		}
	}
	for _, id := range j.clean() {
		if _, ok := before[id]; !ok {
			r.counts.Add(model.VerdictNotAffected)
			tr.RowData.CVEsNotAffected++
		}
	}
	slices.SortStableFunc(r.findings, func(a, b model.Finding) int { return strings.Compare(a.ID, b.ID) })
	tr.Findings, tr.Counts = r.findings, r.counts
	tr.RowData.Files = append(tr.RowData.Files, j.files...)
	tr.RowData.NotChecked = append(tr.RowData.NotChecked, j.notChecked...)
	tr.Incomplete = append(tr.Incomplete, j.incomplete...)
}
