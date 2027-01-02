package web

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the file with the evidence of one finding needs (finding_evidence.go): the answer in
// words, each step to it, what was read, and what is known about attacks.

type findingPage struct {
	core.FindingDetail
	Machine core.Machine
	Shown   string
	// Head and Answer are the verdict in words.
	Head, Answer string
	Chain        []ChainLink
	// Compare is there for a closed finding: what was different when it was closed.
	Compare []CompareRow
	Attacks flawAttacks
	// Checked is the scan that reached the verdict, nil when it is not one of the last ten.
	// Reasons say why a fact of the machine could not be read.
	Checked     *core.MachineScan
	Reasons     map[string]string
	CVSS        string
	CVSSVersion string
	Vector      []string
	Content     string
}

// historyRows is how many changes are read for what closed a finding.
const historyRows = 50

func (s *Server) findingData(ctx context.Context, r *Request, id string) (*findingPage, error) {
	p, services, now := r.Principal, s.opts.Services, r.Now
	d, err := services.Findings.Get(ctx, p, id)
	if err != nil {
		return nil, err
	}
	f := d.Finding
	m, err := services.Machines.Get(ctx, p, f.Machine.ID)
	if err != nil {
		return nil, err
	}
	page := &findingPage{FindingDetail: d, Machine: m, Shown: shown(f), Reasons: map[string]string{}}
	if result, err := services.Machines.AccessResult(ctx, p, m.ID); err == nil {
		for _, u := range result.Unknown {
			page.Reasons[u.Path] = u.Reason
		}
	} else if !errors.Is(err, core.ErrNotFound) && !errors.Is(err, core.ErrNotImplemented) {
		return nil, err
	}
	switch f.Status {
	case core.FindingResolved, core.FindingRetired:
		events, err := services.Findings.History(ctx, p, id, core.Page{Limit: historyRows})
		if err != nil {
			return nil, err
		}
		if err := s.closedFinding(ctx, r, page, events.Items); err != nil {
			return nil, err
		}
	default:
		page.Chain = newChain(chainInput{now: now, detail: d, machine: m, reasons: page.Reasons})
		page.Head, page.Answer = headOf(now, f, d.Exception)
		if f.Status == core.FindingOpen && f.Shown() == core.ExposedByVersion && core.OfOlderRelease(d.Result) {
			page.Answer = "The installed package is from an older release and older than the fix of this one. The machine was upgraded and kept it. No data says that the flaw came later, and it can be so. Install the package of this release."
		}
	}
	if d.Result != nil && d.Result.Severity.CVSSv3 != nil {
		page.CVSS, page.CVSSVersion, page.Vector = cvssOf(d.Result.Severity)
	}
	status, err := services.Content.Status(ctx, p)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, err
	}
	page.Content = num(status.Info.ContentVersion)
	record, err := s.attackRecord(ctx, r, f.DetectionID)
	if err != nil {
		return nil, err
	}
	page.Attacks = newFlawAttacks(record)
	if f.KEV && record.Answer != core.AttackUsed { // the detection answers for another number too
		page.Attacks.Answer = attackWord(core.AttackUsed)
		page.Attacks.Lead, page.Attacks.Text = "Used in attacks.", "The detection answers for more than one CVE, and attackers use one of them. For "+core.Visible(f.DetectionID, 60)+" alone: "+lowerFirst(record.Sentence)
	}
	if f.LastScanID == "" {
		return page, nil
	}
	last, err := services.Scans.OfMachine(ctx, p, m.ID, core.Page{Limit: 10})
	if err != nil {
		return nil, err
	}
	for _, x := range last.Items {
		if x.Scan.ID == f.LastScanID {
			page.Checked = &x
		}
	}
	return page, nil
}

// closedFinding says what was different when a scan closed a finding, or why nobody checks it
// any more.
func (s *Server) closedFinding(ctx context.Context, r *Request, page *findingPage, events []core.FindingEvent) error {
	f, now := page.Finding, r.Now
	var last *core.FindingEvent
	if i := slices.IndexFunc(events, func(e core.FindingEvent) bool { return e.Kind == core.EventResolved || e.Kind == core.EventRetired }); i >= 0 {
		last = &events[i]
	}
	installed := ""
	if last != nil && last.After.InstalledVersion != f.InstalledVersion {
		installed = last.After.InstalledVersion
	}
	page.Head = map[bool]string{true: "Repaired and checked", false: "Retired, no longer checked"}[f.Status == core.FindingResolved]
	if f.Status == core.FindingResolved && f.Resolution != core.ResolvedFixedVersion {
		page.Head = "Gone, checked by a scan"
	}
	if f.Status == core.FindingResolved && f.Resolution.RuledOut() {
		page.Head = "Ruled out"
	}
	if f.Status == core.FindingRetired {
		page.Answer = "The detection is no longer in the content, so nobody checks this any more. This is not a fix: the flaw can still be here."
		if last != nil && last.Reason != "" {
			page.Answer = whyRetired(last.Reason) + ". This is not a fix: the flaw can still be here."
		}
		return nil
	}
	// The package has the fix. What runs has it only after a restart, and the
	// scanner looks at few programs.
	rest := "A program that runs since before the update has the old code until it is restarted."
	if old := core.OldProgramsText(page.Machine.OldPrograms); old != "" {
		if rest = old; slices.ContainsFunc(page.Machine.OldPrograms, func(p core.OldProgram) bool { return !p.Removed }) {
			rest += " What runs has the old code until then."
		}
	} else if f.Fix.Kernel() { // the scanner decides by the kernel that runs
		rest = ""
	}
	page.Answer = map[bool]string{true: "A scan read the fixed version " + momentIn(now, f.ClosedAt) + ". " + rest,
		false: core.ResolutionLabel(f.Resolution) + ". A scan read it " + momentIn(now, f.ClosedAt) + "."}[f.Resolution == core.ResolvedFixedVersion]
	if f.Resolution == core.ResolvedRuledOut { // the head says the rest
		page.Answer = "The machine is as it was. A scan read it " + momentIn(now, f.ClosedAt) + "."
	}
	if f.Resolution == core.ResolvedPackageGone { // and its program may be there
		page.Answer += " " + cmp.Or(core.OldProgramsText(page.Machine.OldPrograms), "A program that ran before the removal has the old code until it is stopped.")
	}
	page.Answer = strings.TrimSpace(page.Answer)
	page.Chain = closedChain(page.FindingDetail, page.Machine.OS, installed)
	v := newVersions(f.InstalledVersion, installed)
	if installed != "" {
		page.Compare = append(page.Compare, CompareRow{Name: core.Visible(packageOf(page.FindingDetail), 100), Versions: &v})
	}
	page.Compare = append(page.Compare, CompareRow{Name: "Verdict", Before: string(f.Shown()), After: string(core.FindingResolved), Verdicts: true})
	if last != nil && last.ContentVersion > 0 {
		before, err := s.contentBefore(ctx, r, f)
		if err != nil {
			return err
		}
		page.Compare = append(page.Compare, CompareRow{Name: "Content", Before: before, After: num(last.ContentVersion)})
	}
	return nil
}

// CompareRow is one value before and after.
type CompareRow struct {
	Name          string
	Before, After string
	Versions      *Versions
	Verdicts      bool
}

// headOf is the verdict as a heading and in one sentence.
func headOf(now time.Time, f core.Finding, x *core.Exception) (head, answer string) {
	switch f.Shown() {
	case model.VerdictExposed:
		head, answer = "Exposed", "This machine has the flaw, the affected part is in use, and nothing on it prevents the attack."
	case core.ExposedByVersion:
		head, answer = "Exposed by version", "The installed version has the flaw. Nobody has looked whether it can be reached on this machine."
	case model.VerdictAffectedExposureUnknown:
		head, answer = "Affected, exposure unknown", "The flaw is here. A value that decides about exposure was not read."
	case model.VerdictAffectedNotExposed:
		head, answer = "Affected, not exposed", "The flaw is here, and the settings of this machine keep it from being reached."
	case model.VerdictVersionUnknown:
		head, answer = "Version unknown", "The package is installed, and the data that this program has does not say whether this build has the fix."
		switch {
		case f.Fix.Kind == core.FixStop:
			head, answer = "Removed, and still running", "No package with the flaw is installed any more, and a program of it still runs. It has the old code until it is stopped."
		case f.Fix.Kind == core.FixUnread && f.InstalledVersion == "":
			head, answer = "Not read", "It is not known whether this is installed, because the list of packages, the release or a version could not be read."
		case f.Fix.Kind == core.FixUnread:
			answer = "The package is installed, and the release of the system or a version could not be read. So nothing can be said about this build."
		}
	case model.VerdictPotential:
		head, answer = "Potential, by banner only", "The version in the banner is affected. A banner is not proof."
	}
	if f.Fix.Kind == core.FixRelease {
		answer = core.WordsOfEnded(f.DetectionID).Answer
	}
	if x != nil && f.Status != core.FindingOpen {
		still := strings.ToLower(head[:1]) + head[1:]
		head, answer = "Risk accepted until "+longDay(x.ExpiresAt), core.Visible(x.CreatedBy.Public(), 80)+" accepted it on "+longDay(x.CreatedAt)+": "+sentenceEnd(core.Visible(x.Reason, 500))+" The verdict stays: "+still+"."
		if x.Kind == core.ExceptionFalseAlarm {
			head, answer = "Marked as a false alarm until "+longDay(x.ExpiresAt), core.Visible(x.CreatedBy.Public(), 80)+" marked it on "+longDay(x.CreatedAt)+": "+sentenceEnd(core.Visible(x.Reason, 500))+" The scan still says: "+still+"."
		}
		return head, answer
	}
	if f.KEV {
		if head += ", and attackers use this flaw"; f.Shown() != model.VerdictExposed {
			head = strings.TrimSuffix(head, ", and attackers use this flaw") + ". Attackers use this flaw"
		}
	}
	return head, answer
}

// whyRetired is the reason of the scanner as a sentence without its end.
func whyRetired(reason string) string {
	return sentence(core.Visible(strings.TrimSuffix(reason, "."), 400))
}

// contentBefore is the content of the last scan that saw a closed finding, ""
// when that scan is too long ago to look for.
func (s *Server) contentBefore(ctx context.Context, r *Request, f core.Finding) (string, error) {
	scans, err := s.opts.Services.Scans.OfMachine(ctx, r.Principal, f.Machine.ID, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return "", err
	}
	for _, x := range scans.Items {
		if x.Target.State == core.TargetCompleted && x.Scan.Kind == core.KindScan && x.Scan.ID != f.LastScanID && x.Target.FinishedAt.Before(f.ClosedAt) && x.Scan.ContentVersion > 0 {
			return num(x.Scan.ContentVersion), nil
		}
	}
	return "", nil
}

// feedReadAt is when the file was read that the row of a finding stands in. The
// files of the releases come from the same feed and can be of different days.
func feedReadAt(bundles []model.BundleInfo, f *model.Finding) time.Time {
	row := (*model.Row)(nil)
	if f != nil {
		if row = f.MatchedRow; row == nil && f.Origin != nil {
			row = f.Origin.Row
		}
	}
	if row == nil {
		return time.Time{}
	}
	for _, b := range bundles {
		if b.Kind == model.BundleRows && b.Status != model.BundleMissing && b.Distro == row.Distro && b.Release == row.Release && (row.Source.Name == "" || b.Feed == row.Source.Name) {
			return b.FeedTime
		}
	}
	return time.Time{}
}

// cvssOf is the score, the version of the standard, and the vector in pieces
// between which it may break. Older flaws have a vector of version 3.0.
func cvssOf(s model.Severity) (score, version string, vector []string) {
	v := core.Visible(s.Vector, 200)
	version = "3"
	if name, rest, ok := strings.Cut(v, "/"); ok && strings.HasPrefix(name, "CVSS:") {
		version, v = strings.TrimPrefix(name, "CVSS:"), rest
	}
	for v != "" {
		i := strings.IndexByte(v, '/') + 1
		if i == 0 {
			i = len(v)
		}
		vector, v = append(vector, v[:i]), v[i:]
	}
	return oneDecimal(*s.CVSSv3), version, vector
}
