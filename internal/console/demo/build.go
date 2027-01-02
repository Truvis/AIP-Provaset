package demo

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Fixed moments of the sample.
var (
	lastNight = time.Date(2026, 12, 25, 5, 12, 0, 0, time.UTC)
	firstScan = time.Date(2026, 12, 25, 7, 31, 0, 0, time.UTC)
	begin     = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC) // the console was installed
	signed    = time.Date(2026, 12, 24, 13, 30, 0, 0, time.UTC)
	feedsRead = time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
)

func at(year int, month time.Month, dd, hour, minute int) time.Time {
	return time.Date(year, month, dd, hour, minute, 0, 0, time.UTC)
}

// LongName is the machine whose name is as long as names get.
const LongName = "payments-ledger-reconciliation-worker-03.eu-central-1.prod.corp.example.internal"

func (w *World) build() {
	s := load()
	w.addPeople()
	if w.opts.Size == Unclaimed {
		w.users = nil
		return
	}
	w.addKeys()
	w.addSettings()
	switch w.opts.Size {
	case Small:
		w.buildSmall(s)
	case One, Waiting:
		w.buildOne(w.opts.Size == Waiting)
	case Usual, Large:
		for _, m := range s.base.Machines {
			w.addMachine(m)
		}
		for _, f := range s.findings {
			w.addSample(w.byName(f.Machine), f)
		}
		w.history = s.base.History
		if w.opts.Size == Large {
			w.buildLarge(s)
		} else {
			w.addClosed(s)
		}
		w.addExceptions()
		w.addCustom()
		w.addScans()
		w.addSchedules()
		w.addReports()
		w.addDiscoveries()
		w.addAudit()
		w.addReviews()
	}
	if w.opts.AllRead {
		for _, m := range w.machines {
			m.raw, m.LastError, m.HostKey = "", "", core.HostKeyApproved
			if m.Kind != core.AccessSSH {
				m.HostKey = core.HostKeyNone
			}
			m.CredentialID = cmp.Or(m.CredentialID, w.credentials[0].ID)
			m.LastScanAt, m.LastGoodScanAt, m.AccessCheckedAt = lastNight, lastNight, lastNight
			m.Access = core.AccessState{Level: core.AccessFull, Since: begin}
			m.OS = cmp.Or(m.OS, "Debian 12")
		}
		for _, f := range w.findings {
			f.UncheckedSince = time.Time{}
			f.LastSeenAt = lastNight
		}
	}
	if w.opts.Stopped {
		w.stop = &core.Stop{Since: at(2026, 12, 25, 7, 2), By: w.person("j.hale"), Reason: "storage alarm"}
	}
	slices.SortStableFunc(w.machines, func(a, b *machine) int { return fold(a.Name, b.Name) })
	w.addWaitingKeys()
	w.forgetScans()
	w.audit = slices.SortedStableFunc(slices.Values(w.audit), func(a, b core.AuditEntry) int { return b.At.Compare(a.At) })
}

// forgetScans takes the scans out of the history that the sample does not
// have, so that no page leads to one that is not there.
func (w *World) forgetScans() {
	known := map[string]bool{}
	for _, s := range w.scans {
		known[s.ID] = true
	}
	for _, f := range w.findings {
		for i := range f.events {
			if !known[f.events[i].ScanID] {
				f.events[i].ScanID = ""
			}
		}
		if !known[f.LastScanID] {
			f.LastScanID = ""
		}
	}
}

func (w *World) byName(name string) *machine {
	for _, m := range w.machines {
		if m.Name == name {
			return m
		}
	}
	panic("demo: there is no machine " + name)
}

// keyOf is the name of the SSH key of a machine.
func keyOf(tag string) string {
	switch tag {
	case "database", "payments", "office":
		return tag
	}
	return "fleet"
}

func (w *World) addMachine(s sampleMachine) *machine {
	m := &machine{address: s.Address, platform: s.Platform, packages: s.Packages, unknown: s.Unknown}
	m.ID, m.Name, m.Kind, m.Enabled = ID("machine", s.Name), s.Name, core.AccessSSH, true
	m.Target = "ssh://" + core.DefaultSSHUser + "@" + s.Address + ":22"
	if s.How != "SSH" {
		m.Kind, m.Target, m.address = core.AccessWeb, s.Address, s.Address
	}
	m.OS, m.Owner, m.Tags = s.OS, s.Owner, []string{}
	if s.Tag != "" {
		m.Tags = []string{s.Tag}
	}
	m.Importance, m.Internet = core.ImportanceNormal, core.ReachNo
	if s.Tag == "payments" || s.Tag == "database" {
		m.Importance = core.ImportanceHigh
	}
	if s.Internet {
		m.Internet = core.ReachYes
	}
	m.CreatedBy, m.CreatedAt = w.person("j.hale"), at(2026, 6, 11, 9, 0).Add(time.Duration(len(w.machines))*time.Minute)
	if s.Name == LongName {
		m.Notes = "Runs in the payments cluster. Restart only between 20:00 and 22:00."
	}
	m.HostKey = core.HostKeyNone
	if m.Kind == core.AccessSSH {
		m.HostKey = core.HostKeyApproved
		m.CredentialName = keyOf(s.Tag)
		m.CredentialID = ID("credential", m.CredentialName)
	}
	m.Access = core.AccessState{Level: core.AccessFull, Facts: []string{"os", "pkg", "unit", "proc", "sshd", "kv", "listeners"}, Since: begin}
	m.AccessCheckedAt = m.CreatedAt.Add(10 * time.Minute)
	if s.Last != nil {
		if m.LastScanAt, m.LastGoodScanAt = lastNight, *s.Last; m.Kind != core.AccessWeb {
			m.VersionState = core.VersionFull
		}
	}
	for _, u := range s.Unknown {
		m.Access.Level = core.AccessReduced
		m.Access.Unknown = append(m.Access.Unknown, u.Path)
	}
	if r := s.Reduced; r != nil {
		m.Access.Level, m.Access.Lost, m.Access.Since = core.AccessReduced, r.Facts, r.Since.Add(5*time.Hour)
		m.Access.ReadUntil = m.Access.Since.AddDate(0, 0, -1)
		if len(m.unknown) == 0 {
			m.unknown = []model.UnknownFact{{Path: r.Facts[0], Reason: r.Reason}}
			m.Access.Unknown = r.Facts
		}
	}
	if f := s.Fail; f != nil {
		w.fail(m, f.Cause, f.Raw)
	}
	w.machines = append(w.machines, m)
	w.machineAt[m.ID] = m
	return m
}

// fail puts a machine into the state after a scan that did not get in.
func (w *World) fail(m *machine, cause, raw string) {
	kinds := map[string]core.ErrorKind{"hostkey": core.ErrorHostKey, "login": core.ErrorLogin, "unreachable": core.ErrorUnreachable, "approval": core.ErrorHostKey}
	texts := map[string]string{"hostkey": "ssh host key does not match the approved one", "login": "ssh: handshake failed: ssh: unable to authenticate, no supported methods remain",
		"unreachable": "dial tcp " + m.address + ":22: i/o timeout", "approval": "the host key is not approved"}
	m.raw = cmp.Or(raw, texts[cause])
	m.LastError, m.LastScanAt = m.raw, lastNight
	m.Access.Level, m.Access.ErrorKind, m.Access.Since = core.AccessNone, kinds[cause], m.LastGoodScanAt.Add(24*time.Hour)
	switch {
	case cause == "hostkey":
		m.HostKey, m.waiting = core.HostKeyChanged, m.LastGoodScanAt.Add(27*time.Hour)
	case m.LastGoodScanAt.IsZero():
		// Never read. The one of the two that waits for the key of the
		// console has no host key yet.
		m.OS, m.LastScanAt, m.AccessCheckedAt = "", time.Time{}, time.Time{}
		m.Access = core.AccessState{}
		m.HostKey, m.waiting, m.LastError, m.raw = core.HostKeyWaiting, at(2026, 12, 22, 14, 20), "", ""
		m.CreatedAt = at(2026, 12, 22, 14, 18)
		if cause == "key" || m.Name == "kiosk-lobby-01" {
			m.HostKey, m.waiting, m.CredentialID, m.CredentialName = core.HostKeyNone, time.Time{}, "", ""
			m.CreatedAt = at(2026, 12, 24, 16, 5)
		}
	}
}

// addFinding stores a finding and its beginning in the history.
func (w *World) addFinding(m *machine, r model.Finding, first time.Time, origin core.Origin) *finding {
	if origin == core.OriginDetection && w.automatic(r.ID) {
		r = w.heldBack(r)
	}
	f := &finding{machine: m, place: len(w.findings), result: &r}
	r.Normalize()
	// The sample names the exact release, as the design does. Real rows of Red
	// Hat are for a whole major version or for one release, and make groups of
	// their own then.
	if row := r.MatchedRow; row != nil && row.Distro == "rhel" {
		exact := *row
		_, exact.Release, _ = strings.Cut(m.OS, " ")
		r.MatchedRow = &exact
	}
	d := load().detections[r.ID]
	f.Finding = core.Finding{ID: ID("finding", r.ID+"/"+m.Name), Machine: m.Ref(), OS: m.OS, Kind: m.Kind, DetectionID: r.ID, Title: r.Title,
		State: core.FindingOpen, Status: core.FindingOpen, Verdict: r.Verdict, Basis: r.Basis, Severity: r.Severity.Label, Priority: r.Priority, Tier: r.Tier,
		Reviewed: r.Reviewed, Unread: r.Unread(), KEV: r.KEV, Origin: origin, Package: r.Package, InstalledVersion: r.InstalledVersion, FixedVersion: r.FixedVersion,
		Fix: core.FixOf(&r, d != nil && len(d.Mitigations) > 0 && !w.automatic(r.ID)), MissingFacts: core.NotReadOf(&r), FirstSeenAt: first, OpenedAt: first, LastSeenAt: m.LastGoodScanAt,
		LastScanID: ID("scan", "nightly 25"), Owner: m.Owner, Work: core.Work{State: core.WorkNone}}
	if m.Kind != core.AccessWeb {
		r.InUse = sampleUse(r)
	}
	if d != nil && origin == core.OriginDetection && r.Automatic == nil { // heldBack has it
		r.Reason = model.ReasonOf(&r, d)
	}
	if !m.pictureAnswer(&r) {
		r.Applies = m.answer(r)
	}
	f.InUse, f.Applies = r.InUse, r.Applies
	if d != nil {
		f.DetectionSHA256 = digestOf(d)
	}
	if f.Fix.Package == "nginx-common" {
		f.Fix.Package = "nginx"
	}
	if origin == core.OriginFeed {
		f.ApprovedBy = batchName
	}
	if m.LastError != "" {
		f.UncheckedSince = m.LastGoodScanAt
	}
	f.mark(r.KEV)
	f.event(core.FindingEvent{At: first, Kind: core.EventOpened, Cause: core.CauseMachine, ScanID: ID("scan", "of "+first.Format(time.DateOnly)), ContentVersion: 41}, nil)
	w.findings = append(w.findings, f)
	w.findingAt[f.ID] = f
	return f
}

// digestOf stands for the digest of the file of a detection.
func digestOf(d *model.Detection) string {
	data, _ := json.Marshal(d)
	sum := digest(string(data))
	return hex.EncodeToString(sum[:])
}

// event adds to the history of a finding. before is nil for the first one.
func (f *finding) event(e core.FindingEvent, before *core.FindingSnapshot) {
	e.FindingID, e.Before, e.After = f.ID, before, f.Snapshot(e.At)
	f.events = append(f.events, e)
}

func (f *finding) snapshot(at time.Time) *core.FindingSnapshot { s := f.Snapshot(at); return &s }

func (f *finding) setDue(due time.Time, rule string, days int) {
	f.DueAt, f.DueRule, f.DueDays = due, rule, days
}

// ruleOf is the due date rule of the sample that fits a finding.
func ruleOf(f core.Finding) (string, int) {
	if f.KEV {
		return "Known exploited", 14
	}
	switch f.Priority {
	case model.LevelCritical:
		return "Critical", 15
	case model.LevelHigh:
		return "High", 30
	case model.LevelMedium:
		return "Medium", 90
	}
	return "Low", 180
}

func (w *World) addSample(m *machine, s sampleFinding) *finding {
	r := s.Result
	if r.Verdict == model.VerdictPotential { // a banner matches no row
		r.MatchedRow, r.Confidence = nil, model.ConfidenceRemoteBanner
	}
	f := w.addFinding(m, r, s.First.Add(5*time.Hour+12*time.Minute), core.OriginDetection)
	if s.Due != nil {
		name, days := ruleOf(f.Finding)
		f.setDue(s.Due.Add(5*time.Hour+12*time.Minute), name, days)
	}
	if slices.Contains(m.Tags, "payments") {
		f.Work.TicketURL, f.Work.Note = "https://tickets.example.com/OPS-2291", "Comes from the image build, not from the machine"
	}
	okafor := w.person("m.okafor")
	switch {
	case s.Work != "":
		before := f.Work
		f.Work.State, f.Work.StateAt = core.WorkReportedFixed, at(2026, 12, 24, 16, 40)
		after := f.Work
		f.event(core.FindingEvent{At: f.Work.StateAt, Kind: core.EventWork, Cause: core.CausePerson, By: okafor, WorkBefore: &before, WorkAfter: &after}, f.snapshot(f.Work.StateAt))
	case m.Name == LongName && r.ID == "CVE-2024-6387":
		none, fixed, back := f.Work, f.Work, f.Work
		fixed.State, back.State = core.WorkReportedFixed, core.WorkInProgress
		t := at(2026, 12, 24, 15, 58)
		f.event(core.FindingEvent{At: t, Kind: core.EventWork, Cause: core.CausePerson, By: okafor, WorkBefore: &none, WorkAfter: &fixed}, f.snapshot(t))
		t = at(2026, 12, 24, 16, 20)
		f.event(core.FindingEvent{At: t, Kind: core.EventNotFixed, Cause: core.CauseMachine, ScanID: ID("scan", "check 24"), ContentVersion: 42, WorkBefore: &fixed, WorkAfter: &back}, f.snapshot(t))
		f.Work.State, f.Work.StateAt = core.WorkInProgress, t
	case m.Name == "print-gw-01" && r.ID == "CVE-2024-47176":
		// It was exposed until the file could no longer be read.
		first := &f.events[0]
		first.Cause, first.ContentVersion, first.After.Verdict = core.CauseContent, 29, model.VerdictExposed
		before := first.After
		f.event(core.FindingEvent{At: at(2026, 12, 24, 5, 12), Kind: core.EventChanged, Cause: core.CauseAccess, ScanID: ID("scan", "nightly 24"), ContentVersion: 41}, &before)
	}
	return f
}

func (w *World) buildSmall(s *sample) {
	names := map[string]sampleMachine{}
	for _, m := range s.base.Machines {
		names[m.Name] = m
	}
	web, db, backup := names["web-01"], names["db-primary-01"], names["backup-01"]
	last := firstScan
	web.Last = &last
	for _, m := range []*sampleMachine{&web, &db, &backup} {
		m.Tag, m.Owner, m.Fail, m.Reduced = "", "", nil, nil
	}
	db.Last, backup.Last = nil, nil
	m := w.addMachine(web)
	m.LastScanAt, m.CreatedAt = firstScan, firstScan.Add(-20*time.Minute)
	w.fail(w.addMachine(db), "approval", "")
	w.fail(w.addMachine(backup), "key", "")
	w.byName("db-primary-01").waiting = Now.Add(-15 * time.Minute)
	for _, f := range s.findings {
		if f.Machine != "web-01" {
			continue
		}
		f.First = day{Now.Truncate(24 * time.Hour)}
		if f.Due != nil {
			f.Due = &day{f.First.AddDate(0, 0, 30)}
		}
		g := w.addSample(m, f)
		g.FirstSeenAt, g.OpenedAt = firstScan, firstScan
		g.events[0].At, g.events[0].Reason, g.events[0].ScanID = firstScan, core.ReasonFirstScan, ID("scan", "first")
	}
	w.scans = append(w.scans, w.pastScan("first", firstScan.Add(-time.Minute), time.Minute, core.TriggerManual, w.person("j.hale"), []*machine{m}, nil))
	w.countThings(w.scans...)
}

func (w *World) buildLarge(s *sample) {
	for _, m := range s.more.Machines {
		w.addMachine(m)
	}
	kind := map[string]model.Finding{} // the finding of a detection on a machine of the small estate
	for _, f := range s.findings {
		kind[f.Result.ID+"/"+f.Machine] = f.Result
	}
	for _, l := range s.like {
		w.addSample(w.byName(l.Machine), sampleFinding{Machine: l.Machine, First: l.First, Due: l.Due, Result: kind[l.Detection+"/"+l.Like]})
	}
	many := 1
	if w.opts.Many {
		many = copies
	}
	for _, g := range s.more.Feed {
		distro, release := platform(g.OS)
		eco, source := model.EcosystemDeb, model.RowSource{Name: "debian-security-tracker", URL: "https://security-tracker.debian.org/tracker/", Licence: "unstated"}
		switch distro {
		case "ubuntu":
			source = model.RowSource{Name: "ubuntu-osv", URL: "https://ubuntu.com/security/cves", Licence: "CC-BY-SA-4.0"}
		case "rhel":
			eco, source = model.EcosystemRPM, model.RowSource{Name: "redhat-security-data-api", URL: "https://access.redhat.com/security/data", Licence: "CC-BY-4.0"}
		}
		binary := cmp.Or(map[string]string{"expat": "libexpat1", "glibc": "libc6", "openssl": "libssl3", "curl": "libcurl4"}[g.Package], g.Package)
		if distro == "rhel" {
			binary = g.Package
		}
		for _, x := range g.Flaws {
			link := "https://www.cve.org/CVERecord?id=" + x.ID
			r := model.Finding{ID: x.ID, Title: x.Title, Verdict: model.VerdictExposed, Basis: model.BasisUnconditional, Confidence: model.ConfidenceLocal,
				Severity: model.Severity{Label: x.Priority}, Priority: x.Priority, Tier: model.TierT2, KEV: x.KEV, Package: binary, InstalledVersion: g.Installed, FixedVersion: x.Fixed,
				MatchedRow: &model.Row{ID: distro + "-" + release, Ecosystem: eco, Distro: distro, Release: release, Package: g.Package, PackageKind: "source", Fixed: x.Fixed, Status: "fixed", Source: source},
				Evidence:   []model.FactValue{{Path: "os.id", Value: distro}, {Path: "os.version_id", Value: release}, {Path: "pkg." + binary + ".version", Value: g.Installed}, {Path: "pkg." + binary + ".source", Value: g.Package}},
				References: []model.Reference{{URL: link, Kind: model.RefCVE}}}
			if x.CVSS > 0 {
				r.Severity.CVSSv3 = &x.CVSS
			}
			for n := range many {
				if n > 0 {
					r.ID = fmt.Sprintf("%s%02d", x.ID, n)
				}
				for _, name := range g.Machines {
					f := w.addFinding(w.byName(name), r, g.First.Add(5*time.Hour+12*time.Minute), core.OriginFeed)
					rule, days := ruleOf(f.Finding)
					f.setDue(g.Due.Add(5*time.Hour+12*time.Minute), rule, days)
					f.events[0].Cause = core.CauseContent
				}
			}
		}
	}
	w.history = s.more.History
}

// platform splits "Debian 12" into the values of a version row.
func platform(os string) (distro, release string) {
	name, version, _ := strings.Cut(os, " ")
	distro = strings.ToLower(name)
	if distro == "rhel" || distro == "debian" {
		version, _, _ = strings.Cut(version, ".")
	}
	return distro, version
}

// addClosed adds what was closed in the last 90 days.
func (w *World) addClosed(s *sample) {
	for _, c := range s.closed.Closed {
		m := w.byName(c.Machine)
		d := s.detections[c.ID]
		r := model.Finding{ID: c.ID, Title: d.Title, Verdict: c.Was, Basis: model.BasisConditionMet, Confidence: model.ConfidenceLocal, Severity: d.Severity, Priority: c.Priority, Tier: d.Validation.Tier,
			KEV: c.KEV, Reviewed: d.Provenance.Reviewed(), InstalledVersion: c.Old, References: d.References}
		distro, release := platform(m.OS)
		for _, row := range d.Applicability.Rows {
			if row.Distro == distro && row.Release == release {
				r.MatchedRow, r.Package, r.FixedVersion = &row, row.Package, row.Fixed
			}
		}
		name := c.ID + "/" + c.Machine
		if w.findingAt[ID("finding", name)] != nil {
			continue // it is open again
		}
		f := w.addFinding(m, r, c.First.Add(5*time.Hour+12*time.Minute), core.OriginDetection)
		if c.Due != nil {
			rule, days := ruleOf(f.Finding)
			f.setDue(c.Due.Add(5*time.Hour+12*time.Minute), rule, days)
		}
		w.close(f, core.ResolvedFixedVersion, c.New, c.At.Add(5*time.Hour+12*time.Minute), ID("scan", "of "+c.At.Format(time.DateOnly)))
	}
	for _, g := range s.closed.Gone {
		if g.What != "Package removed" || w.findingAt[ID("finding", g.ID+"/"+g.Machine)] != nil {
			continue
		}
		m, d := w.byName(g.Machine), s.detections[g.ID]
		r := model.Finding{ID: g.ID, Title: d.Title, Verdict: model.VerdictExposed, Basis: model.BasisConditionMet, Confidence: model.ConfidenceLocal, Severity: d.Severity, Priority: d.Severity.Label,
			Tier: d.Validation.Tier, Reviewed: d.Provenance.Reviewed(), References: d.References}
		at := g.At.Add(5*time.Hour + 12*time.Minute)
		w.close(w.addFinding(m, r, at.AddDate(0, 0, -20), core.OriginDetection), core.ResolvedPackageGone, "", at, "")
	}
}

// close ends a finding because the flaw is gone.
func (w *World) close(f *finding, why core.Resolution, version string, at time.Time, scan string) {
	before := f.snapshot(at)
	f.State, f.Status, f.ClosedAt, f.Resolution = core.FindingResolved, core.FindingResolved, at, why
	f.Work.State, f.LastScanID = core.WorkNone, scan
	f.event(core.FindingEvent{At: at, Kind: core.EventResolved, Cause: core.CauseMachine, ScanID: scan, ContentVersion: 42, Reason: string(why)}, before)
	f.events[len(f.events)-1].After.InstalledVersion = version
}

func (w *World) addExceptions() {
	s := load()
	hale, okafor := w.person("j.hale"), w.person("m.okafor")
	find := func(detection, name string) *finding { return w.findingAt[ID("finding", detection+"/"+name)] }
	add := func(x core.Exception, fs ...*finding) {
		x.ID = ID("exception", x.DetectionID+"/"+x.Tag+x.FindingID)
		e := &exception{Exception: x}
		if len(fs) > 0 {
			e.DetectionSHA256 = fs[0].DetectionSHA256
		}
		w.exceptions = append(w.exceptions, e)
		for _, f := range fs {
			w.cover(e, f, x.CreatedAt)
		}
	}
	erp := find("CVE-2021-3156", "legacy-erp-01")
	add(core.Exception{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeFinding, DetectionID: erp.DetectionID, FindingID: erp.ID, Machine: ref(erp), Exposed: true, MaxPriority: erp.Priority,
		Reason:    "The vendor replaces this machine on 31 January. Only two admins can log in to it, and sudo is not used by any service.",
		TicketURL: "https://tickets.example.com/OPS-2174", CreatedBy: hale, CreatedAt: at(2026, 12, 23, 14, 2), ExpiresAt: at(2027, 1, 31, 0, 0)}, erp)
	// False alarms: findings of two detections on packages that somebody built.
	alarm := func(detection, name, installed string) *finding {
		var r model.Finding
		m := w.byName(name)
		for _, f := range w.findings {
			if f.DetectionID == detection && f.result.MatchedRow != nil {
				r = *f.result
				break
			}
		}
		distro, release := platform(m.OS)
		for _, row := range s.detections[detection].Applicability.Rows {
			if row.Distro == distro && row.Release == release {
				r.MatchedRow, r.FixedVersion = &row, row.Fixed
			}
		}
		r.InstalledVersion = installed
		f := w.addFinding(m, r, at(2026, 11, 30, 5, 12), core.OriginDetection)
		return f
	}
	mail := alarm("CVE-2025-26465", "mail-relay-01", "1:9.2p1-2+deb12u5+mail1")
	add(core.Exception{Kind: core.ExceptionFalseAlarm, Scope: core.ScopeFinding, DetectionID: mail.DetectionID, FindingID: mail.ID, Machine: ref(mail), MaxPriority: mail.Priority, Fault: core.FaultPatched,
		Reason: "The ssh client is our own build with the patch. The version does not show it.", CreatedBy: okafor, CreatedAt: at(2026, 12, 12, 10, 20), ExpiresAt: at(2027, 3, 12, 0, 0)}, mail)
	add(core.Exception{Kind: core.ExceptionFalseAlarm, Scope: core.ScopeTag, Tag: "web", DetectionID: "CVE-2023-4911", MaxPriority: model.LevelHigh, Exposed: true, Fault: core.FaultPatched,
		Reason: "glibc on two web machines is our own build with the upstream patch.", CreatedBy: hale, CreatedAt: at(2026, 12, 2, 9, 31), ExpiresAt: at(2027, 6, 30, 0, 0)},
		alarm("CVE-2023-4911", "web-01", "2.35-0ubuntu3.1+int4"), alarm("CVE-2023-4911", "web-02", "2.35-0ubuntu3.1+int4"))
	add(core.Exception{Kind: core.ExceptionAcceptedRisk, Scope: core.ScopeTag, Tag: "build", DetectionID: "CVE-2022-41741", MaxPriority: model.LevelHigh,
		Reason: "The build machines play no video. The mp4 module is switched off in the next image.", CreatedBy: okafor, CreatedAt: at(2026, 11, 4, 11, 0), ExpiresAt: at(2027, 1, 4, 0, 0)})
	ended := func(kind core.ExceptionKind, detection, name, tag string, end time.Time, why core.EndReason, by core.Actor, returned int) {
		x := core.Exception{Kind: kind, Scope: core.ScopeAll, DetectionID: detection, Tag: tag, MaxPriority: model.LevelHigh, Reason: "It could wait until the next image was built.", CreatedBy: by,
			CreatedAt: end.AddDate(0, -1, 0), ExpiresAt: end.AddDate(0, 2, 0), EndedAt: end, EndReason: why, EndedBy: core.System("engine").Actor(), Returned: returned}
		if tag != "" {
			x.Scope = core.ScopeTag
		}
		if name != "" {
			m := w.byName(name).Ref()
			x.Scope, x.Machine, x.FindingID = core.ScopeFinding, &m, ID("finding", detection+"/"+name)
		}
		if why == core.EndExpired {
			x.ExpiresAt = end
		}
		if why == core.EndRevoked {
			x.EndedBy = by
		}
		x.ID = ID("exception", "ended "+end.String())
		w.exceptions = append(w.exceptions, &exception{Exception: x})
	}
	ended(core.ExceptionFalseAlarm, "CVE-2024-6387", "payments-api-01", "", at(2026, 12, 14, 5, 12), core.EndDetectionChanged, hale, 0)
	ended(core.ExceptionAcceptedRisk, "CVE-2021-23017", "edge-lb-02", "", at(2026, 12, 9, 5, 12), core.EndWorse, okafor, 1)
	ended(core.ExceptionAcceptedRisk, "CVE-2025-26465", "", "", at(2026, 11, 30, 0, 0), core.EndExpired, hale, 20)
	ended(core.ExceptionAcceptedRisk, "CVE-2024-6387", "web-01", "", at(2026, 11, 22, 5, 12), core.EndClosed, okafor, 0)
	ended(core.ExceptionAcceptedRisk, "CVE-2023-4911", "", "database", at(2026, 11, 18, 10, 5), core.EndRevoked, hale, 5)
}

func ref(f *finding) *core.MachineRef { r := f.Machine; return &r }

// cover puts a finding under an exception.
func (w *World) cover(x *exception, f *finding, at time.Time) {
	before := f.snapshot(at)
	x.Cover(&f.Finding, at)
	x.covered = append(x.covered, core.CoveredFinding{ExceptionID: x.ID, FindingID: f.ID, Machine: f.Machine, Since: at})
	f.event(core.FindingEvent{At: at, Kind: core.EventAccepted, Cause: core.CausePerson, By: x.CreatedBy, Reason: x.Reason}, before)
}

// tags lists every tag with the number of its machines.
func (w *World) tags() []core.TagCount {
	n := map[string]int{}
	for _, m := range w.machines {
		for _, t := range m.Tags {
			n[t]++
		}
	}
	var out []core.TagCount
	for _, t := range slices.Sorted(maps.Keys(n)) {
		out = append(out, core.TagCount{Tag: t, Machines: n[t]})
	}
	return out
}

func (w *World) String() string {
	return fmt.Sprintf("estate %s: %d machines, %d findings", w.opts.Size, len(w.machines), len(w.findings))
}
