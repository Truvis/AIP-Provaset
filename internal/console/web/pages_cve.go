package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// One flaw on all machines: who has it, and for whom nobody knows.
//
// The store knows today which machines have a finding and which were not read.
// Why a machine that was read has none is not known here: it can be repaired,
// not affected, without the package, or on a release about which the data says
// nothing. The page therefore calls no machine clear. cveAnswers is the one
// place where the groups come from, so that a service that knows the reasons
// can take over.

// cvePage is the data of pages/findings/cve.html.
type cvePage struct {
	ID, Title string
	Path      string // the address of the page
	From      string // the packages
	Chips     []Chip
	// Known is false when neither the content nor a finding names the flaw.
	Known    bool
	Machines int
	Content  int64
	// The three numbers count machines, each once.
	Have, Unknown, Rest        int
	Proof, NotRead, WithoutWhy string
	Late                       int
	Bar                        Stack
	Key                        []TickKey
	Note                       *Note
	Groups                     []cveGroup
	Released                   []platformRow
	AllReleased                string
	Changed                    []Line
	Trust                      []Pair
	Studied                    bool
	Detection                  string // the page of the detection
	Attacks                    flawAttacks
	Reports                    flawReports
	Watch, Watching            bool   // it can be watched, and this person does
	Record                     string // the address at cve.org
	// Check is the filter of the findings that can be checked again.
	Check, Export, Brief string
	Admin                bool
}

// Place: flaws stand among the detections.
func (*cvePage) Place() string { return "/detections" }

// cveGroup are the machines with one answer.
type cveGroup struct {
	ID, Icon, Tone, Title, Sub string
	N                          int
	Rows                       []cveRow
	All                        string
	Parts                      []Numbered
	Names                      []Segment
	More                       int
	Next                       *Segment
	Open                       bool
}

type cveRow struct {
	findingRow
	Who string // who works on it
}

const (
	cveRows     = 4 // of a group
	cveNames    = 6
	cveReleases = 10
)

// cveAsk is the box "Are we affected by it?".
func (s *Server) cveAsk(w http.ResponseWriter, r *Request) error {
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	if m := cveNumber.FindStringSubmatch(text); m != nil {
		SeeOther(w, r, "/cve/"+strings.ToUpper(m[1]))
		return nil
	}
	SeeOther(w, r, address("/search", url.Values{"q": {text}}))
	return nil
}

func (s *Server) cveShow(w http.ResponseWriter, r *Request) error {
	id := r.PathValue("id")
	if m := cveNumber.FindStringSubmatch(id); m != nil {
		if up := strings.ToUpper(m[1]); up != id {
			SeeOther(w, r, "/cve/"+up)
			return nil
		}
	}
	page, err := s.cveData(r.Context(), r, id)
	if err != nil {
		return err
	}
	return s.Render(w, r, http.StatusOK, "cve", core.Visible(id, 60), page)
}

// cveContent is what the content in use says about a flaw. by are the ids
// under which its findings are kept: another detection can have it among its
// aliases.
func (s *Server) cveContent(ctx context.Context, r *Request, id string) (det core.DetectionDetail, by []string, known bool, err error) {
	by = []string{id}
	det, err = s.opts.Services.Content.Detection(ctx, r.Principal, id)
	if errors.Is(err, core.ErrNotFound) {
		return det, by, false, nil
	} else if err != nil {
		return det, by, false, err
	}
	other := det.Row.AnsweredBy
	if other == "" && det.Row.ID != id {
		other = det.Row.ID
	}
	if other != "" {
		by = append(by, other)
	}
	return det, by, true, nil
}

func (s *Server) cveData(ctx context.Context, r *Request, id string) (*cvePage, error) {
	if id == "" || len(id) > 200 {
		return nil, core.NotFoundf("There is no such flaw.")
	}
	p, services, now := r.Principal, s.opts.Services, r.Now
	det, by, known, err := s.cveContent(ctx, r, id)
	if err != nil {
		return nil, err
	}
	page := &cvePage{ID: id, Path: "/cve/" + url.PathEscape(id), Title: det.Row.Title, Known: known, Admin: p.Roles.Has(core.RoleAdmin), From: core.Visible(strings.Join(det.Row.Packages, ", "), 120)}
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return nil, err
	}
	status, err := services.Content.Status(ctx, p)
	if err != nil {
		return nil, err
	}
	page.Machines, page.Content = state.Machines, status.Info.ContentVersion
	found, err := s.cveFindings(ctx, p, by)
	if err != nil {
		return nil, err
	}
	if !known && len(found) == 0 && !cveNumber.MatchString(id) {
		return nil, core.NotFoundf("There is no such flaw.")
	}
	if len(found) > 0 { // the detection can have left the content, and its findings are there
		page.Known = true
		page.Title = cmp.Or(page.Title, found[0].Title)
		page.From = cmp.Or(page.From, core.Visible(cmp.Or(found[0].Fix.Package, found[0].Package), 120))
	}
	if cveNumber.MatchString(id) {
		page.Record = "https://www.cve.org/CVERecord?id=" + id
	}
	if err := s.cveAnswers(ctx, r, page, by, found, known); err != nil {
		return nil, err
	}
	if err := s.cveAttacks(ctx, r, page, det, found); err != nil {
		return nil, err
	}
	if known {
		x := detectionPage{DetectionDetail: det, ByFeed: det.Row.Origin == core.OriginFeed}
		x.platforms()
		slices.SortStableFunc(x.Released, func(a, b platformRow) int { return cmp.Compare(b.Open, a.Open) })
		if page.Released = x.Released; len(x.Released) > cveReleases {
			page.Released, page.AllReleased = x.Released[:cveReleases], "/detections/"+url.PathEscape(det.Row.ID)
		}
		x.facts(det)
		reads := "Package and version"
		if det.Row.Conditions || det.Row.Mitigations > 0 {
			reads = "Package, version and settings"
		}
		page.Trust = append(x.Trust[:min(len(x.Trust), 2)], Pair{Name: "Reads", Text: reads})
		page.Detection, page.Studied = "/detections/"+url.PathEscape(det.Row.ID), !x.ByFeed
		if len(by) > 1 {
			page.Note = &Note{Icon: "detections", Fact: true, Text: "The detection " + core.Visible(by[1], 60) + " answers for this CVE too.", Href: "/detections/" + url.PathEscape(by[1]), Link: "Open it"}
		}
	}
	to := core.LinkedTo{CVEs: by, Products: det.Row.Packages}
	if page.Reports, err = s.flawReports(ctx, r, to, ""); err != nil {
		return nil, err
	}
	switch page.Watching, err = services.Inbox.Watching(ctx, p, core.On{Kind: core.OnCVE, ID: id}); {
	case err == nil:
		page.Watch = true
	case core.AsError(err).Code != core.CodeInvalid: // some ids of feeds cannot be watched
		return nil, err
	}
	if p.Roles.Has(core.RoleOperator) && page.Have > 0 && len(by) == 1 {
		page.Check = url.Values{"detection": by, "state": strs(openStates())}.Encode()
	}
	if to := page.Path + "/export"; s.leads(p, to) {
		page.Export = to
	}
	if s.sends(p, "/cve/{id}/brief") {
		page.Brief = page.Path + "/brief"
	}
	page.changes(now, found, det)
	return page, nil
}

// cveFindings are the open findings of a flaw, one for each machine, the most
// urgent first. An exception does not take a machine away.
func (s *Server) cveFindings(ctx context.Context, p core.Principal, by []string) ([]core.Finding, error) {
	var out []core.Finding
	seen := map[string]bool{}
	for _, id := range by {
		f := core.FindingFilter{DetectionID: id, States: openStates()}
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := s.opts.Services.Findings.List(ctx, p, f, core.SortFindingUrgency, core.Descending, page)
			if err != nil {
				return nil, err
			}
			for _, x := range list.Items {
				if !seen[x.Machine.ID] {
					seen[x.Machine.ID] = true
					out = append(out, x)
				}
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				break
			}
		}
	}
	sortForWork(out)
	return out, nil
}

// cveStates are the groups of the machines that have a flaw, the most urgent
// first: what a finding must be, and the words.
var cveStates = []struct {
	id, icon, tone, title, sub, short, kind string
	is                                      func(core.Finding) bool
}{
	{"exposed", "v-exposed", "x", "Have it, exposed", "The version is older than the fix, the part is in use, and nothing prevents the attack", "exposed", "x", shownAs(model.VerdictExposed)},
	{"by-version", "v-byver", "", "Have it, by version", "The version is older than the fix. No setting was looked at", "by version", "v", shownAs(core.ExposedByVersion)},
	{"undecided", "v-unknown", "u", "Have it, exposure unknown", "The flaw or a sign of it is there. A value that decides was not read", "undecided", "u", shownAs(model.VerdictAffectedExposureUnknown, model.VerdictPotential, model.VerdictVersionUnknown)},
	{"not-exposed", "v-stopped", "", "Have it, not exposed", "The flaw is there, and a setting keeps it from being reached", "not exposed", "s", shownAs(model.VerdictAffectedNotExposed)},
	{"accepted", "v-accepted", "", "Have it, accepted", "Somebody carries the risk until a day. The flaw is still there", "accepted", "i", func(f core.Finding) bool { return f.Status == core.FindingAccepted }},
	{"false-alarm", "v-alarm", "", "Marked as a false alarm", "The scan reports it, and somebody says that it is wrong", "marked as a false alarm", "i", func(f core.Finding) bool { return f.Status == core.FindingFalseAlarm }},
}

func shownAs(verdicts ...model.Verdict) func(core.Finding) bool {
	return func(f core.Finding) bool {
		return f.Status == core.FindingOpen && slices.Contains(verdicts, f.Shown())
	}
}

// cveAnswers divides the machines. known is false when the content says
// nothing about the flaw: then nobody looked for it, and no machine is clear.
func (s *Server) cveAnswers(ctx context.Context, r *Request, page *cvePage, by []string, found []core.Finding, known bool) error {
	p, now := r.Principal, r.Now
	has := map[string]bool{}
	for _, f := range found {
		has[f.Machine.ID] = true
		page.Late += btoi(!f.DueAt.IsZero() && f.Status == core.FindingOpen && f.DueAt.Before(now))
	}
	page.Have = len(found)
	var bar []Slice
	add := func(kind string, n int, text string) {
		bar = append(bar, Slice{Kind: kind, N: n, Text: text})
		if n > 0 {
			page.Key = append(page.Key, TickKey{Class: kind, Text: text, N: n, Counted: true})
		}
	}
	var proof []string
	for _, x := range cveStates {
		g := cveGroup{ID: x.id, Icon: x.icon, Tone: x.tone, Title: x.title, Sub: x.sub, Open: len(page.Groups) == 0}
		var some []core.Finding
		for _, f := range found {
			if x.is(f) {
				if g.N++; len(some) < cveRows {
					some = append(some, f)
				}
			}
		}
		add(x.kind, g.N, sentence(x.short))
		if g.N == 0 {
			continue
		}
		proof = append(proof, num(g.N)+" "+x.short)
		_, who, err := s.people(ctx, p, some)
		if err != nil {
			return err
		}
		for _, f := range some {
			h := newHost(f.Machine.Name, "/findings/"+f.ID)
			row := cveRow{findingRow: findingRow{Finding: f, Now: now, Name: &h, System: cmp.Or(f.OS, "Web address"), Versions: newVersions(f.InstalledVersion, f.FixedVersion), Due: newDue(now, f)}, Who: who[f.ID]}
			g.Rows = append(g.Rows, row)
		}
		if len(by) == 1 {
			q := url.Values{"detection": by, "state": {string(some[0].Status)}}
			if some[0].Status == core.FindingOpen {
				for _, v := range []model.Verdict{model.VerdictExposed, core.ExposedByVersion, model.VerdictAffectedExposureUnknown, model.VerdictPotential, model.VerdictVersionUnknown, model.VerdictAffectedNotExposed} {
					if x.is(core.Finding{Status: core.FindingOpen, Verdict: v}) || v == core.ExposedByVersion && x.id == "by-version" {
						q.Add("verdict", string(v))
					}
				}
			}
			g.All = address("/findings", q)
		}
		page.Groups = append(page.Groups, g)
	}
	if page.Proof = strings.Join(proof, ", "); page.Late > 0 {
		page.Proof += ". " + num(page.Late) + " late"
	}

	// Who could not be read, and has no finding from before.
	old := cveGroup{ID: "not-read", Icon: "no-read", Tone: "u", Title: "Not known: not read in the last scan", Sub: "Login, network or host key. The last good scan is older"}
	never := cveGroup{ID: "never-read", Icon: "no-read", Tone: "u", Title: "Not known: never read", Sub: "No scan has ever ended well here"}
	parts := map[*cveGroup]map[string]int{&old: {}, &never: {}}
	no := false
	for at := (core.Page{Limit: core.MaxPageSize}); ; {
		list, err := s.opts.Services.Machines.List(ctx, p, core.MachineFilter{Checked: &no}, core.SortMachineName, core.Ascending, at)
		if err != nil {
			return err
		}
		for _, m := range list.Items {
			if has[m.ID] {
				continue
			}
			g := &old
			if m.LastGoodScanAt.IsZero() {
				g = &never
			}
			if g.N++; len(g.Names) < cveNames {
				g.Names = append(g.Names, Segment{Text: m.Name, Href: "/machines/" + m.ID})
			}
			parts[g][core.TroubleLabel(core.TroubleOf(m))]++
		}
		if at.Cursor = list.Next; at.Cursor == "" {
			break
		}
	}
	for _, g := range []*cveGroup{&old, &never} {
		if g.N == 0 {
			continue
		}
		page.Unknown += g.N
		g.More = g.N - len(g.Names)
		for name, n := range parts[g] {
			g.Parts = append(g.Parts, Numbered{N: n, Text: name})
		}
		slices.SortFunc(g.Parts, func(a, b Numbered) int { return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Text, b.Text)) })
		g.Next = &Segment{Text: "What to do about it", Href: "/?view=security#not-checked"}
		page.Groups = append(page.Groups, *g)
	}
	if page.Unknown > 0 {
		page.NotRead = num(page.Unknown) + " could not be read"
	}
	page.Rest = max(page.Machines-page.Have-page.Unknown, 0)
	switch rest := page.Rest; {
	case rest == 0:
	case known:
		page.WithoutWhy = "Read, and nothing was found"
		page.Groups = append(page.Groups, cveGroup{ID: "no-finding", Icon: "list", Title: "Read, without a finding", Sub: "The flaw was not found there", N: rest})
	default:
		page.Unknown, page.Rest = page.Unknown+rest, 0
		page.NotRead = strings.TrimPrefix(page.NotRead+", "+num(rest)+" were not compared", ", ")
		page.Groups = append(page.Groups, cveGroup{ID: "no-data", Icon: "question", Tone: "u", N: rest, Title: "Not known: nobody looked for it", Sub: "Content " + num(int(page.Content)) + " has no detection and no version data for this flaw"})
	}
	add("n", page.Unknown, "Not known")
	add("o", page.Rest, "Without a finding")
	page.Bar = newStack("t", "Machines", 0, bar...)
	if page.Have == 0 && page.Machines > 0 {
		text := "Nothing was found on the machines that were read."
		if !known {
			text = "Provaset has no detection for " + core.Visible(page.ID, 60) + ". That says nothing about your machines."
		}
		if page.Unknown > 0 {
			text += " For " + plural(page.Unknown, "1 machine", "%s machines") + " nobody can say. That is not the same as “nobody has it”."
		}
		page.Note = &Note{Icon: "question", Text: text, Fact: known}
	}
	return nil
}

// cveAttacks fills the section about attacks and the marks of the head.
func (s *Server) cveAttacks(ctx context.Context, r *Request, page *cvePage, det core.DetectionDetail, found []core.Finding) error {
	listed := det.Row.KEV
	var entry *model.Exploited
	var threats []model.ThreatReport
	var here []timeStep
	if len(found) > 0 {
		// The entry of the list came with the scan.
		d, err := s.opts.Services.Findings.Get(ctx, r.Principal, found[0].ID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if d.Result != nil {
			entry, threats = d.Result.Exploited, d.Result.ThreatReports
		}
		listed = listed || found[0].KEV
		x := firstSeen(found)
		here = append(here, timeStep{At: x.FirstSeenAt, Tone: "a", Head: "First seen here", Text: "On " + shortName(x.Machine.Name)})
	}
	page.Attacks = newFlawAttacks(page.ID, listed && (entry != nil || len(threats) == 0), entry, threats, here...)
	if page.Attacks.Answer == "used" {
		page.Chips = append(page.Chips, Chip{Text: "Used in attacks", Icon: "flag-on", Kind: "used"})
	} else {
		page.Chips = append(page.Chips, Chip{Text: "Attacks: not known", Icon: "question"})
	}
	severity := cmp.Or(det.Row.Severity, det.Severity.Label)
	if severity == "" && len(found) > 0 {
		severity = found[0].Severity
	}
	text := map[model.Level]string{model.LevelUnknown: "Not rated", "": "Not rated"}[severity]
	text = cmp.Or(text, sentence(string(severity)))
	if det.Severity.CVSSv3 != nil {
		score, _, vector := cvssOf(det.Severity)
		text += ", CVSS " + score
		if slices.Contains(vector, "AV:L/") {
			defer func() {
				page.Chips = append(page.Chips, Chip{Text: "Needs an account on the machine"})
			}()
		}
	}
	page.Chips = append(page.Chips, Chip{Text: text})
	return nil
}

func firstSeen(found []core.Finding) core.Finding {
	return slices.MinFunc(found, func(a, b core.Finding) int { return a.FirstSeenAt.Compare(b.FirstSeenAt) })
}

// changes is what changed about the flaw, the newest first.
func (page *cvePage) changes(now time.Time, found []core.Finding, det core.DetectionDetail) {
	type change struct {
		at time.Time
		Line
	}
	var list []change
	add := func(at time.Time, x Line) {
		if !at.IsZero() {
			x.Sub = longDay(at)
			list = append(list, change{at, x})
		}
	}
	if len(found) > 0 {
		x := firstSeen(found)
		add(x.FirstSeenAt, Line{Icon: "findings", Text: "First seen here on " + shortName(x.Machine.Name), Href: "/findings/" + x.ID})
	}
	for _, x := range page.Attacks.Line {
		if x.Tone == "x" {
			add(x.At, Line{Icon: "flag-on", Tone: "x", Text: x.Head})
		}
	}
	if x := det.First; x != nil {
		add(x.At, Line{Icon: "layers", Text: "The detection came with content " + num(int(x.Version))})
	}
	if x := det.Changed; x != nil && (det.First == nil || x.Version != det.First.Version) {
		add(x.At, Line{Icon: "layers", Text: "The detection changed with content " + num(int(x.Version))})
	}
	slices.SortStableFunc(list, func(a, b change) int { return b.at.Compare(a.at) })
	for _, x := range list {
		page.Changed = append(page.Changed, x.Line)
	}
}
