package web

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, Attack data: where the answers about attacks come from, how old they
// are, what they say about the open findings, and the switch for the links to
// threat reports.

// attackDataPage is the data of pages/settings/attack-data.html.
type attackDataPage struct {
	Seen    string // the switch as this page shows it
	Sources []attackList
	Missing string // why the lists give no answer today
	Counts  []Line
	Changes []Line
	Notices []attackNotice
	LeftOut []core.LeftOutSource
	On      bool // links to threat reports count
	Admin   bool
	Switch  Choice
}

type attackList struct {
	Name, Href, Says, Read, Holds string
	State                         Mark
	Licence                       string
}

type attackNotice struct{ Name, Text string }

func (attackDataPage) Place() string { return "/settings/attacks" }

// attackLists say what a list is about. Its number counts Holds.
var attackLists = map[model.AttackFeed]struct{ name, says, one, many string }{
	model.FeedKEV:     {"CISA, known exploited", "Used in attacks", "flaw", "flaws"},
	model.FeedSSVC:    {"CISA, assessments", "Exploit code, use, automatic or not", "flaw", "flaws"},
	model.FeedTTI:     {"TRUV.IS", "Reports with proof of active use", "report", "reports"},
	model.FeedRecords: {"CVE records", "The day of a flaw, and that code is public. The code is not read", "flaw", "flaws"},
	model.FeedNotes:   {"Notes of Provaset", "Who saw it used, and where to look for traces, each with its source", "flaw", "flaws"},
	model.FeedMapping: {"Center for Threat-Informed Defense", "Which technique goes with a flaw", "flaw", "flaws"},
	model.FeedATTACK:  {"MITRE ATT&CK", "What a technique is, and which logs show it", "technique", "techniques"},
}

func (s *Server) attackData(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	x, err := s.opts.Services.Attacks.Overview(ctx, p)
	if err != nil {
		return err
	}
	page := attackDataPage{Seen: NewForm(nil).Stored(attackValues(x.Settings), attackShared).Seen(), On: x.Settings.ThreatReports, Admin: p.Roles.Has(core.RoleAdmin), LeftOut: x.LeftOut}
	page.Switch = Choice{Name: "threat_reports", Value: "on", Many: true, On: page.On, Head: "Show links to reports of TRUV.IS, and count them", Text: "A report is linked only with proof of active use of that very flaw. Without this, no page and no report names one, and the answers rest on the other lists"}
	for _, y := range x.Sources {
		page.Sources = append(page.Sources, newAttackList(y, page.On))
		if y.Notice != "" {
			page.Notices = append(page.Notices, attackNotice{Name: attackLists[y.Feed].name, Text: core.Visible(y.Notice, 4000)})
		}
	}
	switch x.Missing {
	case "":
	case model.AttackOldData:
		page.Missing = "The lists are too old to say that there is nothing. Flaws that no list names are “not known” until new content comes."
	case model.AttackUnread:
		page.Missing = "A line of a list could not be read. Flaws that it can be about are “not known”."
	default:
		page.Missing = "The content has no lists about attacks. Every flaw is “not known”."
	}
	for _, c := range x.Counts {
		look := map[core.Attack][2]string{core.AttackUsed: {"flag-on", "x"}, core.AttackCodePublic: {"code", ""}, core.AttackNoReport: {"eye", ""}, core.AttackNotKnown: {"question", "u"}}[c.Answer]
		meaning, _, _ := strings.Cut(core.AttackMeaning(c.Answer), ". ") // the panel says once what an answer does not mean
		l := Line{Icon: look[0], Tone: look[1], Text: core.AttackLabel(c.Answer), Sub: meaning, End: num(c.Findings), Href: "/findings?" + url.Values{"attacks": {string(c.Answer)}}.Encode()}
		if c.Findings > 0 {
			l.Sub += ". " + count(c.Flaws, "flaw", "flaws")
			if c.Ransomware > 0 {
				l.Sub += ", " + num(c.Ransomware) + " used by ransomware"
			}
			if n := c.Flaws - c.Assessed; n > 0 && c.Answer == core.AttackNoReport {
				l.Sub += ", " + plural(n, "one that nobody has assessed", "%s that nobody has assessed")
			}
		}
		page.Counts = append(page.Counts, l)
	}
	for i, c := range x.Changes {
		if i == 5 {
			break
		}
		page.Changes = append(page.Changes, attackChangeLine(c, r))
	}
	return s.Render(w, r, http.StatusOK, "attack-data", "Attack data", page)
}

func newAttackList(y model.AttackSource, links bool) attackList {
	words, ok := attackLists[y.Feed]
	if !ok {
		words.name, words.says, words.one, words.many = core.Visible(y.Publisher, 100), "Not said", "entry", "entries"
	}
	out := attackList{Name: words.name, Says: words.says, Holds: count(y.Entries, words.one, words.many), Licence: core.Visible(y.Licence, 300), State: Mark{Text: "Read", Icon: "check", Kind: "good"}}
	if link, ok := core.SafeLink(y.URL); ok && y.Feed != model.FeedNotes {
		out.Href = link
	}
	out.Read = core.DayInWords(y.AsOf)
	if y.ReadOn != "" && y.ReadOn != y.AsOf {
		out.State.Text = "Read on " + dayOfText(y.ReadOn).Format("2 January")
	}
	if y.Version != "" {
		out.Name += " " + core.Visible(y.Version, 30)
	}
	// Only the silence of a list gets old. What a technique is does not.
	answers := y.Feed != model.FeedATTACK && y.Feed != model.FeedMapping && y.Feed != model.FeedNotes
	switch {
	case y.Status != "" && y.Status != model.BundleCurrent:
		out.State = Mark{Text: cmp.Or(core.Visible(y.Problem, 200), "Not the newest one"), Icon: "alert", Kind: "attend"}
	case y.Feed == model.FeedTTI && !links:
		out.State = Mark{Text: "Switched off", Icon: "more", Kind: "quiet"}
	case y.Old && answers:
		out.State = Mark{Text: "Too old to say that there is nothing", Icon: "alert", Kind: "attend"}
	}
	return out
}

func attackChangeLine(c core.AttackChange, r *Request) Line {
	title, detail := core.AttackChangeWords(c, core.Visible(c.DetectionID, 60))
	icon, tone := attackChangeLook(c)
	return Line{Icon: icon, Tone: tone, Text: title, Sub: strings.TrimPrefix(core.Visible(c.Title, 200)+". "+detail, ". "), Href: flawHref(c.DetectionID), End: day(r.Now, c.At)}
}

func attackValues(x core.AttackSettings) url.Values {
	if x.ThreatReports {
		return url.Values{"threat_reports": {"on"}}
	}
	return url.Values{}
}

var attackShared = []Shared{{Key: "threat_reports", Words: "whether links are shown", Box: true}}

func (s *Server) attackDataSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	now, err := s.opts.Services.Attacks.Overview(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Rebase(attackValues(now.Settings), attackShared) // with two answers nobody can want a third one
	x, err := s.opts.Services.Attacks.SaveSettings(r.Context(), r.Principal, core.AttackSettings{ThreatReports: form.Is("threat_reports", "on")})
	if err != nil {
		return err
	}
	f := Flash{Lead: "Links to reports of TRUV.IS are switched off.", Text: "No page and no new report names one. The answers of all flaws were made again without them."}
	if x.ThreatReports {
		f = Flash{Lead: "Links to reports of TRUV.IS are shown and count.", Text: "The answers of all flaws were made again."}
	}
	return s.Done(w, r, "/settings/attacks", f)
}

// attackChangesPage is the data of pages/settings/attack-changes.html.
type attackChangesPage struct {
	Head, Sub string
	CVE       string
	Rows      []Line
	Pager     Pager
}

func (attackChangesPage) Place() string { return "/settings/attacks" }

func (s *Server) attackChanges(w http.ResponseWriter, r *Request) error {
	cve := strings.TrimSpace(r.URL.Query().Get("cve"))
	if cve != "" && !core.IsCVE(strings.ToUpper(cve)) {
		return core.Invalidf("cve", "%s is not the number of a flaw. It looks like CVE-2023-46604.", core.Visible(cve, 40))
	}
	cve = strings.ToUpper(cve)
	list, err := s.changesOf(r.Context(), r, cve)
	if err != nil {
		return err
	}
	page := attackChangesPage{Head: "What became known about attacks", CVE: cve, Sub: "New content can say that attackers use a flaw which you have. Each change stands here for good."}
	if cve != "" {
		page.Head += " on " + cve
	}
	for _, c := range list.Items {
		page.Rows = append(page.Rows, attackChangeLine(c, r))
	}
	page.Pager = newPager(r, len(list.Items), list.Next, "")
	return s.Render(w, r, http.StatusOK, "attack-changes", page.Head, page)
}

func (s *Server) changesOf(ctx context.Context, r *Request, cve string) (core.List[core.AttackChange], error) {
	return s.opts.Services.Attacks.Changes(ctx, r.Principal, cve, core.Page{Cursor: r.URL.Query().Get("cursor"), Limit: 50})
}
