package web

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the page of a finding and that of a CVE say about the flaw itself: the
// attacks, and what the organisation has written about it. What is known about
// attacks comes from Attacks.Record, and its words from core/attack_words.go.

// flawAttacks is the section about attacks. The partial "flaw-attacks" draws it.
type flawAttacks struct {
	// Answer is one of the four: used, code, none or unknown.
	Answer     string
	Lead, Text string
	Line       []timeStep
	Says       []attackSource
	Repeated   string // who says the same as another one, and is not counted
	How        []attackWay
	HowHead    string
	Look       []attackHint
	Logs       []attackHint // what ATT&CK says about logs in general
	Named      []attackName
	Read       []attackRead
	MITRE      bool // something of ATT&CK is on the page
}

// timeStep is a day on the time line. Tone is x for attacks, a for what happened
// here, d for what is done.
type timeStep struct {
	At              time.Time
	Tone, Day       string
	Head, Text, Url string
}

// attackSource is what one source says. Quote is set for its own words.
type attackSource struct {
	Name, Kind, Text, Href, Link, Day string
	Quote                             bool
}

type attackWay struct{ ID, Href, Name, Role, Why, Review string }

type attackHint struct{ Where, Text, Href, By, Review string }

type attackName struct{ Name, Says, Href, Review string }

type attackRead struct {
	Text string
	Old  bool
}

// attackAnswers are the names of the four answers in the partials.
var attackAnswers = map[core.Attack]string{core.AttackUsed: "used", core.AttackCodePublic: "code", core.AttackNoReport: "none", core.AttackNotKnown: "unknown"}

// attackWord is an answer as the partial "attacks" and the lists take it. A word
// that this page does not know is "not known".
func attackWord(a core.Attack) string { return cmp.Or(attackAnswers[a], "unknown") }

// attackOptions are the four answers for a filter.
func attackOptions() []Option {
	var out []Option
	for _, a := range model.Attacks() {
		out = append(out, Option{Value: string(a), Text: core.AttackLabel(a)})
	}
	return out
}

// attackChip is the answer at the head of a page.
func attackChip(a core.Attack) Chip {
	switch a {
	case core.AttackUsed:
		return Chip{Text: core.AttackLabel(a), Icon: "flag-on", Kind: "used"}
	case core.AttackCodePublic:
		return Chip{Text: core.AttackLabel(a), Icon: "code"}
	case core.AttackNoReport:
		return Chip{Text: "No report of attacks found", Icon: "eye"}
	}
	return Chip{Text: "Attacks: not known", Icon: "question"}
}

// attackChangeLook is how a change of what is known looks in a list.
func attackChangeLook(c core.AttackChange) (icon, tone string) {
	switch {
	case c.After.Used() && !c.Better():
		return "flag-on", "x"
	case c.After.Answer == core.AttackCodePublic:
		return "code", ""
	case c.After.Answer == core.AttackNotKnown:
		return "question", "u"
	}
	return "flag", ""
}

// dayOfText reads a day such as 2026-11-02, or a month such as 2026-11. A text that
// is neither is zero.
func dayOfText(s string) time.Time {
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		d, _ = time.Parse("2006-01", s)
	}
	return d
}

// shortDay is the same for a narrow place.
func shortDay(s string) string {
	d := dayOfText(s)
	switch {
	case d.IsZero():
		return core.Visible(s, 20)
	case len(s) == len("2006-01"):
		return d.Format("Jan 2006")
	}
	return d.Format("2 Jan 2006")
}

// feedNames are the lists about attacks in a sentence.
var feedNames = map[model.AttackFeed]string{model.FeedKEV: "CISA list", model.FeedSSVC: "CISA assessments", model.FeedRecords: "CVE records", model.FeedTTI: "TRUV.IS reports", model.FeedNotes: "Notes of Provaset", model.FeedATTACK: "ATT&CK", model.FeedMapping: "Techniques of MITRE"}

// newFlawAttacks says what is known about attacks. here are days of this console
// that stand between the others.
func newFlawAttacks(r core.AttackRecord, here ...timeStep) flawAttacks {
	x := flawAttacks{Answer: attackWord(r.Answer), Line: here}
	lead, rest, more := strings.Cut(core.Visible(r.Sentence, 1000), ". ")
	if more {
		lead += "."
	}
	x.Lead, x.Text = lead, strings.TrimSpace(rest+" "+core.Visible(r.Need, 300))

	for _, d := range r.Timeline {
		title, detail := core.AttackDayWords(d)
		step := timeStep{At: dayOfText(d.Day), Day: shortDay(d.Day), Head: title, Text: detail}
		if d.Attack {
			step.Tone = "x"
		}
		x.Line = append(x.Line, step)
	}
	slices.SortStableFunc(x.Line, func(a, b timeStep) int { return a.At.Compare(b.At) })
	for i := range x.Line {
		x.Line[i].Day = cmp.Or(x.Line[i].Day, x.Line[i].At.UTC().Format("2 Jan 2006"))
	}

	for _, y := range r.Statements {
		x.Says = append(x.Says, newAttackSource(y))
	}
	for _, y := range r.Looked {
		z := newAttackSource(y)
		if z.Kind = "looked, saw no sign"; z.Text == "" {
			z.Text = "It looked for attacks and saw none."
		}
		x.Says = append(x.Says, z)
	}
	for _, c := range r.Code {
		z := attackSource{Name: core.Visible(c.Publisher, 100), Kind: "exploit code is public", Text: "Code exists. It makes no statement about attacks.", Day: shortDay(c.Since)}
		if c.Level == model.CodeConcept {
			z.Kind = "a proof of concept is public"
		}
		if c.Where != "" {
			z.Text = "Code is on " + core.Visible(c.Where, 100) + ". It makes no statement about attacks."
		}
		if c.Feed == model.FeedSSVC && r.Assessment != nil {
			z.Href, z.Link = r.Assessment.URL, "Assessment"
		}
		x.Says = append(x.Says, z)
	}
	var names []string
	for _, y := range r.Repeated {
		name := core.Visible(y.Publisher, 100)
		if y.Feed == model.FeedSSVC {
			name = "The assessment of CISA"
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		x.Repeated = someOf(names, 4) + plural(len(names), " says the same as one above and is not counted.", " say the same as one above and are not counted.")
	}

	x.HowHead = "How they would get in"
	if r.Answer == core.AttackUsed {
		x.HowHead = "How they get in"
	}
	for _, t := range r.Techniques {
		x.MITRE = true
		role := ""
		if t.Role != model.RoleWayIn { // the heading says that one
			role = core.AttackRoleWords(t.Role)
		}
		x.How = append(x.How, attackWay{ID: core.Visible(t.ID, 20), Href: t.URL, Name: core.Visible(t.Name, 200), Role: role, Why: core.Visible(t.Why, 300), Review: core.AttackReviewWords(t.AttackReview)})
		if !t.Fits("Linux") {
			continue
		}
		for _, l := range t.Logs {
			if len(l.Platforms) > 0 && !slices.Contains(l.Platforms, "Linux") || l.Text == "" {
				continue
			}
			var where []string
			for _, y := range l.Sources {
				if name := core.Visible(strings.TrimSpace(y.Name+" "+y.Channel), 120); !slices.Contains(where, name) {
					where = append(where, name)
				}
			}
			x.Logs = append(x.Logs, attackHint{Where: strings.Join(where, "; "), Text: core.Visible(l.Text, 800), Href: l.URL, By: "ATT&CK " + core.Visible(l.ID, 20)})
		}
	}
	for _, h := range r.Hints {
		var where []string
		for _, y := range h.LookIn {
			where = append(where, core.Visible(y, 200))
		}
		x.Look = append(x.Look, attackHint{Where: strings.Join(where, ", "), Text: core.Visible(h.Text, 500), Href: h.URL, By: core.Visible(h.Publisher, 100), Review: core.AttackReviewWords(h.AttackReview)})
	}
	for _, n := range r.Named {
		says := map[string]string{"exploited": "used it", "attributed": "is held responsible for the attacks", "similar": "works in a similar way", "suspected": "is suspected", "researched": "has looked into it"}[n.Says]
		x.Named = append(x.Named, attackName{Name: core.Visible(n.Name, 100), Says: cmp.Or(says, core.Visible(n.Says, 40)) + ", says " + core.Visible(n.Publisher, 100) + ", " + shortDay(n.Published), Href: n.URL, Review: core.AttackReviewWords(n.AttackReview)})
	}
	for _, f := range r.Read {
		if f.Feed == model.FeedATTACK || f.Feed == model.FeedMapping {
			continue // they say nothing about whether a flaw is used
		}
		name := cmp.Or(feedNames[f.Feed], core.Visible(f.Publisher, 60))
		y := attackRead{Text: name + " of " + core.DayInWords(f.AsOf), Old: f.Old}
		if f.Old {
			y.Text += ", too old to say that there is nothing"
		}
		x.Read = append(x.Read, y)
	}
	return x
}

func newAttackSource(y model.AttackStatement) attackSource {
	z := attackSource{Name: core.Visible(y.Publisher, 100), Kind: lowerFirst(core.AttackHandWords(y.Hand)), Href: y.URL, Link: "Source"}
	switch day := cmp.Or(y.Published, y.Listed, y.AsOf); {
	case day != "":
		z.Day = shortDay(day)
	}
	switch {
	case y.Feed == model.FeedKEV:
		z.Link, z.Text = "Entry", "Known exploited."
		if y.URL == "" || y.Listed == "" {
			z.Text = core.Visible(y.Title, 300) + "."
		}
		switch y.Ransomware {
		case model.RansomwareKnown:
			z.Text += " Ransomware use: known."
		case model.RansomwareNotKnown:
			z.Text += " Ransomware use: not known to CISA."
		}
		if y.Due != "" {
			z.Text += " Date for US agencies: " + shortDay(y.Due) + "."
		}
	case y.Words != "":
		z.Text, z.Quote = core.Visible(y.Words, 500), true
	default:
		z.Text = core.Visible(y.Title, 300)
	}
	if y.Report != "" {
		z.Link = core.Visible(y.Report, 64)
		if y.Title != "" && y.Words != "" {
			z.Name += ", " + core.Visible(y.Title, 200)
		}
	}
	if y.LastReported != "" {
		z.Kind += ". Latest activity " + shortDay(y.LastReported)
	}
	if y.By != model.MadeByFeed && y.By != "" {
		z.Kind += ". " + core.AttackReviewWords(y.AttackReview)
	}
	return z
}

// attackRecord is what is known about attacks on the flaw of a detection. An entry
// of a feed without a CVE number has none: nobody asked a list for it.
func (s *Server) attackRecord(ctx context.Context, r *Request, id string) (core.AttackRecord, error) {
	if !core.IsCVE(id) {
		return core.NewAttackRecord(&model.AttackRecord{ID: id, Answer: core.AttackNotKnown, Missing: model.AttackNotNamed}, ""), nil
	}
	return s.opts.Services.Attacks.Record(ctx, r.Principal, id)
}

// attackOf is the answer alone, for a list whose rows do not have it.
func (s *Server) attackOf(ctx context.Context, r *Request, id string) (core.Attack, error) {
	x, err := s.attackRecord(ctx, r, id)
	return x.Answer, err
}

// flawReports are the links of the organisation, and the ticket of a finding.
type flawReports struct {
	Rows []flawLink
	// Folded are links for a tag of the machine. They show when somebody asks.
	Folded []flawLink
	Add    string // the page that adds one
	None   string
	Brief  string // the form that makes a threat brief
	Rest   string // more reports of this console
}

type flawLink struct {
	Icon, Tone, Title, Sub, Href string
	Handling                     core.Handling
	Own                          bool // a page of this console
}

// linkIcons are the icons of the kinds of links.
var linkIcons = map[core.LinkKind]string{core.LinkReport: "book", core.LinkTicket: "ticket", core.LinkHunt: "aim", core.LinkPlaybook: "file", core.LinkAdvisory: "alert"}

func (s *Server) flawReports(ctx context.Context, r *Request, to core.LinkedTo, ticket string) (flawReports, error) {
	list, err := s.opts.Services.OwnReports.For(ctx, r.Principal, to)
	if err != nil {
		return flawReports{}, err
	}
	return s.linkedReports(r, list, to.CVEs, ticket), nil
}

func (s *Server) linkedReports(r *Request, list core.LinkedReports, cves []string, ticket string) flawReports {
	x := flawReports{None: "Nobody has linked a report yet."}
	row := func(l core.Linked) flawLink {
		out := flawLink{Icon: cmp.Or(linkIcons[l.Kind], "link"), Tone: "a", Title: core.Visible(l.Title, core.MaxLinkTitle), Href: l.URL, Handling: l.Handling}
		say := []string{cmp.Or(core.Visible(l.Owner, 80), core.Visible(list.From, 80))}
		if !l.Day.IsZero() {
			say = append(say, longDay(l.Day))
		}
		say = append(say, map[core.LinkTarget]string{core.LinkCVE: "for this flaw", core.LinkProduct: "for the product " + core.Visible(l.Target, 60), core.LinkTechnique: "for the technique " + core.Visible(l.Target, 60), core.LinkTag: "for the tag " + core.Visible(l.Target, 60)}[l.Why])
		out.Sub = strings.Join(say, ", ")
		if l.Old {
			out.Sub += ". Old: nobody has read it again since " + longDay(l.ReviewBy)
		}
		return out
	}
	for _, l := range list.Open {
		x.Rows = append(x.Rows, row(l))
	}
	for _, l := range list.Folded {
		x.Folded = append(x.Folded, row(l))
	}
	if t := ticketOf(ticket); !t.None {
		x.Rows = append(x.Rows, flawLink{Icon: "ticket", Title: t.Text, Href: t.Href, Sub: "The ticket of this finding. A link, its state is not read"})
	}
	if s.mayOpen(r.Principal, "/own-reports/new") && len(cves) > 0 {
		x.Add = address("/own-reports/new", url.Values{"cve": {cves[0]}})
	}
	return x
}
