package web

import (
	"cmp"
	"net/http"
	"net/url"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// "Why does this machine not have CVE X?" There are ten answers, one of them is
// always given, and five of them say that nobody knows.

// whyPage is the data of pages/scans/why.html.
type whyPage struct {
	Crumb []Segment
	Head  string
	Here  string // the page without a question
	Field Field
	// Lead is the sentence of the page without a question.
	Lead string
	Ten  []oneOfTen

	ID       string
	Tone     string // of the verdict: d, u, x, s1
	Icon     string
	Answer   string
	Text     string
	How      []Pair
	Steps    []LogLine
	Notes    []Note
	Watch    bool // it can be watched, and nobody knows it here
	Watching bool
	CanCheck bool
	Check    string
	All      string // the page of the flaw
	Machines int
	Bundle   string
}

// oneOfTen is an answer with what it means.
type oneOfTen struct {
	Mark string
	Why
}

func (whyPage) Place() string { return "/machines" }

// whyWords are the tone, the icon and the usual sentence of an answer.
var whyWords = map[model.WhyAnswer]struct{ tone, icon, text, rests string }{
	model.AnswerNotInstalled: {"not", "box", "The CVE is about a package that is not on the machine.", "The list of installed packages of the last good scan"},
	model.AnswerRepaired:     {"not", "v-resolved", "The installed version is the one with the fix, or a newer one.", "The installed version and the version data"},
	model.AnswerNotAffected:  {"not", "v-stopped", "The vendor says so for this release, or the installed version is older than the flaw.", "A statement of the vendor"},
	model.AnswerNoStatement:  {"open", "question", "The version data says nothing about this CVE for the release of the machine. Other releases can have it.", "The version data"},
	model.AnswerNoData:       {"open", "question", "No detection and no version data name this CVE. New content can change that.", "The content in use"},
	model.AnswerNotCompared:  {"open", "no-read", "The data says nothing about this build: somebody else made it, an older release left it, or it is newer than the data.", "The origin of the package"},
	model.AnswerNotRun:       {"open", "no-read", "The detection failed on this machine, was left out, or cannot look at a machine of this kind.", "The log of the last scan"},
	model.AnswerNotRead:      {"open", "no-read", "The last scan did not get in, or could not read the part that decides.", "The log of the last scan"},
	model.AnswerHasIt:        {"has", "v-accepted", "It is there. The list of open findings can leave it out: a filter, an accepted risk or a false alarm.", "The finding"},
	model.AnswerOtherEntry:   {"set", "layers", "Another CVE stands for it here. They are one flaw under several numbers.", "The detection for the other number"},
}

func (s *Server) whyShow(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	m, err := services.Machines.Get(ctx, p, id)
	if err != nil {
		return err
	}
	name := core.Visible(m.Name, 100)
	short := calledIn(m.Name)
	asked := core.Visible(strings.TrimSpace(r.URL.Query().Get("cve")), 100)
	page := whyPage{Crumb: []Segment{{Text: "Machines", Href: "/machines"}, {Text: name, Href: "/machines/" + id}, {Text: "Why not"}}, Here: "/machines/" + id + "/why"}
	form := NewForm(url.Values{"cve": {asked}})
	field := Field{ID: "cve", Label: "CVE", InputClass: "mono", Plain: true, Placeholder: "CVE-2024-3094"}
	if asked == "" {
		page.Head = "Why does " + short + " not have a CVE?"
		page.Lead = "Write its number. One of these ten answers is always given. Three say that a machine does not have a flaw, and five say that nobody knows."
		page.Field = form.Field(field)
		for _, a := range model.WhyAnswers() {
			x := whyWords[a]
			page.Ten = append(page.Ten, oneOfTen{a.Mark().Label(), Why{Tone: x.tone, Icon: x.icon, Answer: a.Title(), Text: x.text, Reason: x.rests}})
		}
		return s.Render(w, r, http.StatusOK, "why", "Why not", page)
	}
	answer, err := services.Logs.Why(ctx, p, id, asked)
	if err != nil {
		if core.AsError(err).Code != core.CodeInvalid {
			return err
		}
		form.Refuse(err)
		page.Head, page.Lead = "Why does "+short+" not have a CVE?", "The question was not understood."
		page.Field = form.Field(field)
		if page.Field.Error == "" {
			page.Field.Error = core.AsError(err).Message
		}
		return s.Render(w, r, http.StatusBadRequest, "why", "Why not", page)
	}
	page.Field = form.Field(field)
	page.whyAnswer(r.Now, answer, short, m)
	page.All = flawHref(answer.ID)
	state, err := services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	page.Machines = state.Machines
	operator := p.Roles.Has(core.RoleOperator)
	page.CanCheck, page.Check = operator && m.Enabled, "/machines/"+id+"/check"
	if answer.ScanID != "" && operator {
		page.Bundle = "/scans/" + answer.ScanID + "/machines/" + itoa(answer.Position) + "/bundle?" + url.Values{"cve": {answer.ID}}.Encode()
	}
	if answer.ScanID != "" {
		for i := range page.How {
			if page.How[i].Name == "Scan" {
				page.How[i].Sub, page.How[i].SubHref = "Its log", "/scans/"+answer.ScanID+"/machines/"+itoa(answer.Position)+"/log"
			}
		}
	}
	if answer.Answer == model.AnswerNoData && cveNumber.MatchString(answer.ID) {
		switch page.Watching, err = services.Inbox.Watching(ctx, p, core.On{Kind: core.OnCVE, ID: answer.ID}); {
		case err == nil:
			page.Watch = true
		case core.AsError(err).Code != core.CodeInvalid:
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "why", "Why not", page)
}

func (page *whyPage) whyAnswer(now time.Time, x core.MachineWhy, name string, m core.Machine) {
	page.ID = core.Visible(x.ID, 60)
	page.Head = "Why does " + name + " not have " + page.ID + "?"
	if x.Mark == model.MarkHas {
		page.Head = "Does " + name + " have " + page.ID + "?"
	}
	page.Tone = map[model.WhyMark]string{model.MarkHas: "x", model.MarkUnknown: "u", model.MarkSee: "s1", model.MarkHasNot: "d"}[x.Mark]
	page.Icon = whyWords[x.Answer].icon
	if x.Mark == model.MarkHas {
		page.Icon = map[model.Verdict]string{model.VerdictExposed: "v-exposed", model.VerdictAffectedNotExposed: "v-stopped"}[x.Verdict]
		if page.Icon == "" {
			page.Icon = "v-unknown"
		}
		if x.ExceptionID != "" {
			page.Icon = "v-accepted"
		}
		if x.Verdict != model.VerdictExposed {
			page.Tone = "u"
		}
	}
	page.Icon = cmp.Or(page.Icon, "question")
	page.Answer = x.Mark.Label()
	if title := core.Visible(x.Title, 100); x.Mark != model.MarkHas {
		if !strings.HasPrefix(title, brand.Name) {
			title = lowerFirst(title)
		}
		page.Answer += ": " + title
	}
	page.Text = core.Visible(x.Sentence, 1000)

	add := func(p Pair) { page.How = append(page.How, p) }
	if x.FindingID != "" {
		f := Pair{Name: "Finding", Text: "Open it", Href: "/findings/" + x.FindingID}
		switch x.Status {
		case core.FindingResolved:
			f.Text = "Closed"
			if !x.ClosedAt.IsZero() {
				f.Text += " on " + longDay(x.ClosedAt)
			}
		case core.FindingAccepted:
			f.Text = "The risk is accepted"
		case core.FindingFalseAlarm:
			f.Text = "Marked as a false alarm"
		}
		add(f)
	}
	if x.ExceptionID != "" {
		e := Pair{Name: "Exception", Text: "Open it", Href: "/exceptions/" + x.ExceptionID}
		if !x.ExceptionUntil.IsZero() {
			e.Text = "Until " + longDay(x.ExceptionUntil)
		}
		add(e)
	}
	packages := core.Visible(strings.Join(x.Packages, ", "), 200)
	switch {
	case packages == "" && x.Package != "":
		packages = core.Visible(x.Package, 100)
	case packages != "" && x.Package != "" && !contains(x.Packages, x.Package):
		packages += ", installed as " + core.Visible(x.Package, 100)
	}
	if packages != "" {
		add(Pair{Name: "Package", Text: packages})
	} else {
		add(Pair{Name: "Package", Text: "Not known", None: true})
	}
	installed := Pair{Name: "Installed", Text: core.Visible(x.Installed, 120), Mono: true}
	if x.Installed == "" {
		installed.Text, installed.Mono = "Nothing to compare with", false
		installed.Late = x.Mark == model.MarkUnknown
		if x.Answer == model.AnswerNotInstalled {
			installed.Text, installed.None = "Not on this machine", true
		}
	}
	add(installed)
	switch {
	case x.Fixed != "":
		fixed := Pair{Name: "Fixed in", Text: core.Visible(x.Fixed, 120), Mono: true}
		if x.Subscription != "" {
			fixed.Sub = "Only in " + core.Visible(x.Subscription, 80) + ". The number of a version for everybody can be higher without the fix"
		}
		add(fixed)
	case x.Answer == model.AnswerNotAffected:
		add(Pair{Name: "Fixed in", Text: "Not affected", Sub: "For " + systemName(core.Visible(x.System, 60))})
	case x.Mark == model.MarkHas:
		add(Pair{Name: "Fixed in", Text: "No fixed version is known", None: true})
	}
	if x.From != "" {
		add(Pair{Name: "Came with", Text: core.Visible(x.From, 120), Mono: true})
	}
	if x.Detection != "" && x.Answer != model.AnswerNoData {
		add(Pair{Name: "Decided by", Text: "The detection " + core.Visible(x.Detection, 60), Href: "/detections/" + url.PathEscape(x.Detection)})
	} else if x.Fixed != "" || x.Answer == model.AnswerNotAffected {
		add(Pair{Name: "Decided by", Text: "The version data"})
	}
	if x.Through != "" {
		add(Pair{Name: "Stands under", Text: core.Visible(x.Through, 60), Href: page.Here + "?" + url.Values{"cve": {x.Through}}.Encode()})
	}
	if x.Source.Name != "" && x.Answer != model.AnswerNoData {
		src := Pair{Name: "Source", Text: core.Visible(cmp.Or(feeds[x.Source.Name], x.Source.Name), 100)}
		if link, ok := core.SafeLink(x.Source.URL); ok {
			src.Href, src.Away = link, true
		}
		if !x.FeedTime.IsZero() {
			src.Sub = "As of " + longDay(x.FeedTime)
		}
		add(src)
	}
	if !x.ReadAt.IsZero() {
		add(Pair{Name: "Scan", Text: sentence(moment(now, x.ReadAt)) + " UTC"})
	} else if !m.LastGoodScanAt.IsZero() && m.Kind != core.AccessWeb {
		add(Pair{Name: "Scan", Text: sentence(moment(now, m.LastGoodScanAt)) + " UTC", Sub: "What it has read is not kept"})
	} else {
		add(Pair{Name: "Scan", Text: "None that has read it", None: true})
	}
	content := Pair{Name: "Content", Text: num(int(x.ContentVersion))}
	if x.ScanContent != 0 && x.ScanContent != x.ContentVersion {
		content.Sub = "The scan had content " + num(int(x.ScanContent)) + ". The answer was made with the one of today"
	}
	add(content)
	if x.Answer == model.AnswerNoData {
		add(Pair{Name: "Usual reasons", Text: "The number is new, no source names a fixed version yet, or it is about a program that no Linux distribution ships"})
		add(Pair{Name: "Record", Text: "cve.org", Href: "https://www.cve.org/CVERecord?id=" + url.QueryEscape(page.ID), Away: true})
	}
	for i, name := range x.Missing {
		if i == 5 {
			add(Pair{Name: "", Text: "and " + num(len(x.Missing)-i) + " more"})
			break
		}
		add(Pair{Name: map[bool]string{true: "Not read", false: ""}[i == 0], Text: core.FactTitle(name), Late: true})
	}

	if x.Fault {
		page.Notes = append(page.Notes, Note{Icon: "alert", Lead: "The list and this answer do not fit together.", Text: "Both had the same content and the same facts, so this is a mistake of Provaset. The list counts. Please send a support bundle."})
	}
	if x.ErrorKind != "" && !x.Since.IsZero() {
		page.Notes = append(page.Notes, Note{Icon: "no-read", Lead: "The answer is as old as the last good scan, of " + longDay(x.Since) + ".", Text: core.ErrorKindLabel(x.ErrorKind) + " since then.", Href: "/machines/" + m.ID + "/access", Link: "Repair the access"})
	}

	told := len(page.Notes) > 0
	if said := core.Visible(m.Containers.Text(), 600); said != "" && x.Mark != model.MarkHas {
		page.Notes = append(page.Notes, Note{Icon: "box", Fact: true, Text: said + " The answer is about the machine itself."})
	}
	if t := core.TroubleOf(m); x.Answer == model.AnswerNotRead && !told && t != core.TroubleNone && t != core.TroubleNeverScanned {
		page.Notes = append(page.Notes, Note{Icon: "no-read", Lead: core.TroubleLabel(t) + ".", Text: "The last scan could not read this machine.", Href: "/machines/" + m.ID + "/access", Link: "Repair the access"})
	}

	var rows []core.LogLine
	for i := range x.Steps {
		e := x.Steps[i]
		l := core.LogLine{TraceEvent: e}
		l.Text, l.Code = core.LogText(&e)
		if e.Event == model.TraceVerdict {
			continue // it stands above
		}
		rows = append(rows, l)
	}
	for _, l := range rows {
		icon, word, tone := lineMark(l, true, false)
		y := LogLine{Icon: icon, Result: word, Tone: tone, Text: sentence(strings.TrimPrefix(l.Text, core.Visible(l.Detection, 60)+": ")), Code: l.Code}
		page.Steps = append(page.Steps, y)
	}
}
