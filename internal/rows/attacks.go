package rows

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

// Files of the kind attacks (SPEC section 7.4): one for each public list, so
// that a list is removed by removing one entry. Nothing here decides a verdict.

const (
	maxAttackText = 1000
	maxTechniques = 40
	maxLogs       = 20
	maxCodePlaces = 5
	maxNotice     = 1000
)

// attackFile is one of these files.
type attackFile struct {
	feed    model.AttackFeed
	entry   model.Bundle
	readOn  string
	notice  string
	version string

	// unread are the flaws whose line could not be read, and nameless is true when
	// such a line does not even say which flaw it is about.
	unread   map[ID]bool
	nameless bool

	kev        map[ID]kevDetail
	ssvc       map[ID]ssvc
	records    map[ID]cveRecord
	techniques map[string]*technique
	mapping    map[ID][]mapped
}

func (f *attackFile) empty() bool { return f == nil || f.size() == 0 }

func (f *attackFile) size() int {
	return len(f.kev) + len(f.ssvc) + len(f.records) + len(f.techniques) + len(f.mapping)
}

// forget takes out what the file says about a CVE that the index withdraws.
func (f *attackFile) forget(id ID) {
	delete(f.kev, id)
	delete(f.ssvc, id)
	delete(f.records, id)
	delete(f.mapping, id)
}

// leaves notes the lines that could not be read: the silence of the list says
// nothing about those flaws.
func (f *attackFile) leaves(skipped []SkippedLine) {
	for _, s := range skipped {
		if id, err := parseID([]byte(s.Name)); err == nil {
			if f.unread == nil {
				f.unread = map[ID]bool{}
			}
			f.unread[id] = true
		} else {
			f.nameless = true
		}
	}
}

// kevDetail are the fields of the CISA catalogue that signals.json.gz does not
// have.
type kevDetail struct {
	KEV
	name, about, asked string
	triage             bool
}

// ssvc is packed: there is one for every second flaw.
type ssvc struct {
	on           day
	exploitation uint8 // place in ssvcWords
	automatable  bool
	total        bool
}

var ssvcWords = []string{model.SSVCNone, model.SSVCPoC, model.SSVCActive}

// day is a calendar day as the number 20231003. 0 is none.
type day int32

func dayOf(s string) (day, bool) {
	if !validDate(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s[:4] + s[5:7] + s[8:])
	return day(n), err == nil
}

func (d day) String() string {
	if d == 0 {
		return ""
	}
	return fmt.Sprintf("%04d-%02d-%02d", d/10000, d/100%100, d%100)
}

type cveRecord struct {
	published day
	code      []codePlace
}

type codePlace struct{ at, by string }

type technique struct {
	name      string
	platforms []string
	logs      []model.AttackLogs
}

type mapped struct{ id, role, was string }

type attackHeader struct {
	header
	ReadOn  string `json:"read_on"`
	Notice  string `json:"notice"`
	Version string `json:"version"`
}

func (f *File) parseAttackHeader(line []byte) error {
	var h attackHeader
	if err := json.Unmarshal(line, &h, strict); err != nil {
		return err
	}
	if err := f.checkHeader(h.header); err != nil {
		return err
	}
	feed := model.AttackFeed(h.Feed)
	switch {
	case !slices.Contains(model.PackedAttackFeeds(), feed):
		return fmt.Errorf("this version of Provaset does not know the list %q", clip(h.Feed, 64))
	case string(h.Ecosystem)+string(h.PackageKind) != "" || h.Subscription != nil || h.Published != nil:
		return errors.New("a file about attacks has no ecosystem, package_kind, subscription or published")
	case !validDate(h.ReadOn):
		return errors.New("read_on is not a day")
	case h.Notice != "" && (!oneLine(h.Notice) || utf8.RuneCountInString(h.Notice) > maxNotice):
		return fmt.Errorf("notice is not one line of at most %d characters", maxNotice)
	case h.Version != "" && (!oneLine(h.Version) || len(h.Version) > 40):
		return errors.New("version is not a short text on one line")
	}
	f.attacks = &attackFile{feed: feed, entry: f.Entry, readOn: h.ReadOn, notice: h.Notice, version: h.Version}
	return nil
}

// parseAttacks reads the lines. A bad line is left out and named, like one of
// the titles.
func (f *File) parseAttacks(data []byte) error {
	a := f.attacks
	n := f.Entry.Records
	var take func(line []byte) (key string, err error)
	byCVE := func(read func(line []byte) (string, error), keep func(ID)) func([]byte) (string, error) {
		return func(line []byte) (string, error) {
			text, err := read(line)
			if text == "" {
				return "", cmpErr(err, "the line has no id")
			}
			id, perr := parseID([]byte(text))
			if perr != nil {
				return "", fmt.Errorf("id %q: %w", clip(text, 40), perr)
			}
			if err == nil {
				keep(id)
			}
			return text, err
		}
	}
	switch a.feed {
	case model.FeedKEV:
		a.kev = make(map[ID]kevDetail, n)
		var k kevDetail
		take = byCVE(func(line []byte) (id string, err error) { id, k, err = readKEV(line); return id, err }, func(id ID) { a.kev[id] = k })
	case model.FeedSSVC:
		a.ssvc = make(map[ID]ssvc, n)
		var s ssvc
		take = byCVE(func(line []byte) (id string, err error) { id, s, err = readSSVC(line); return id, err }, func(id ID) { a.ssvc[id] = s })
	case model.FeedRecords:
		a.records = make(map[ID]cveRecord, n)
		var r cveRecord
		take = byCVE(func(line []byte) (id string, err error) { id, r, err = readRecord(line); return id, err }, func(id ID) { a.records[id] = r })
	case model.FeedMapping:
		a.mapping = make(map[ID][]mapped, n)
		var m []mapped
		take = byCVE(func(line []byte) (id string, err error) { id, m, err = readMapping(line); return id, err }, func(id ID) { a.mapping[id] = m })
	case model.FeedATTACK:
		a.techniques = make(map[string]*technique, n)
		take = func(line []byte) (string, error) {
			id, t, err := readTechnique(line, a.entry.URL)
			if err == nil {
				a.techniques[id] = t
			}
			return id, err
		}
	}
	last := ""
	return eachLine(data, func(number int, line []byte) error {
		if len(line) > maxLineBytes {
			return f.skip(number, "", errors.New("the line is longer than 4 MB"))
		}
		key, err := take(line)
		if key != "" {
			if key <= last {
				return fmt.Errorf("line %d: %s comes after %s: lines are in ascending order and an id is not repeated", number, clip(key, 40), last)
			}
			last = key
		}
		if err != nil {
			return f.skip(number, clip(key, 40), err)
		}
		return nil
	})
}

func cmpErr(err error, text string) error {
	if err != nil {
		return err
	}
	return errors.New(text)
}

// line decodes one line and returns its id also when the rest of it is bad.
func attackLine[T any](raw []byte) (v T, err error) {
	return v, json.Unmarshal(raw, &v, strict)
}

func shortText(what, s string, limit int, needed bool) error {
	if s == "" && !needed {
		return nil
	}
	if !oneLine(s) || utf8.RuneCountInString(s) > limit {
		return fmt.Errorf("%s is not one line of at most %d characters", what, limit)
	}
	return nil
}

func readKEV(raw []byte) (string, kevDetail, error) {
	l, err := attackLine[struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Added      string `json:"added"`
		Due        string `json:"due"`
		Ransomware *bool  `json:"ransomware"`
		Triage     *bool  `json:"triage"`
		About      string `json:"about"`
		Asked      string `json:"asked"`
	}](raw)
	if err != nil {
		return l.ID, kevDetail{}, err
	}
	if err := errors.Join(shortText("name", l.Name, 300, true), shortText("about", l.About, maxAttackText, false), shortText("asked", l.Asked, maxAttackText, false)); err != nil {
		return l.ID, kevDetail{}, err
	}
	if !validDate(l.Added) || l.Due != "" && !validDate(l.Due) || l.Ransomware == nil || l.Triage == nil {
		return l.ID, kevDetail{}, errors.New("added, due, ransomware or triage is missing or has another form")
	}
	return l.ID, kevDetail{KEV: KEV{Added: l.Added, Due: l.Due, Ransomware: *l.Ransomware}, name: l.Name, about: l.About, asked: l.Asked, triage: *l.Triage}, nil
}

func readSSVC(raw []byte) (string, ssvc, error) {
	l, err := attackLine[struct {
		ID           string `json:"id"`
		Exploitation string `json:"exploitation"`
		Automatable  *bool  `json:"automatable"`
		Impact       string `json:"impact"`
		On           string `json:"on"`
	}](raw)
	if err != nil {
		return l.ID, ssvc{}, err
	}
	word := slices.Index(ssvcWords, l.Exploitation)
	on, ok := dayOf(l.On)
	if word < 0 || l.Automatable == nil || l.Impact != "partial" && l.Impact != "total" || !ok {
		return l.ID, ssvc{}, errors.New("a value of the assessment is missing or has another form")
	}
	return l.ID, ssvc{on: on, exploitation: uint8(word), automatable: *l.Automatable, total: l.Impact == "total"}, nil
}

// codeBy says who put the tag "exploit" on a reference of a CVE record.
var codeBy = map[string]string{"issuer": "Issuer of the CVE record", "cisa": "CISA", "program": "CVE Program"}

func readRecord(raw []byte) (string, cveRecord, error) {
	l, err := attackLine[struct {
		ID        string `json:"id"`
		Published string `json:"published"`
		Exploit   []struct {
			At string `json:"at"`
			By string `json:"by"`
		} `json:"exploit"`
	}](raw)
	if err != nil {
		return l.ID, cveRecord{}, err
	}
	var r cveRecord
	if l.Published != "" {
		var ok bool
		if r.published, ok = dayOf(l.Published); !ok {
			return l.ID, r, errors.New("published is not a day")
		}
	}
	if len(l.Exploit) > maxCodePlaces || r.published == 0 && len(l.Exploit) == 0 {
		return l.ID, cveRecord{}, fmt.Errorf("a line has a day or 1 to %d places", maxCodePlaces)
	}
	for _, x := range l.Exploit {
		if codeBy[x.By] == "" || !validHost(x.At) {
			return l.ID, cveRecord{}, errors.New("a place is not the name of a site, or nobody known names it")
		}
		r.code = append(r.code, codePlace{x.At, x.By})
	}
	return l.ID, r, nil
}

// validHost reports whether s is a host name in lower case with a dot.
func validHost(s string) bool { return len(s) <= 253 && validSite("https://"+s+"/") }

func readMapping(raw []byte) (string, []mapped, error) {
	l, err := attackLine[struct {
		ID         string `json:"id"`
		Techniques []struct {
			ID   string `json:"id"`
			Role string `json:"role"`
			Was  string `json:"was"`
		} `json:"techniques"`
	}](raw)
	if err != nil {
		return l.ID, nil, err
	}
	if len(l.Techniques) < 1 || len(l.Techniques) > maxTechniques {
		return l.ID, nil, fmt.Errorf("a line has 1 to %d techniques", maxTechniques)
	}
	var out []mapped
	for _, t := range l.Techniques {
		if !validTechnique(t.ID) || t.Was != "" && !validTechnique(t.Was) || !slices.Contains(model.AttackRoles(), t.Role) {
			return l.ID, nil, errors.New("a technique or its role has another form")
		}
		out = append(out, mapped{t.ID, t.Role, t.Was})
	}
	return l.ID, out, nil
}

// validTechnique reports whether s is T1190 or T1059.004.
func validTechnique(s string) bool {
	head, sub, dotted := strings.Cut(s, ".")
	digits := func(s string) bool { return !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) }
	return len(head) == 5 && head[0] == 'T' && digits(head[1:]) && (!dotted || len(sub) == 3 && digits(sub))
}

func readTechnique(raw []byte, page string) (string, *technique, error) {
	l, err := attackLine[struct {
		ID        string   `json:"id"`
		Name      string   `json:"name"`
		Platforms []string `json:"platforms"`
		Logs      []struct {
			ID        string   `json:"id"`
			Strategy  string   `json:"strategy"`
			Platforms []string `json:"platforms"`
			Text      string   `json:"text"`
			Sources   []struct {
				Name    string `json:"name"`
				Channel string `json:"channel"`
				Shows   string `json:"shows"`
			} `json:"sources"`
		} `json:"logs"`
	}](raw)
	if err != nil {
		return l.ID, nil, err
	}
	if !validTechnique(l.ID) {
		return "", nil, fmt.Errorf("%q is no technique", clip(l.ID, 40))
	}
	words := func(list []string) bool {
		return len(list) > 0 && len(list) <= 30 && !slices.ContainsFunc(list, func(s string) bool { return !oneLine(s) || len(s) > 60 })
	}
	if err := shortText("name", l.Name, 200, true); err != nil {
		return l.ID, nil, err
	}
	if !words(l.Platforms) || len(l.Logs) > maxLogs {
		return l.ID, nil, errors.New("the platforms or the number of logs have another form")
	}
	t := &technique{name: l.Name, platforms: l.Platforms}
	for _, g := range l.Logs {
		if !validAnalytic(g.ID, "AN") || !validAnalytic(g.Strategy, "DET") || !words(g.Platforms) || len(g.Sources) > maxLogs {
			return l.ID, nil, errors.New("a log has another form")
		}
		if err := shortText("text", g.Text, maxAttackText, false); err != nil {
			return l.ID, nil, err
		}
		out := model.AttackLogs{ID: g.ID, URL: siteOf(page) + "detectionstrategies/" + g.Strategy + "/#" + g.ID, Platforms: g.Platforms, Text: g.Text, Sources: []model.AttackLogSource{}}
		for _, s := range g.Sources {
			if err := errors.Join(shortText("name", s.Name, 200, true), shortText("channel", s.Channel, 600, false), shortText("shows", s.Shows, 200, false)); err != nil {
				return l.ID, nil, err
			}
			out.Sources = append(out.Sources, model.AttackLogSource{Name: s.Name, Channel: s.Channel, Shows: s.Shows})
		}
		t.logs = append(t.logs, out)
	}
	return l.ID, t, nil
}

func validAnalytic(s, prefix string) bool {
	n, ok := strings.CutPrefix(s, prefix)
	return ok && len(n) == 4 && !strings.ContainsFunc(n, func(r rune) bool { return r < '0' || r > '9' })
}

// siteOf is the site of an address: https://attack.mitre.org/
func siteOf(address string) string {
	rest, _ := strings.CutPrefix(address, "https://")
	host, _, _ := strings.Cut(rest, "/")
	return "https://" + host + "/"
}

// publisherOf names who stands behind a list.
var publisherOf = map[model.AttackFeed]string{
	model.FeedKEV: "CISA", model.FeedSSVC: "CISA", model.FeedRecords: "CVE Program", model.FeedATTACK: "MITRE ATT&CK",
	model.FeedMapping: "Center for Threat-Informed Defense", model.FeedNotes: "Provaset",
}

// attackFeeds is the order of the sources on a page.
var attackFeeds = []model.AttackFeed{model.FeedKEV, model.FeedSSVC, model.FeedTTI, model.FeedRecords, model.FeedNotes, model.FeedMapping, model.FeedATTACK}

// AttackSources lists the sources of the answers with their age at now. A list
// that the content has without a usable copy is there too, with its problem.
func (d *Data) AttackSources(now time.Time) []model.AttackSource {
	out := []model.AttackSource{}
	if d == nil {
		return out
	}
	for i := range d.loaded {
		l := &d.loaded[i]
		e := l.Entry
		if l.File != nil {
			e = l.File.Entry
		}
		feed := model.AttackFeed(e.Feed)
		if e.Kind != model.BundleAttacks && e.Kind != model.BundleIntel || d.threatsOff && feed == model.FeedTTI {
			continue
		}
		s := model.AttackSource{Feed: feed, Publisher: publisherOf[feed], URL: siteOfFeed(e), Licence: e.Licence, AsOf: e.FeedTime.UTC().Format(time.DateOnly), Entries: e.Records, Status: l.Status, Problem: l.Reason}
		if l.File != nil && l.File.publisher != "" {
			s.Publisher = l.File.publisher
		}
		if s.Publisher == "" {
			s.Publisher = clip(e.Feed, 100)
		}
		if l.File == nil {
			s.Entries, s.Old = 0, true
			out = append(out, s)
			continue
		}
		s.ReadOn = s.AsOf
		if a := l.File.attacks; a != nil {
			s.ReadOn, s.Notice, s.Version, s.Entries = a.readOn, a.notice, a.version, a.size()
		}
		s.Old = aged(s.ReadOn, now)
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b model.AttackSource) int {
		return slices.Index(attackFeeds, a.Feed) - slices.Index(attackFeeds, b.Feed)
	})
	return out
}

// siteOfFeed is an address for a person: the page of the list without the place
// for an id.
func siteOfFeed(e model.Bundle) string {
	page, _, _ := strings.Cut(e.URL, "{id}")
	if e.Kind == model.BundleAttacks && page != e.URL {
		if i := strings.IndexByte(page, '?'); i >= 0 {
			page = page[:i]
		}
	}
	return page
}

// aged reports whether a source was read so long ago that its silence says
// nothing any more. The day counts in full.
func aged(readOn string, now time.Time) bool {
	t, err := time.Parse(time.DateOnly, readOn)
	return err != nil || !now.UTC().Before(t.AddDate(0, 0, model.MaxAttackAge+1))
}

// silence says why the silence of the two lists that decide about attacks and
// about code means nothing, "" when it does mean something.
func (d *Data) silence(now time.Time) string {
	if d == nil {
		return model.AttackNoData
	}
	why := ""
	for _, feed := range []model.AttackFeed{model.FeedKEV, model.FeedSSVC} {
		f := d.attacks[feed]
		switch {
		case f == nil && (feed == model.FeedSSVC || len(d.kev) > 0): // what the list of CISA names is known
			return model.AttackOneList
		case f == nil:
			return model.AttackNoData
		case aged(f.readOn, now):
			why = model.AttackOldData
		case f.nameless && why == "":
			why = model.AttackUnread
		}
	}
	return why
}

// unheard says why the silence of the two lists means nothing for one flaw: its line
// could not be read, or it is younger than a list. "" when it does mean something.
func (d *Data) unheard(c ID) string {
	var published day
	if f := d.attacks[model.FeedRecords]; f != nil {
		published = f.records[c].published
	}
	for _, feed := range []model.AttackFeed{model.FeedKEV, model.FeedSSVC} {
		f := d.attacks[feed]
		if f == nil {
			continue // silence says it
		}
		if f.unread[c] {
			return model.AttackUnread
		}
		if read, ok := dayOf(f.readOn); ok && published > read {
			return model.AttackTooNew
		}
	}
	return ""
}

// AttackMark is the short form of a record, for a list of flaws.
type AttackMark struct {
	Answer model.Attack
	// Listed is true when CISA lists the flaw, Reported when a threat report
	// proves its use, Assessed when CISA has looked at it.
	Listed, Reported, Assessed bool
	Ransomware, TracesFirst    bool
	// Since is the first day of the first use or, without one, of the first
	// list or report.
	Since   string
	Missing string
}

// Attacks answers for many flaws at one moment.
type Attacks struct {
	data    *Data
	silence string
}

// Missing says why every answer but "used" is "not known" at that moment, "" when
// the lists are there and young enough.
func (a Attacks) Missing() string { return a.silence }

// AttacksAt prepares the answers for one moment.
func (d *Data) AttacksAt(now time.Time) Attacks { return Attacks{d, d.silence(now)} }

// Mark answers for one flaw. named is false for one that the content knows
// nothing about.
func (a Attacks) Mark(id string, named bool) AttackMark {
	d := a.data
	c, ok := ParseCVE(id)
	if d == nil || !ok {
		return AttackMark{Answer: model.AttackNotKnown, Missing: model.AttackNoData}
	}
	var m AttackMark
	since := func(day string) {
		if day != "" && (m.Since == "" || day < m.Since) {
			m.Since = day
		}
	}
	used, code := false, false
	if k, ok := d.kev[c]; ok {
		used, m.Listed = true, true
		m.Ransomware = k.Ransomware
		since(k.Added)
	}
	if f := d.attacks[model.FeedKEV]; f != nil {
		if k, ok := f.kev[c]; ok {
			used, m.Listed = true, true
			m.Ransomware, m.TracesFirst = m.Ransomware || k.Ransomware, k.triage
			since(k.Added)
		}
	}
	if len(d.threats[c]) > 0 {
		used, m.Reported = true, true
	}
	if n := d.notes[c]; n != nil && n.uses() {
		for _, s := range n.Statements {
			if s.Hand == model.HandRepeated {
				continue
			}
			used, m.Ransomware = true, m.Ransomware || s.Ransomware
			since(s.Published)
			since(s.Observed)
		}
	}
	if f := d.attacks[model.FeedSSVC]; f != nil {
		if s, ok := f.ssvc[c]; ok {
			m.Assessed = true
			switch ssvcWords[s.exploitation] {
			case model.SSVCActive:
				used = true
			case model.SSVCPoC:
				code = true
			}
		}
	}
	if f := d.attacks[model.FeedRecords]; f != nil && len(f.records[c].code) > 0 {
		code = true
	}
	switch {
	case used:
		m.Answer = model.AttackUsed
	case a.silence != "":
		m.Answer, m.Missing = model.AttackNotKnown, a.silence
	case !named:
		m.Answer, m.Missing = model.AttackNotKnown, model.AttackNotNamed
	case d.unheard(c) != "":
		m.Answer, m.Missing = model.AttackNotKnown, d.unheard(c)
	case code:
		m.Answer = model.AttackCodePublic
	default:
		m.Answer = model.AttackNoReport
	}
	if !used {
		m.Since = ""
	}
	return m
}

// Attack returns the whole record of a flaw. It is never nil. named is false
// for one that the content knows nothing about.
func (d *Data) Attack(id string, now time.Time, named bool) *model.AttackRecord {
	m := d.AttacksAt(now).Mark(id, named)
	r := &model.AttackRecord{ID: id, Answer: m.Answer, Missing: m.Missing, TracesFirst: m.TracesFirst}
	defer r.Normalize()
	c, ok := ParseCVE(id)
	if d == nil || !ok {
		return r
	}
	r.Read = d.AttackSources(now)
	names := map[model.AttackFeed]bool{}
	d.listed(c, r, names)
	for _, t := range d.threats[c] {
		names[model.FeedTTI] = true
		s := model.AttackStatement{Feed: model.FeedTTI, Publisher: t.Publisher, Hand: model.HandReport, URL: t.URL, Title: t.Title, Report: t.Report, LastReported: t.LastReported, AsOf: t.AsOf, Words: t.Activity, Proofs: slices.Clone(t.Proofs),
			AttackReview: model.AttackReview{By: model.MadeByRule, ReadOn: t.ReadAt.UTC().Format(time.DateOnly), ReviewedBy: t.ConfirmedBy, ReviewedOn: t.ConfirmedOn}}
		if t.LinkedBy == model.LinkedByPerson {
			s.By = model.MadeByPerson
		}
		r.Statements = append(r.Statements, s)
	}
	if n := d.notes[c]; n != nil {
		names[model.FeedNotes] = true
		n.into(r)
	}
	d.assessed(c, r, names)
	d.techniquesOf(c, r, names)

	hands := []model.Hand{model.HandFirst, model.HandReport, model.HandAuthority}
	slices.SortStableFunc(r.Statements, func(a, b model.AttackStatement) int { return slices.Index(hands, a.Hand) - slices.Index(hands, b.Hand) })
	first := func(day string, of *string) {
		if day != "" && (*of == "" || day < *of) {
			*of = day
		}
	}
	for _, s := range r.Statements {
		first(s.Observed, &r.ObservedSince)
		first(s.Published, &r.ReportedSince)
		first(s.Listed, &r.ListedSince)
		switch {
		case s.Ransomware == model.RansomwareKnown:
			r.Ransomware = s.Ransomware
		case s.Ransomware != "" && r.Ransomware == "":
			r.Ransomware = s.Ransomware
		}
	}
	for i := range r.Read {
		r.Read[i].Names = names[r.Read[i].Feed]
	}
	return r
}

// listed adds the entry of the CISA catalogue.
func (d *Data) listed(c ID, r *model.AttackRecord, names map[model.AttackFeed]bool) {
	k, ok := d.kev[c]
	detail, more := kevDetail{}, false
	f := d.attacks[model.FeedKEV]
	if f != nil {
		if detail, more = f.kev[c]; more {
			k = detail.KEV
		}
	}
	if !ok && !more {
		return
	}
	names[model.FeedKEV] = true
	s := model.AttackStatement{Feed: model.FeedKEV, Publisher: "CISA", Hand: model.HandAuthority, Signal: model.SignalAttemptsOrSuccess, URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + r.ID,
		Title: detail.name, Listed: k.Added, Due: k.Due, Ransomware: model.RansomwareNotKnown, Words: detail.about, AttackReview: model.AttackReview{By: model.MadeByFeed}}
	if k.Ransomware {
		s.Ransomware = model.RansomwareKnown
	}
	if f != nil {
		s.ReadOn = f.readOn
	}
	r.Asked = detail.asked
	r.Statements = append(r.Statements, s)
}

// assessed adds what CISA and the CVE record say about code.
func (d *Data) assessed(c ID, r *model.AttackRecord, names map[model.AttackFeed]bool) {
	if f := d.attacks[model.FeedSSVC]; f != nil {
		if s, ok := f.ssvc[c]; ok {
			names[model.FeedSSVC] = true
			page := model.BundleURL(f.entry.URL, r.ID)
			a := &model.AttackAssessment{Exploitation: ssvcWords[s.exploitation], Automatable: s.automatable, Impact: "partial", On: s.on.String(), URL: page}
			if s.total {
				a.Impact = "total"
			}
			r.Assessment = a
			switch a.Exploitation {
			case model.SSVCPoC:
				r.Code = append(r.Code, model.ExploitCode{Level: model.CodeConcept, Feed: model.FeedSSVC, Publisher: "CISA", Since: a.On})
			case model.SSVCActive:
				// The same list in another form (intel.md 0, no. 4). It counts only
				// when the list itself does not have the flaw.
				x := model.AttackStatement{Feed: model.FeedSSVC, Publisher: "CISA", Hand: model.HandRepeated, Signal: model.SignalAttemptsOrSuccess, URL: page, AttackReview: model.AttackReview{By: model.MadeByFeed, ReadOn: f.readOn}}
				if names[model.FeedKEV] {
					r.Repeated = append(r.Repeated, x)
				} else {
					x.Hand = model.HandAuthority
					r.Statements = append(r.Statements, x)
				}
			}
		}
	}
	if f := d.attacks[model.FeedRecords]; f != nil {
		if x, ok := f.records[c]; ok {
			names[model.FeedRecords] = true
			r.Published = x.published.String()
			for _, p := range x.code {
				r.Code = append(r.Code, model.ExploitCode{Level: model.CodePublic, Feed: model.FeedRecords, Publisher: codeBy[p.by], Where: p.at})
			}
		}
	}
}

// techniquesOf adds the techniques of the mapping, and what ATT&CK says about
// each technique, also about those of our own notes.
func (d *Data) techniquesOf(c ID, r *model.AttackRecord, names map[model.AttackFeed]bool) {
	if f := d.attacks[model.FeedMapping]; f != nil {
		for _, m := range f.mapping[c] {
			names[model.FeedMapping] = true
			x := model.AttackTechnique{ID: m.id, Role: m.role, Was: m.was, Feed: model.FeedMapping, AttackReview: model.AttackReview{By: model.MadeByFeed, ReadOn: f.readOn}}
			// A person of Provaset may have read the same one. The list was made by
			// people, so it stands.
			r.Techniques = slices.DeleteFunc(r.Techniques, func(t model.AttackTechnique) bool { return t.ID == m.id })
			r.Techniques = append(r.Techniques, x)
		}
	}
	known := d.attacks[model.FeedATTACK]
	for i := range r.Techniques {
		t := &r.Techniques[i]
		t.URL = "https://attack.mitre.org/techniques/" + strings.Replace(t.ID, ".", "/", 1) + "/"
		if known == nil {
			continue
		}
		if k := known.techniques[t.ID]; k != nil {
			names[model.FeedATTACK] = true
			t.Name, t.Platforms, t.Logs = k.name, slices.Clone(k.platforms), slices.Clone(k.logs)
		}
	}
	slices.SortStableFunc(r.Techniques, func(a, b model.AttackTechnique) int {
		return slices.Index(model.AttackRoles(), a.Role) - slices.Index(model.AttackRoles(), b.Role)
	})
}
