package rows

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

// attackPages are the addresses in the headers, as the pipeline writes them.
var attackPages = map[model.AttackFeed]string{
	model.FeedKEV: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={id}", model.FeedSSVC: "https://www.cve.org/CVERecord?id={id}",
	model.FeedRecords: "https://www.cve.org/CVERecord?id={id}", model.FeedATTACK: "https://attack.mitre.org/techniques/{id}/", model.FeedMapping: "https://ctid.mitre.org/projects/mapping-attck-to-cve-for-impact/",
}

func attackEntry(feed model.AttackFeed, records int) model.Bundle {
	b := model.Bundle{Kind: model.BundleAttacks, Records: records, Feed: string(feed), FeedTime: feedTime, URL: attackPages[feed], Licence: "CC0-1.0"}
	b.Path = model.BundlePath(b)
	return b
}

func attackText(feed model.AttackFeed, readOn string, lines ...string) string {
	return fmt.Sprintf(`{"kind":"attacks","schema_version":"1.0","feed":%q,"feed_time":"2026-12-23T18:00:00Z","url":%q,"licence":"CC0-1.0","read_on":%q}`, feed, attackPages[feed], readOn) + "\n" + strings.Join(lines, "\n") + "\n"
}

func attackFileOf(t *testing.T, feed model.AttackFeed, readOn string, lines ...string) *File {
	t.Helper()
	f, err := Parse(attackEntry(feed, len(lines)), []byte(attackText(feed, readOn, lines...)))
	if err != nil {
		t.Fatalf("%s: %v", feed, err)
	}
	if len(f.Skipped) > 0 {
		t.Fatalf("%s: %+v", feed, f.Skipped)
	}
	return f
}

const (
	kevLine       = `{"id":"2023-4911","name":"GNU C Library Buffer Overflow","added":"2023-11-21","due":"2023-12-12","ransomware":false,"triage":true,"about":"A flaw in the loader.","asked":"Apply mitigations."}`
	kevRansomLine = `{"id":"2023-46604","name":"Apache ActiveMQ Deserialization","added":"2023-11-02","ransomware":true,"triage":false}`
	ssvcLines     = `{"id":"2023-4911","exploitation":"active","automatable":false,"impact":"total","on":"2025-10-15"}
{"id":"2024-1111","exploitation":"none","automatable":false,"impact":"partial","on":"2024-05-02"}
{"id":"2024-2222","exploitation":"active","automatable":true,"impact":"total","on":"2024-05-02"}
{"id":"2024-6387","exploitation":"poc","automatable":false,"impact":"total","on":"2024-07-02"}`
	recordLines = `{"id":"2023-4911","published":"2023-10-03","exploit":[{"at":"www.exploit-db.com","by":"issuer"}]}
{"id":"2024-3333","published":"2024-06-01","exploit":[{"at":"packetstorm.example","by":"cisa"}]}
{"id":"2024-6387","published":"2024-07-01"}`
	attackLines = `{"id":"T1068","name":"Exploitation for Privilege Escalation","platforms":["Linux","Windows"],"logs":[{"id":"AN1420","strategy":"DET0514","platforms":["Linux"],"text":"A setuid program starts a shell.","sources":[{"name":"auditd:SYSCALL","channel":"execve","shows":"Process Creation"}]}]}
{"id":"T1190","name":"Exploit Public-Facing Application","platforms":["Linux"],"logs":[]}`
	mappingLines = `{"id":"2023-46604","techniques":[{"id":"T1190","role":"way_in"},{"id":"T1685","role":"later_effect","was":"T1562"}]}`
)

func noteText(notes string, n int) (model.Bundle, string) {
	b := model.Bundle{Kind: model.BundleIntel, Records: n, Feed: "provaset", FeedTime: feedTime, URL: "https://provaset.example/", Licence: "Provaset"}
	b.Path = model.BundlePath(b)
	return b, `{"kind":"intel","schema_version":"1.0","feed":"provaset","feed_time":"2026-12-23T18:00:00Z","url":"https://provaset.example/","licence":"Provaset","publisher":"Provaset","notes":[` + notes + `]}`
}

const glibcNote = `{"id":"CVE-2023-4911",
 "statements":[{"publisher":"Aqua Security","url":"https://www.example.com/looney","published":"2023-11-03","observed":"2023-10","words":"manual efforts to manipulate","read_on":"2026-12-20","by":"agent","reviewed_by":"Jane Example","reviewed_on":"2026-12-21","hand":"first","signal":"in_the_wild_attempts"}],
 "techniques":[{"id":"T1068","role":"way_in","why":"CISA: a local attacker","read_on":"2026-12-20","by":"agent"}],
 "hints":[{"text":"A setuid program starts with GLIBC_TUNABLES.","look_in":["auditd: execve"],"publisher":"Red Hat","url":"https://www.example.com/rh","read_on":"2026-12-20","by":"agent"}],
 "named":[{"kind":"actor","name":"Kinsing","says":"exploited","publisher":"Aqua Security","url":"https://www.example.com/looney","published":"2023-11-03","read_on":"2026-12-20","by":"agent","reviewed_by":"Jane Example","reviewed_on":"2026-12-21"}]}`

func noteFile(t *testing.T, notes string, n int) *File {
	t.Helper()
	entry, raw := noteText(notes, n)
	f, err := Parse(entry, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func attackData(t *testing.T, readOn string) *Data {
	t.Helper()
	split := func(s string) []string { return strings.Split(s, "\n") }
	return data(nil, attackFileOf(t, model.FeedKEV, readOn, kevRansomLine, kevLine), attackFileOf(t, model.FeedSSVC, readOn, split(ssvcLines)...), attackFileOf(t, model.FeedRecords, readOn, split(recordLines)...),
		attackFileOf(t, model.FeedATTACK, "2026-01-01", split(attackLines)...), attackFileOf(t, model.FeedMapping, "2026-01-01", mappingLines), noteFile(t, glibcNote, 1),
		parseIntel(t, link("CVE-2024-4444", "TT-20990101-1", "proofs", `["https://example.org/proof"]`)))
}

var attackNow = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

// The four answers, and which statement leads to each.
func TestAttackAnswers(t *testing.T) {
	d := attackData(t, "2026-12-25")
	at := d.AttacksAt(attackNow)
	for _, c := range []struct {
		id      string
		named   bool
		want    model.Attack
		missing string
	}{
		{"CVE-2023-4911", true, model.AttackUsed, ""},               // the list
		{"CVE-2023-46604", false, model.AttackUsed, ""},             // also when the content has nothing else about it
		{"CVE-2024-4444", true, model.AttackUsed, ""},               // a threat report
		{"CVE-2024-2222", true, model.AttackUsed, ""},               // CISA says "active" and the list has not caught up
		{"CVE-2024-6387", true, model.AttackCodePublic, ""},         // CISA says "poc"
		{"CVE-2024-3333", true, model.AttackCodePublic, ""},         // a reference with the tag
		{"CVE-2024-1111", true, model.AttackNoReport, ""},           // assessed
		{"CVE-2024-9999", true, model.AttackNoReport, ""},           // nobody has assessed it
		{"CVE-2024-9998", false, model.AttackNotKnown, "not_named"}, // nobody asked for it
		{"provaset-eol", true, model.AttackNotKnown, "no_data"},
	} {
		m := at.Mark(c.id, c.named)
		if m.Answer != c.want || m.Missing != c.missing {
			t.Errorf("%s: %s %q, want %s %q", c.id, m.Answer, m.Missing, c.want, c.missing)
		}
		if r := d.Attack(c.id, attackNow, c.named); r.Answer != c.want || r.Missing != c.missing || r.Statements == nil || r.Read == nil {
			t.Errorf("%s: the record says %s", c.id, r.Answer)
		}
	}
	if m := at.Mark("CVE-2024-1111", true); !m.Assessed || at.Mark("CVE-2024-9999", true).Assessed {
		t.Error("nobody can tell a flaw that CISA has looked at from one that nobody has")
	}
	if m := at.Mark("CVE-2023-46604", true); !m.Listed || !m.Ransomware || m.Since != "2023-11-02" {
		t.Errorf("%+v", m)
	}
	if m := at.Mark("CVE-2023-4911", true); m.Since != "2023-10" || m.Ransomware || !m.TracesFirst {
		t.Errorf("%+v", m)
	}
	if m := at.Mark("CVE-2024-4444", true); m.Listed || !m.Reported {
		t.Errorf("a threat report is not the CISA list: %+v", m)
	}
}

// Silence counts for 14 days. A statement stays true.
func TestOldDataIsNoAnswer(t *testing.T) {
	for _, c := range []struct {
		readOn string
		old    bool
	}{{"2026-12-25", false}, {"2026-12-11", false}, {"2026-12-10", true}} {
		at := attackData(t, c.readOn).AttacksAt(attackNow)
		want, missing := model.AttackNoReport, ""
		code := model.AttackCodePublic
		if c.old {
			want, missing, code = model.AttackNotKnown, "old", model.AttackNotKnown
		}
		if m := at.Mark("CVE-2024-1111", true); m.Answer != want || m.Missing != missing {
			t.Errorf("read on %s: %+v", c.readOn, m)
		}
		if m := at.Mark("CVE-2024-6387", true); m.Answer != code {
			t.Errorf("read on %s: the word that no attacks are reported needs a list that was read: %+v", c.readOn, m)
		}
		if m := at.Mark("CVE-2023-4911", true); m.Answer != model.AttackUsed {
			t.Errorf("read on %s: %+v", c.readOn, m)
		}
	}
	// One of the two lists alone is not enough, and neither is a content of
	// version 1, which knows the exploited ones and nothing else.
	only := data(nil, attackFileOf(t, model.FeedKEV, "2026-12-25", kevLine))
	if m := only.AttacksAt(attackNow).Mark("CVE-2024-1111", true); m.Answer != model.AttackNotKnown || m.Missing != "one_list" {
		t.Errorf("%+v", m)
	}
	signals, err := Parse(model.Bundle{Kind: model.BundleSignals, Path: "signals.json.gz", Records: 1, Feed: "cisa-kev", FeedTime: feedTime, URL: "https://kev.example/", Licence: "x"}, []byte(`{"kind":"signals","schema_version":"1.0","feed":"cisa-kev","feed_time":"2026-12-23T18:00:00Z","url":"https://kev.example/","licence":"x","kev":[{"id":"2023-4911","added":"2023-11-21","ransomware":false}]}`))
	if err != nil {
		t.Fatal(err)
	}
	old := data(nil, signals).AttacksAt(attackNow)
	if m := old.Mark("CVE-2024-1111", true); m.Answer != model.AttackNotKnown || m.Missing != "one_list" {
		t.Errorf("version 1: %+v", m)
	}
	if m := old.Mark("CVE-2023-4911", true); m.Answer != model.AttackUsed {
		t.Errorf("version 1, a flaw that is used: %+v", m)
	}
	var none *Data
	if r := none.Attack("CVE-2024-1111", attackNow, true); r.Answer != model.AttackNotKnown || r.Missing != "no_data" {
		t.Errorf("%+v", r)
	}
}

// A line that could not be read is no silence, and neither is a list that was read
// before the flaw became public.
func TestWhatNobodyCouldRead(t *testing.T) {
	const none = `{"id":"2024-1111","exploitation":"none","automatable":false,"impact":"partial","on":"2024-05-02"}`
	kev := attackFileOf(t, model.FeedKEV, "2026-12-20", kevRansomLine, kevLine)
	ask := func(files ...*File) func(id string) string {
		at := data(nil, files...).AttacksAt(attackNow)
		return func(id string) string { m := at.Mark(id, true); return string(m.Answer) + " " + m.Missing }
	}
	is := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	// ssvc is a file with a line that the parser leaves out.
	ssvc := func(lines ...string) *File {
		f, err := Parse(attackEntry(model.FeedSSVC, len(lines)), []byte(attackText(model.FeedSSVC, "2026-12-20", lines...)))
		if err != nil || len(f.Skipped) != 1 {
			t.Fatalf("%+v, %v", f, err)
		}
		return f
	}
	bad := ask(kev, ssvc(none, strings.Replace(strings.Replace(none, "2024-1111", "2024-2222", 1), "none", "unheard-of", 1)))
	is("the line that was read", bad("CVE-2024-1111"), "none_stated ")
	is("the line that was not", bad("CVE-2024-2222"), "not_looked not_read")
	is("a flaw without a line", bad("CVE-2024-3333"), "none_stated ")
	nameless := ask(kev, ssvc(none, `{"flaw":"2024-2222"}`))
	is("a line that names nobody can be about everybody", nameless("CVE-2024-1111"), "not_looked not_read")
	is("a statement stays true", nameless("CVE-2023-4911"), "exploited ")
	young := ask(kev, attackFileOf(t, model.FeedSSVC, "2026-12-24", none), attackFileOf(t, model.FeedRecords, "2026-12-24", `{"id":"2024-1111","published":"2024-05-01"}`, `{"id":"2026-9000","published":"2026-12-20"}`, `{"id":"2026-9001","published":"2026-12-21","exploit":[{"at":"example.org","by":"issuer"}]}`))
	is("public before", young("CVE-2024-1111"), "none_stated ")
	is("public on the day of the list", young("CVE-2026-9000"), "none_stated ")
	is("public after the list of CISA was read", young("CVE-2026-9001"), "not_looked too_new")
}

func TestAttackRecord(t *testing.T) {
	d := attackData(t, "2026-12-25")
	r := d.Attack("CVE-2023-4911", attackNow, true)
	if len(r.Statements) != 2 || r.Statements[0].Publisher != "Aqua Security" || r.Statements[0].Hand != model.HandFirst || r.Statements[1].Publisher != "CISA" {
		t.Fatalf("who saw it stands first: %+v", r.Statements)
	}
	if s := r.Statements[1]; s.Listed != "2023-11-21" || s.Due != "2023-12-12" || s.Ransomware != model.RansomwareNotKnown || s.Words != "A flaw in the loader." || s.ReadOn != "2026-12-25" || s.URL != "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2023-4911" {
		t.Errorf("%+v", s)
	}
	// "active" is the same list in another form.
	if len(r.Repeated) != 1 || r.Repeated[0].Feed != model.FeedSSVC {
		t.Errorf("%+v", r.Repeated)
	}
	if r.Published != "2023-10-03" || r.ObservedSince != "2023-10" || r.ReportedSince != "2023-11-03" || r.ListedSince != "2023-11-21" {
		t.Errorf("three days that never stand for each other: %+v", r)
	}
	if !r.TracesFirst || r.Asked != "Apply mitigations." || r.Ransomware != model.RansomwareNotKnown {
		t.Errorf("%+v", r)
	}
	if len(r.Techniques) != 1 || r.Techniques[0].ReviewedBy != "" || r.Techniques[0].Name != "Exploitation for Privilege Escalation" || r.Techniques[0].Feed != model.FeedNotes || len(r.Techniques[0].Logs) != 1 ||
		r.Techniques[0].Logs[0].URL != "https://attack.mitre.org/detectionstrategies/DET0514/#AN1420" || r.Techniques[0].URL != "https://attack.mitre.org/techniques/T1068/" {
		t.Errorf("%+v", r.Techniques)
	}
	if len(r.Hints) != 1 || len(r.Named) != 1 || r.Named[0].Name != "Kinsing" || r.Named[0].ReviewedBy != "Jane Example" {
		t.Errorf("%+v %+v", r.Hints, r.Named)
	}
	if len(r.Code) != 1 || r.Code[0].Where != "www.exploit-db.com" || r.Code[0].Publisher != "Issuer of the CVE record" {
		t.Errorf("%+v", r.Code)
	}
	var days []string
	for _, x := range r.Timeline() {
		days = append(days, x.Day+" "+x.Kind)
	}
	if want := []string{"2023-10 observed", "2023-10-03 published", "2023-11-03 reported", "2023-11-21 listed"}; !slices.Equal(days, want) {
		t.Errorf("%v, want %v", days, want)
	}
	read := map[model.AttackFeed]model.AttackSource{}
	for _, s := range r.Read {
		read[s.Feed] = s
	}
	if len(read) != 7 || !read[model.FeedKEV].Names || read[model.FeedMapping].Names || read[model.FeedTTI].Names || !read[model.FeedATTACK].Old || read[model.FeedKEV].Old || read[model.FeedKEV].Entries != 2 || read[model.FeedTTI].Publisher != "TRUV.IS" ||
		read[model.FeedKEV].URL != "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" {
		t.Errorf("%+v", r.Read)
	}

	mq := d.Attack("CVE-2023-46604", attackNow, true)
	if len(mq.Techniques) != 2 || mq.Techniques[0].Role != model.RoleWayIn || mq.Techniques[1].Was != "T1562" || mq.Ransomware != model.RansomwareKnown {
		t.Errorf("%+v", mq.Techniques)
	}
	tti := d.Attack("CVE-2024-4444", attackNow, true)
	if len(tti.Statements) != 1 || tti.Statements[0].Hand != model.HandReport || tti.Statements[0].Report != "TT-20990101-1" || tti.ListedSince != "" || tti.Ransomware != "" {
		t.Errorf("%+v", tti.Statements)
	}
	// An organisation that does not want the links does not see them, also not
	// in the answer and in the list of what was read.
	off := d.WithoutThreatReports().Attack("CVE-2024-4444", attackNow, true)
	if off.Answer != model.AttackNoReport || len(off.Statements) != 0 || slices.ContainsFunc(off.Read, func(s model.AttackSource) bool { return s.Feed == model.FeedTTI }) {
		t.Errorf("%+v", off)
	}
}

// An id that is withdrawn takes everything along that was said about it.
func TestWithdrawnTakesTheAttacksAlong(t *testing.T) {
	d := attackData(t, "2026-12-25")
	d.revoke(backOf(&model.Index{Withdrawn: []model.Withdrawn{{ID: "CVE-2023-4911", Reason: "rejected"}}}))
	if r := d.Attack("CVE-2023-4911", attackNow, false); r.Answer != model.AttackNotKnown || len(r.Statements)+len(r.Named)+len(r.Hints)+len(r.Code) != 0 {
		t.Errorf("%+v", r)
	}
}

// Every line that the parser takes fits the schema, and what the schema refuses
// the parser refuses too.
func TestAttackSchema(t *testing.T) {
	check := func(ref, line string) error {
		return schema.Validate(schema.AttackDefs+ref, []byte(line))
	}
	header, _, _ := strings.Cut(attackText(model.FeedKEV, "2026-12-25"), "\n")
	good := map[string][]string{"header": {header}, "kev_line": {kevLine, kevRansomLine}, "ssvc_line": strings.Split(ssvcLines, "\n"), "record_line": strings.Split(recordLines, "\n"), "technique_line": strings.Split(attackLines, "\n"), "mapping_line": {mappingLines}}
	for ref, lines := range good {
		for _, l := range lines {
			if err := check(ref, l); err != nil {
				t.Errorf("%s: %v", ref, err)
			}
		}
	}
	_, raw := noteText(glibcNote, 1)
	if err := schema.Validate(schema.AttacksID, []byte(raw)); err != nil {
		t.Error(err)
	}
	bad := []struct {
		feed      model.AttackFeed
		ref, line string
	}{
		{model.FeedKEV, "kev_line", strings.Replace(kevLine, `"triage":true,`, "", 1)},
		{model.FeedKEV, "kev_line", strings.Replace(kevLine, `2023-11-21`, "2023-11", 1)},
		{model.FeedKEV, "kev_line", strings.Replace(kevLine, `"name"`, `"actor":"X","name"`, 1)},
		{model.FeedSSVC, "ssvc_line", `{"id":"2024-1111","exploitation":"maybe","automatable":false,"impact":"partial","on":"2024-05-02"}`},
		{model.FeedSSVC, "ssvc_line", `{"id":"2024-1111","exploitation":"none","automatable":false,"impact":"partial"}`},
		{model.FeedRecords, "record_line", `{"id":"2024-1111"}`},
		{model.FeedRecords, "record_line", `{"id":"2024-1111","exploit":[{"at":"https://example.org/exploit.py","by":"issuer"}]}`},
		{model.FeedRecords, "record_line", `{"id":"2024-1111","exploit":[{"at":"example.org","by":"somebody"}]}`},
		{model.FeedMapping, "mapping_line", `{"id":"2024-1111","techniques":[{"id":"T119","role":"way_in"}]}`},
		{model.FeedMapping, "mapping_line", `{"id":"2024-1111","techniques":[]}`},
		{model.FeedATTACK, "technique_line", `{"id":"T1190","name":"","platforms":["Linux"],"logs":[]}`},
	}
	for _, c := range bad {
		if check(c.ref, c.line) == nil {
			t.Errorf("the schema takes %s", c.line)
		}
		f, err := Parse(attackEntry(c.feed, 1), []byte(attackText(c.feed, "2026-12-25", c.line)))
		if err == nil {
			t.Errorf("the parser takes %s: %+v", c.line, f.attacks)
		}
	}
	// A bad line is left out and named. The others stay.
	f, err := Parse(attackEntry(model.FeedSSVC, 5), []byte(attackText(model.FeedSSVC, "2026-12-25", `{"id":"2022-1111","exploitation":"maybe","automatable":false,"impact":"partial","on":"2024-05-02"}`, ssvcLines)))
	if err != nil || len(f.Skipped) != 1 || f.Skipped[0].Name != "2022-1111" || len(f.attacks.ssvc) != 4 {
		t.Errorf("%v %+v", err, f)
	}
	for name, raw := range map[string]string{
		"another order":     attackText(model.FeedKEV, "2026-12-25", kevLine, kevRansomLine),
		"a day of nowhere":  attackText(model.FeedKEV, "2026-12-32", kevRansomLine, kevLine),
		"an unknown member": strings.Replace(attackText(model.FeedKEV, "2026-12-25", kevRansomLine, kevLine), `"read_on"`, `"more":1,"read_on"`, 1),
	} {
		if _, err := Parse(attackEntry(model.FeedKEV, 2), []byte(raw)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	entry := attackEntry(model.FeedKEV, 2)
	entry.Feed = "first-epss"
	if _, err := Parse(entry, []byte(strings.Replace(attackText(model.FeedKEV, "2026-12-25", kevRansomLine, kevLine), `"cisa-kev"`, `"first-epss"`, 1))); err == nil || !strings.Contains(err.Error(), "does not know the list") {
		t.Errorf("a list that nobody has allowed: %v", err)
	}
}

// Nothing about attacks that no person has read: no statement and no name. A
// technique and a hint say that nobody has read them.
func TestNotesNeedAPerson(t *testing.T) {
	review := `,"reviewed_by":"Jane Example","reviewed_on":"2026-12-21"`
	cut := func(member string) string {
		var n map[string]json.RawMessage
		if err := json.Unmarshal([]byte(glibcNote), &n); err != nil {
			t.Fatal(err)
		}
		for k := range n {
			if k != "id" && k != member {
				delete(n, k)
			}
		}
		out, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for _, c := range []struct {
		name, note string
		ok         bool
	}{
		{"all of it", glibcNote, true},
		{"a hint that nobody has read", cut("hints"), true},
		{"a statement that nobody has read", strings.Replace(cut("statements"), review, "", 1), false},
		{"a name that nobody has read", strings.Replace(cut("named"), review, "", 1), false},
		{"a review without a day", strings.Replace(cut("named"), `,"reviewed_on":"2026-12-21"`, "", 1), false},
		{"a page over http", strings.Replace(cut("named"), "https://", "http://", 1), false},
		{"a verb of our own", strings.Replace(cut("named"), `"exploited"`, `"probably"`, 1), false},
		{"nothing", `{"id":"CVE-2023-4911"}`, false},
	} {
		if !c.ok && c.name != "nothing" && c.note == glibcNote {
			t.Fatalf("%s: nothing was changed", c.name)
		}
		entry, raw := noteText(c.note, 1)
		_, err := Parse(entry, []byte(raw))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if serr := schema.Validate(schema.AttacksID, []byte(raw)); (serr == nil) != c.ok {
			t.Errorf("%s: the schema says %v", c.name, serr)
		}
	}
}
