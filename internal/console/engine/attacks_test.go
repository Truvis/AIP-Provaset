package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/vercmp"
)

const attackRows = `{"package":"openssl","fixed":{"3.0.12-1":["2099-0001","2099-0003"]},"unfixed":["2099-0002"]}`

func assessed(id, exploitation string) string {
	return `{"id":"` + id + `","exploitation":"` + exploitation + `","automatable":false,"impact":"total","on":"2099-01-02"}`
}

func listed(id string, ransomware string) string {
	return `{"id":"` + id + `","name":"A flaw","added":"2099-01-05","ransomware":` + ransomware + `,"triage":false}`
}

// attackSet has version data for one release and the two lists that decide.
func attackSet(t testing.TB, version int64, kev, ssvc []string) map[string][]string {
	t.Helper()
	return map[string][]string{"debian 12": {attackRows}, "debian 13": {`{"package":"openssl","not_affected":["2099-0001"]}`}, "attacks cisa-kev": kev, "attacks cisa-ssvc": ssvc}
}

// TestNewContentTellsOfAttacks: the answers follow the content without a scan,
// with an event in the history, one change for the time line, a new date, one
// notice and a word to who watches the flaw.
func TestNewContentTellsOfAttacks(t *testing.T) {
	b := newBench(t, onDisk)
	other := listed("2098-9999", "false") // a list is never empty
	b.set = feedSet(t, 1, attackSet(t, 1, []string{other}, []string{assessed("2099-0001", "none"), assessed("2099-0003", "poc")}))
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.11-1")
	b.update(func(tx core.Tx) error {
		if _, _, err := tx.InsertTargetPolicy(bg, core.TargetPolicy{Rules: []core.TargetRule{{Name: "Known exploited", Days: 14, KnownExploited: true}, {Name: "Rest", Days: 90}}, ValidFrom: b.time(), SetBy: operator.Actor()}); err != nil {
			return err
		}
		if err := tx.InsertUser(bg, core.UserAuth{User: core.User{ID: "watcher", Name: "w.atcher", DisplayName: "W", Roles: core.Roles{core.RoleViewer}, CreatedAt: b.time()}, PasswordHash: "x"}); err != nil {
			return err
		}
		return tx.SaveWatch(bg, "watcher", core.Watch{On: core.On{Kind: core.OnCVE, ID: "CVE-2099-0001"}})
	})
	b.scan(m)
	answers := func() string {
		var out []string
		for id, f := range b.findings(m) {
			s := strings.TrimPrefix(id, "CVE-2099-") + " " + string(f.Attacks.Answer)
			if f.KEV {
				s += " marked"
			}
			out = append(out, s)
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	// 0002 is in the content, and nobody has assessed it. That is no report, and
	// the record says that nobody has looked.
	if got, want := answers(), "0001 none_stated, 0002 none_stated, 0003 exploit_public"; got != want {
		t.Fatalf("after the first scan: %s, want %s", got, want)
	}
	due := b.findings(m)["CVE-2099-0001"].DueAt
	b.notices.take()

	b.pull(feedSet(t, 2, attackSet(t, 2, []string{other, listed("2099-0001", "false")}, []string{assessed("2099-0001", "none"), assessed("2099-0003", "poc")})))
	if got, want := answers(), "0001 exploited marked, 0002 none_stated, 0003 exploit_public"; got != want {
		t.Fatalf("after the new content: %s, want %s", got, want)
	}
	f := b.findings(m)["CVE-2099-0001"]
	if !f.OnList || f.Attacks.Since != "2099-01-05" || f.DueRule != "Known exploited" || !f.DueAt.Before(due) || !f.LastSeenAt.Equal(b.findings(m)["CVE-2099-0002"].LastSeenAt) {
		t.Errorf("%+v", f)
	}
	no(t, b.store.View(bg, func(r core.Reader) error {
		events, err := r.FindingEvents(bg, f.ID, core.Page{})
		no(t, err)
		if e := events.Items[0]; e.Kind != core.EventChanged || e.Cause != core.CauseContent || e.ContentVersion != 2 || e.Reason != core.ReasonAttacks || e.ScanID != "" {
			t.Errorf("%+v", e)
		}
		changes, err := r.AttackChanges(bg, "", core.Page{})
		no(t, err)
		if len(changes.Items) != 1 || changes.Items[0].DetectionID != "CVE-2099-0001" || changes.Items[0].Before.Answer != core.AttackNoReport || changes.Items[0].Machines != 1 || changes.Items[0].ContentVersion != 2 {
			t.Errorf("%+v", changes.Items)
		}
		news, err := r.InboxItems(bg, "watcher", core.Page{})
		no(t, err)
		if len(news.Items) != 2 || news.Items[0].Kind != core.InboxAttacks || news.Items[0].On.ID != "CVE-2099-0001" { // the scan before is the other one
			t.Errorf("%+v", news.Items)
		}
		return nil
	}))
	if text := strings.Join(b.notices.take(), "\n"); !strings.Contains(text, "Attackers use a flaw that you have") || !strings.Contains(text, "CVE-2099-0001: 1 machine") || strings.Contains(text, "0003") {
		t.Errorf("the notices say\n%s", text)
	}

	// The mark for ransomware changes without a word on the list.
	b.pull(feedSet(t, 3, attackSet(t, 3, []string{other, listed("2099-0001", "true")}, []string{assessed("2099-0001", "none"), assessed("2099-0003", "poc")})))
	if text := strings.Join(b.notices.take(), "\n"); !strings.Contains(text, "Ransomware uses a flaw that you have") {
		t.Errorf("the notices say\n%s", text)
	}
	// A scan with the same content finds nothing new, and tells nobody.
	b.scan(m)
	if text := strings.Join(b.notices.take(), "\n"); strings.Contains(text, "0001") {
		t.Errorf("a scan tells it again:\n%s", text)
	}
	// Taken off the list again: the mark goes, and the history says why.
	b.pull(feedSet(t, 4, attackSet(t, 4, []string{other}, []string{assessed("2099-0001", "poc")})))
	if got, want := answers(), "0001 exploit_public, 0002 none_stated, 0003 none_stated"; got != want {
		t.Errorf("after the list lost it: %s, want %s", got, want)
	}
	if text := strings.Join(b.notices.take(), "\n"); text != "" {
		t.Errorf("good news is no notice:\n%s", text)
	}
	b.scan(m)
	if got, want := answers(), "0001 exploit_public, 0002 none_stated, 0003 none_stated"; got != want {
		t.Errorf("after one more scan: %s, want %s", got, want)
	}
}

// Lists that nobody has read for two weeks say nothing any more. What they said
// about a use stays true.
func TestOldListsAreNoAnswer(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, attackSet(t, 1, []string{listed("2099-0001", "false")}, []string{assessed("2099-0003", "poc")}))
	b.start()
	m, d := b.disk("web-01")
	d.write("12", "libssl3 openssl 3.0.11-1")
	b.scan(m)
	b.mu.Lock()
	b.at = b.at.Add(16 * 24 * time.Hour)
	b.mu.Unlock()
	b.content.keepAttacks(bg)
	for id, want := range map[string]core.Attack{"CVE-2099-0001": core.AttackUsed, "CVE-2099-0002": core.AttackNotKnown, "CVE-2099-0003": core.AttackNotKnown} {
		if f := b.findings(m)[id]; f.Attacks.Answer != want {
			t.Errorf("%s: %s, want %s", id, f.Attacks.Answer, want)
		}
	}
	no(t, b.store.View(bg, func(r core.Reader) error {
		changes, err := r.AttackChanges(bg, "", core.Page{})
		if len(changes.Items) != 0 {
			t.Errorf("data that gets old is no news: %+v", changes.Items)
		}
		return err
	}))
	if sources, missing := b.content.AttackSources(); missing != model.AttackOldData || len(sources) != 2 || !sources[0].Old {
		t.Errorf("%q %+v", missing, sources)
	}
}

// TestOneFlaw: the page of a CVE says for every machine whether it has it, and
// why nobody knows it otherwise.
func TestOneFlaw(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, attackSet(t, 1, []string{listed("2099-0001", "true")}, []string{assessed("2099-0003", "poc")}))
	b.start()
	names := map[string]string{ // the packages of a machine
		"exposed": "libssl3 openssl 3.0.11-1", "repaired": "libssl3 openssl 3.0.12-1", "without": "zlib1g zlib 1.3-1", "old": "libssl3 openssl 3.0.11-1",
	}
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range names {
			if !yield(n) {
				return
			}
		}
	}) {
		m, d := b.disk(name)
		release := "12"
		d.write(release, names[name])
		b.scan(m)
	}
	other, d13 := b.disk("vendor")
	d13.write("13", "libssl3 openssl 3.0.11-1")
	b.scan(other)
	alien, d11 := b.disk("alien")
	d11.write("11", "libssl3 openssl 1.1.1-1")
	b.scan(alien)
	b.disk("never")
	// The scan gets in and cannot read what is installed.
	blind, dir := b.disk("blind")
	no(t, os.MkdirAll(filepath.Join(dir.path, "etc"), 0o755))
	no(t, os.WriteFile(filepath.Join(dir.path, "etc", "os-release"), []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644))
	b.scan(blind)
	// One that cannot be read any more: nobody knows, although it had an answer.
	b.update(func(tx core.Tx) error {
		list, err := tx.Machines(bg, core.MachineFilter{Query: "without"}, "", core.Ascending, core.Page{})
		no(t, err)
		gone := list.Items[0]
		copied := gone
		copied.ID, copied.Name, copied.Target = core.NewID(), "gone", "rootfs:/gone"
		no(t, tx.InsertMachine(bg, copied))
		no(t, tx.MarkScanned(bg, copied.ID, core.ScanMark{At: b.time(), OS: "Debian GNU/Linux 12", Access: core.AccessState{Level: core.AccessFull}, Versions: core.VersionCheck{State: core.VersionFull, Platform: "debian 12"}}))
		return tx.MarkScanned(bg, copied.ID, core.ScanMark{At: b.time().Add(time.Hour), Error: "no such directory", Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorUnreachable}})
	})
	s := core.NewAttackService(b.store, b.content, vercmp.Compare, b.time)
	list, err := s.Machines(bg, operator, "cve-2099-0001", core.CVEMachineFilter{}, core.Page{})
	no(t, err)
	got := map[string]string{}
	for _, m := range list.Items {
		got[m.Machine.Name] = string(m.Mark) + " " + string(m.Answer)
		if m.Reason == "" {
			t.Errorf("%s has an answer without a reason", m.Machine.Name)
		}
	}
	for name, want := range map[string]string{
		"exposed": "has has_it", "old": "has has_it", "repaired": "has_not repaired", "without": "has_not not_installed", "vendor": "has_not not_affected",
		"alien": "not_known no_statement", "never": "not_known not_read", "blind": "not_known not_read", "gone": "not_known not_read",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q", name, got[name], want)
		}
	}
	if first := list.Items[0]; first.State != core.CVEByVersion || first.FindingID == "" || first.Installed != "3.0.11-1" || first.Fixed != "3.0.12-1" {
		t.Errorf("who has it stands first: %+v", first)
	}

	p, err := s.CVE(bg, operator, "CVE-2099-0001")
	no(t, err)
	if p.Machines != 9 || p.Have != 2 || p.Unknown != 4 || p.Clear != 3 || p.NotRead != 3 || p.States[core.CVEByVersion] != 2 || !p.Known || p.Package != "openssl" || p.FirstSeenOn == nil {
		t.Errorf("%+v", p)
	}
	if p.Attacks.Answer != core.AttackUsed || !strings.HasPrefix(p.Attacks.Sentence, "Used in attacks. On the CISA list since 5 January 2099. Ransomware is known to use it.") {
		t.Errorf("%s", p.Attacks.Sentence)
	}
	n := 0
	for _, g := range p.Groups {
		n += g.N
		if g.Title == "" || g.About == "" || len(g.First) == 0 {
			t.Errorf("%+v", g)
		}
	}
	if n != p.Machines || p.Groups[0].Mark != model.MarkHas || p.Groups[len(p.Groups)-1].Mark != model.MarkHasNot {
		t.Errorf("%d machines in the groups: %+v", n, p.Groups)
	}
	if len(p.Fixed) != 2 || p.Fixed[0].Platform() != "debian 12" || p.Fixed[0].Need != 2 || p.Fixed[0].Fixed != "3.0.12-1" || p.Fixed[1].Status != model.StatusNotAffected {
		t.Errorf("%+v", p.Fixed)
	}

	// A flaw that nothing names: every machine is "not known", and none is clear.
	p, err = s.CVE(bg, operator, "CVE-2099-7777")
	no(t, err)
	if p.Known || p.Clear != 0 || p.Have != 0 || p.Unknown != 9 || p.Attacks.Answer != core.AttackNotKnown || p.Attacks.Missing != model.AttackNotNamed {
		t.Errorf("%+v", p)
	}
	if _, err := s.CVE(bg, operator, "openssl"); core.AsError(err).Code != core.CodeNotFound {
		t.Errorf("%v", err)
	}
	// Newer data than the last scan: a version below the fix is no answer yet.
	next := attackSet(t, 2, []string{listed("2099-0001", "true")}, []string{assessed("2099-0003", "poc")})
	next["debian 12"] = []string{`{"package":"openssl","fixed":{"3.0.12-1":["2099-0001","2099-0003"],"3.0.13-1":["2099-0004"]},"unfixed":["2099-0002"]}`}
	b.pull(feedSet(t, 2, next))
	list, err = s.Machines(bg, operator, "CVE-2099-0004", core.CVEMachineFilter{Query: "repaired"}, core.Page{})
	no(t, err)
	if len(list.Items) != 1 || list.Items[0].Answer != model.AnswerNotRun || !strings.Contains(list.Items[0].Reason, "newer than the last scan") {
		t.Errorf("%+v", list.Items)
	}
}

// TestThreatReportsCanBeSwitchedOff: an admin does that, it is recorded, and no
// answer rests on a link any more.
func TestAttackSettings(t *testing.T) {
	b := newBench(t)
	b.start()
	s := core.NewAttackService(b.store, b.content, vercmp.Compare, b.time)
	if got, err := s.Settings(bg, operator); err != nil || !got.ThreatReports {
		t.Errorf("links are on until somebody switches them off: %+v %v", got, err)
	}
	if _, err := s.SaveSettings(bg, operator, core.AttackSettings{}); core.AsError(err).Code != core.CodeForbidden {
		t.Errorf("an operator can switch them off: %v", err)
	}
	admin := operator
	admin.Roles = core.Roles{core.RoleAdmin}
	if _, err := s.SaveSettings(bg, admin, core.AttackSettings{ThreatReports: false}); err != nil {
		t.Fatal(err)
	}
	if !b.content.noThreatReports.Load() {
		t.Error("the next scan still reads the links")
	}
	o, err := s.Overview(bg, operator)
	no(t, err)
	if o.Settings.ThreatReports || o.Missing != model.AttackNoData || len(o.Counts) != 4 || len(o.LeftOut) == 0 {
		t.Errorf("%+v", o)
	}
}

// TestCatalogueByAttacks: the list of all flaws has the answer, and a filter for
// each of the four.
func TestCatalogueByAttacks(t *testing.T) {
	b := newBench(t, onDisk)
	b.set = feedSet(t, 1, attackSet(t, 1, []string{listed("2099-0001", "false")}, []string{assessed("2099-0003", "poc")}))
	b.start()
	for answer, want := range map[core.Attack]string{core.AttackUsed: "CVE-2099-0001", core.AttackCodePublic: "CVE-2099-0003", core.AttackNoReport: "CVE-2099-0002", core.AttackNotKnown: ""} {
		list, err := b.content.Detections(bg, operator, core.DetectionFilter{Attacks: answer}, core.Page{})
		no(t, err)
		got := ""
		for _, r := range list.Items {
			if got += r.ID; r.Attacks != answer {
				t.Errorf("%s has the answer %s, and the filter says %s", r.ID, r.Attacks, answer)
			}
		}
		if got != want {
			t.Errorf("%s: %s, want %s", answer, got, want)
		}
	}
}
