package web

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// The area Vulnerabilities. What the pages have to hold is in design-a/MUST-HOLD.md; the
// numbers in the comments are those of its table.

const kernelKey = "dXBkYXRlfGRlYnxkZWJpYW58MTN8bGludXg" // update|deb|debian|13|linux

var rowLink = regexp.MustCompile(`class="row" href="(/vulnerabilities/[\w-]+)"`)

// things are the addresses of the vulnerabilities that a page names, in their order.
func things(a answer) (out []string) {
	for _, m := range rowLink.FindAllStringSubmatch(a.Body, -1) {
		out = append(out, m[1])
	}
	return out
}

func (v *visitor) list(f core.VulnFilter) core.VulnList {
	v.t.Helper()
	l, err := v.s.opts.Services.Vulnerabilities.List(demo.With(v.t.Context(), v.w), v.who, f, 1)
	if err != nil {
		v.t.Fatal(err)
	}
	return l
}

func (v *visitor) vuln(key string) core.VulnDetail {
	v.t.Helper()
	d, err := v.s.opts.Services.Vulnerabilities.Get(demo.With(v.t.Context(), v.w), v.who, key, core.FlawFilter{}, "")
	if err != nil {
		v.t.Fatal(err)
	}
	return d
}

// TestVulnerabilityPages opens the pages of the area in nine estates, as everybody, and holds
// them to the rules of every page.
func TestVulnerabilityPages(t *testing.T) {
	every := []string{"/vulnerabilities", "/vulnerabilities?sev=high&ans=yes&kind=update&who=nobody&st=open&more=late", "/vulnerabilities?st=accepted&st=false_alarm", "/vulnerabilities?st=fixed", "/vulnerabilities?who=me", "/vulnerabilities?q=openssh",
		"/vulnerabilities?owner=Data", "/vulnerabilities?kind=waits", "/vulnerabilities?page=99", "/vulnerabilities?sev=unknown", "/cve/CVE-2024-6387", "/cve/CVE-2024-6387?show=clear", "/cve/CVE-2099-99999", "/", "/search", "/search?q=openssh", "/search?q=22", "/search?q=%3Cscript%3E"}
	openEverywhere(t, map[string][]string{"l.costa": every})
	for _, opts := range []demo.Options{{}, {Hostile: true}, {Size: demo.One}, {Size: demo.Waiting}, {Size: demo.Large}} {
		v := visit(t, opts, "j.hale")
		list := v.list(core.VulnFilter{})
		shut := v.list(core.VulnFilter{Statuses: []core.VulnStatus{core.VulnAccepted, core.VulnFalseAlarm, core.VulnFixed}})
		rows := slices.Concat(list.Items, list.Waits, shut.Items)
		if opts.Size == demo.Large {
			rows = rows[:8]
		}
		for who, name := range []string{"j.hale", "l.costa", "t.nakamura", "r.lindqvist"} {
			v.as(name)
			for i, x := range rows {
				more := []string{"", "?ans=all", "?ask=accepted", "?ask=false_alarm", "?in=ssh&sev=high"}
				if who > 0 || i > 3 { // the forms are the same on each of them
					more = []string{"", more[i%len(more)]}
				}
				if who > 0 && opts.Size != "" {
					continue
				}
				for _, more := range more {
					a := v.get(vulnHref(x.Key)+more).has(t, 200)
					v.checkPage(a)
					if raw := rawHostile(a.Body); raw != "" {
						t.Errorf("%s has the raw text %q", a.Path, raw)
					}
				}
			}
		}
	}
}

// TestVulnerabilityList: the numbers, the order and the filter are those of the service, and a
// list that is cut says so.
func TestVulnerabilityList(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	l := v.list(core.VulnFilter{})
	a := v.get("/vulnerabilities")
	a.has(t, 200, num(l.Numbers.ToFix)+" to fix", num(l.Numbers.Waiting)+" wait for the maker", num(l.Numbers.Accepted)+" accepted", "6 machines were not scanned", "OpenSSH is out of date", "Used in attacks", "1 not scanned", "Only if", "Not checked", "days late")
	got := things(a)
	if len(got) != len(l.Items)+len(l.Waits) {
		t.Fatalf("%d rows, want %d and %d", len(got), len(l.Items), len(l.Waits))
	}
	for i, x := range slices.Concat(l.Items, l.Waits) {
		if got[i] != vulnHref(x.Key) {
			t.Errorf("row %d is %s, want %s", i, got[i], x.Name)
		}
	}
	for _, x := range []struct {
		query string
		f     core.VulnFilter
	}{
		{"sev=medium", core.VulnFilter{Severities: []model.Level{model.LevelMedium}}}, {"ans=only_if", core.VulnFilter{Answers: []core.Answer{core.AnswerOnlyIf}}}, {"ans=yes&ans=not_checked", core.VulnFilter{Answers: []core.Answer{core.AnswerYes, core.AnswerNotChecked}}},
		{"who=nobody", core.VulnFilter{Who: []string{core.VulnNobody}}}, {"who=me", core.VulnFilter{Who: []string{core.VulnMe}}}, {"st=accepted", core.VulnFilter{Statuses: []core.VulnStatus{core.VulnAccepted}}}, {"st=fixed", core.VulnFilter{Statuses: []core.VulnStatus{core.VulnFixed}}},
		{"more=attacked", core.VulnFilter{Attacked: true}}, {"more=late", core.VulnFilter{Late: true}}, {"q=glibc", core.VulnFilter{Query: "glibc"}}, {"owner=Data", core.VulnFilter{Owner: "Data"}}, {"kind=waits", core.VulnFilter{Kinds: []core.VulnKind{core.VulnWaits}}},
	} {
		want := v.list(x.f)
		a := v.get("/vulnerabilities?"+x.query).has(t, 200)
		if got := things(a); len(got) != len(want.Items)+len(want.Waits) {
			t.Errorf("%s: %d rows, want %d", x.query, len(got), len(want.Items)+len(want.Waits))
		}
		if !strings.Contains(a.Body, "take this filter away") && !strings.Contains(a.Body, `aria-current="true"`) {
			t.Errorf("%s: the page does not say what is chosen", x.query)
		}
		v.checkPage(a)
	}
	for _, bad := range []string{"sev=bad", "ans=maybe", "kind=x", "who=somebody", "st=gone", "more=kev", "machine=1"} {
		v.get("/vulnerabilities?"+bad).has(t, 400)
	}
	v.get("/vulnerabilities?q=nothing+has+this+name").has(t, 200, "Nothing matches", "Clear")
	// 25 rows to a page, and the line below says how many there are.
	v = visit(t, demo.Options{Size: demo.Large}, "j.hale")
	l = v.list(core.VulnFilter{})
	if l.Total <= core.VulnPageSize {
		t.Fatalf("%d rows do not fill a page", l.Total)
	}
	v.get("/vulnerabilities").has(t, 200, "1 to 25 of "+num(l.Total))
	second := v.get("/vulnerabilities?page=2").has(t, 200, "26 to ")
	if slices.Contains(things(second), vulnHref(l.Items[0].Key)) {
		t.Error("the second page begins as the first one")
	}
}

// What was decided stays in the numbers and has no date (24.3), and nothing else of it is lost.
func TestVulnerabilityWorkOnThePage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	var x core.Vulnerability
	for _, y := range v.list(core.VulnFilter{Who: []string{core.VulnNobody}}).Items {
		if y.Kind == core.VulnUpdate && !y.DueAt.IsZero() {
			x = y
			break
		}
	}
	page := vulnHref(x.Key)
	a := v.get(page)
	form := formOn(a, page)
	if form.Get("status") != "open" || form.Get("person") != "" || form.Get("due") == "" || form.Get("seen") == "" {
		t.Fatalf("the form begins with %v", form)
	}
	// Each field alone, as the script sends it, and as the button without a script does.
	form.Set("person", "user:"+v.who.UserID)
	form.Set("due", "2027-02-01")
	v.post(page, form).has(t, 200, "Saved", "J. Hale took it", "J. Hale set the date to 1 February 2027")
	form = formOn(v.get(page), page)
	if form.Get("person") != "user:"+v.who.UserID || form.Get("due") != "2027-02-01" {
		t.Errorf("after it was saved: %v", form)
	}
	old := url.Values{}
	for k, y := range form {
		old[k] = slices.Clone(y)
	}
	form.Set("status", "in_progress")
	v.post(page, form).has(t, 200, "Saved", "J. Hale began with it")
	// Two people at once: who saves last and changes the same thing is asked.
	old.Set("status", "open")
	if d := v.vuln(x.Key); d.Status != core.VulnInProgress {
		t.Errorf("the status is %s", d.Status)
	}
	form = formOn(v.get(page), page)
	form.Set("due", "2027-02-02")
	stale := url.Values{}
	for k, y := range form {
		stale[k] = slices.Clone(y)
	}
	stale.Set("due", "2027-02-03")
	v.post(page, form).has(t, 200, "Saved")
	v.post(page, stale).has(t, 409, "Nothing was changed.", "Somebody else has changed the due date since this page was opened")
	// To accept a risk takes a reason and an end.
	form = formOn(v.get(page), page)
	form.Set("status", "accepted")
	ask := v.post(page, form).has(t, 200, "Accept the risk", "Reason", "Until")
	accept := formOn(ask, page) // the first form is that of the status
	i := strings.LastIndex(ask.Body, `action="`+page+`"`)
	accept = formOn(answer{Body: ask.Body[i:]}, page)
	if accept.Get("form") != "ask" || accept.Get("status") != "accepted" || accept.Get("until") == "" {
		t.Fatalf("the form to accept holds %v", accept)
	}
	refused := v.post(page, accept).has(t, 422, "Write a reason.")
	if !strings.Contains(refused.Body, `aria-invalid="true"`) {
		t.Error("the field with the mistake is not marked")
	}
	accept.Set("reason", "The restart is planned for the end of January.")
	done := v.post(page, accept).has(t, 200, "Risk accepted until", "Accepted", "J. Hale accepted the risk", "The restart is planned for the end of January.")
	if strings.Contains(done.Body, "days late") {
		t.Error("something that was accepted is late")
	}
	if slices.Contains(things(v.get("/vulnerabilities")), page) {
		t.Error("something that was accepted is in the list of what to do")
	}
	accepted := v.get("/vulnerabilities?st=accepted").has(t, 200, "Accepted", "Until ")
	if !slices.Contains(things(accepted), page) {
		t.Error("the filter for accepted risks does not have it")
	}
	// Back to open, with the same answer and the same severity as before.
	form = formOn(v.get(page), page)
	form.Set("status", "open")
	v.post(page, form).has(t, 200, "Open again", "opened it again")
	if d := v.vuln(x.Key); d.Severity != x.Severity || d.Answer != x.Answer {
		t.Errorf("open again: %s %s", d.Severity, d.Answer)
	}
	// Nobody can say that it is fixed but a scan.
	form = formOn(v.get(page), page)
	form.Set("status", "fixed")
	v.post(page, form).has(t, 422, "Only a scan can say that it is fixed.")
	if strings.Contains(v.get(page).Body, `<option value="fixed"`) {
		t.Error("the page offers to call it fixed")
	}
}

// Somebody who may not decide asks, and somebody who may answers on the same page.
func TestAskToAcceptOnThePage(t *testing.T) {
	v := visit(t, demo.Options{}, "l.costa")
	x := v.list(core.VulnFilter{}).Items[0]
	page := vulnHref(x.Key)
	a := v.get(page).has(t, 200, "Ask to accept the risk", "Assigned to")
	if strings.Contains(a.Body, "Scan again to check") || strings.Contains(a.Body, `name="status"`) || strings.Contains(a.Body, "Write a comment") {
		t.Error("a viewer gets a form that says no")
	}
	a = v.get(page + "?ask=accepted")
	form := formOn(a, page+"/ask")
	form.Set("reason", "It is switched off in January.")
	v.post(page+"/ask", form).has(t, 200, "The question was sent", "asks to accept the risk", "It is switched off in January.", "Waits for an answer").hasNot(t, "Refuse")
	v.post(page, url.Values{"form": {"ask"}, "status": {"accepted"}, "reason": {"x"}, "until": {"2027-01-10"}}).has(t, 403)
	v.as("j.hale")
	a = v.get(page).has(t, 200, "L. Costa asks to accept the risk", "Accept", "Refuse")
	m := regexp.MustCompile(page + `/requests/\w+`).FindString(a.Body)
	v.post(m, url.Values{"answer": {"maybe"}}).has(t, 400)
	v.post(m, url.Values{"answer": {"no"}}).has(t, 200, "Refused, it stays open").hasNot(t, "asks to accept the risk")
	if d := v.vuln(x.Key); d.Status == core.VulnAccepted {
		t.Error("a question that was refused has accepted the risk")
	}
	// Who asked finds the answer on the page, and can ask again.
	v.as("l.costa")
	v.get(page).has(t, 200, "L. Costa asked to accept the risk until ", "It is switched off in January.", "J. Hale refused to accept it, so it stays open", "Ask to accept the risk")
}

func TestCommentsOnThePage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	page := vulnHref(v.list(core.VulnFilter{}).Items[0].Key)
	v.post(page+"/comments", url.Values{"text": {"  "}}).has(t, 400)
	a := v.post(page+"/comments", url.Values{"text": {"Waits for the window on Sunday. <b>\u202e</b>"}}).has(t, 200, "The comment is there", "Waits for the window on Sunday. <b>[U+202E]</b>", "Take it away")
	take := regexp.MustCompile(page + `/comments/\w+/remove`).FindString(a.Body)
	v.as("s.iyer") // another operator did not write it
	if strings.Contains(v.get(page).Body, take) {
		t.Error("somebody can take away what another person wrote")
	}
	v.post(take, nil).has(t, 404)
	v.as("j.hale")
	v.post(take, nil).has(t, 200, "The comment is gone", "J. Hale wrote a comment that was taken away").hasNot(t, "Waits for the window")
}

// TestAppliesOnThePage: what was read on each machine, the answer that follows, and every CVE of
// a machine that has another one.
func TestAppliesOnThePage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	key := core.Fix{Kind: core.FixUpdate, Ecosystem: model.EcosystemDeb, Distro: "debian", Release: "12", Package: "openssh"}.Key()
	a := v.get(vulnHref(key)).has(t, 200, "Does it apply here?", "on 3 machines, not checked on 3", "What it takes", "Read on bastion-01", "The fix is missing", "LoginGraceTime 120", "ssh is set to start, sshd runs")
	_, second, _ := strings.Cut(a.text(), "bastion-02")
	here, _, _ := strings.Cut(second, "git-01")
	for _, x := range []string{"Not checked", "could not be opened", "Let the scanner read it", "sudo setfacl -m u:provaset:r /etc/ssh/ssh_config", "Protected", "CVE-2024-6387", "LoginGraceTime 0", "until the update is in."} {
		if !strings.Contains(here, x) {
			t.Errorf("%q is not said about bastion-02", x)
		}
	}
	// On bastion-01 the file was read, and the setting is not in it. More rights change nothing there.
	first, _, _ := strings.Cut(a.text(), "bastion-02")
	if _, here, _ = strings.Cut(first, "Read on bastion-01"); !strings.Contains(here, "VerifyHostKeyDNS is not set in /etc/ssh/ssh_config. What counts then is not known") || strings.Contains(here, "could not be opened") || strings.Contains(here, "setfacl") {
		t.Errorf("bastion-01 says %q", here)
	}
	// 15: a condition that was not read says so, and is no "Yes".
	d := v.vuln(key)
	for _, h := range d.Hosts {
		for _, c := range h.Applies.Conditions {
			if c.State == core.ConditionNotRead && h.Applies.Answer != core.AnswerNotChecked {
				t.Errorf("%s: something was not read, and the answer is %s", h.Machine.Name, h.Applies.Answer)
			}
		}
	}
	// A server with a kernel: the version is known, and what the scan saw of the part that a
	// flaw is in. That it is loaded is no "Yes", and what is not in this build is not in use.
	v = visit(t, demo.Options{Size: demo.One}, "j.hale")
	a = v.get(vulnHref(kernelKey)).has(t, 200, "Linux kernel is out of date", "6.12.90-2", "6.12.122-1", "Closes 1,081 CVEs, 23 of the 25 that apply", "97 CVEs wait for the next update from Debian", "Restart log-01", "Scan again to check", "25 of 1,178 CVEs on log-01", "Somebody here is not root", "3 accounts", "Accounts may make a network of their own", "kernel.unprivileged_userns_clone 1", "kernel.unprivileged_userns_clone=0 shuts it out until the update is in.",
		"kernel.unprivileged_userns_clone=0 shuts out 25 CVEs", "569 more CVEs", "421 more CVEs", "36 more CVEs", "127 more CVEs", "1 to 10 of 25")
	if n := strings.Count(a.Body, `class="conds"`); n != 1 {
		t.Errorf("%d tables of conditions", n)
	}
	a.hasNot(t, "not exposed", "by version")
	v.get(vulnHref(kernelKey)+"?ans=not_in_use").has(t, 200, "Not built into this kernel", "1 to 10 of 127")
	v.get(vulnHref(kernelKey)+"?ans=protected").has(t, 200, "unprivileged_bpf_disabled 2", "1 to 10 of 36")
	v.get(vulnHref(kernelKey)+"?ans=not_checked").has(t, 200, "Nobody has read this flaw yet", "1 to 10 of 569")
	v.get(vulnHref(kernelKey)+"?ans=only_if").has(t, 200, "a device or root has")
	v.get(vulnHref(kernelKey)+"?in=ebt_snat").has(t, 200, "CVE-2026-53266", "CVEs 1 of 1,178")
	v.get(vulnHref(kernelKey)+"?ans=not_checked&sev=high&page=2").has(t, 200, "11 to 20 of ")
}

// TestAfterTheUpdate: the button scans and installs nothing, and the page says what the scan saw.
func TestAfterTheUpdate(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One, Pace: 1}, "j.hale")
	page := vulnHref(kernelKey)
	a := v.get(page)
	i, j := strings.Index(a.Body, "apt-get install"), strings.Index(a.Body, "Scan again to check")
	if i < 0 || j < i {
		t.Error("the scan does not stand below the command")
	}
	a = v.post(page+"/check", nil).has(t, 200)
	for range 200 {
		if !strings.Contains(a.Body, "data-follow") {
			break
		}
		a.has(t, 200, "Scanning log-01")
		if !strings.Contains(a.Body, `type="submit" disabled`) {
			t.Error("the button can be pressed while the scan runs")
		}
		a = v.get(a.Path)
	}
	a.has(t, 200, "Still 6.12.90-2: the update is not installed yet", "Scanned today")
	// The same states with other machines, from what the service says.
	day := demo.Now
	ref := func(names ...string) (out []core.MachineRef) {
		for _, n := range names {
			out = append(out, core.MachineRef{ID: demo.ID("machine", n), Name: n})
		}
		return out
	}
	still := func(name string) core.VulnMachine {
		return core.VulnMachine{Machine: ref(name)[0], Installed: "1:9.2p1-2", Part: core.FixUpdate}
	}
	gone := func(name string) core.VulnDone {
		return core.VulnDone{Machine: ref(name)[0], At: day, Version: "1:9.2p1-3"}
	}
	for _, x := range []struct {
		name string
		kind core.FixKind
		scan core.VulnScan
		want []string
	}{
		{"some of several", core.FixUpdate, core.VulnScan{State: core.ScanCompleted, At: day, On: ref("app-01", "app-02"), Gone: []core.VulnDone{gone("app-01")}, Still: []core.VulnMachine{still("app-02")}}, []string{"app-01 is fixed. Still 1:9.2p1-2 on app-02"}},
		{"one of two is without a package", core.FixUpdate, core.VulnScan{State: core.ScanCompleted, At: day, On: ref("app-01", "app-02"), Gone: []core.VulnDone{gone("app-01")}, Still: []core.VulnMachine{still("app-02"), {Machine: ref("log-01")[0], Part: core.FixStop}}}, []string{"Still the old version on app-02 and log-01"}},
		{"not reached", core.FixUpdate, core.VulnScan{State: core.ScanCompletedWithErrors, At: day, On: ref("log-01"), NotRead: []core.VulnNotRead{{Machine: ref("log-01")[0], Kind: core.ErrorLogin}}}, []string{"log-01 was not scanned: the login was refused", "/settings/logins/refused/"}},
		{"installed, and the old one runs", core.FixRestart, core.VulnScan{State: core.ScanCompleted, At: day, On: ref("log-01"), Still: []core.VulnMachine{still("log-01")}}, []string{"The update is installed, the old version still runs"}},
		{"all of them", core.FixUpdate, core.VulnScan{State: core.ScanCompleted, At: day, On: ref("app-01"), Gone: []core.VulnDone{gone("app-01")}}, []string{"app-01 is fixed"}},
		{"runs", core.FixUpdate, core.VulnScan{State: core.ScanRunning, At: day, On: ref("app-01"), Percent: 38, Phase: "Reads software"}, []string{"Scanning app-01", "Reads software"}},
	} {
		p := vulnPage{VulnDetail: core.VulnDetail{Vulnerability: core.Vulnerability{Kind: core.VulnUpdate, Fix: core.Fix{Kind: x.kind, Distro: "debian", Package: "openssh"}}, Scan: &x.scan}}
		p.scanned(demo.Now)
		if p.Result == nil {
			t.Errorf("%s: nothing is said", x.name)
			continue
		}
		for _, w := range x.want {
			if !strings.Contains(p.Result.Lead+" "+p.Result.Text+" "+p.Result.Href, w) {
				t.Errorf("%s: %+v, want %q", x.name, *p.Result, w)
			}
		}
	}
	// The update is in, and other flaws wait for the maker. That is no "No update yet", which would
	// say to somebody who has just installed it that it did not work.
	p := vulnPage{VulnDetail: core.VulnDetail{Vulnerability: core.Vulnerability{Kind: core.VulnWaits, Name: "OpenSSH", Do: "No update from Debian yet", Fix: core.Fix{Kind: core.FixNone, Distro: "debian", Ecosystem: "deb", Package: "openssh"}, CVEs: core.AnswerCounts{NotChecked: 70}, Machines: 1, FixedAt: day},
		Hosts: []core.VulnMachine{{Machine: ref("app-01")[0], Part: core.FixNone, ReadAt: day}}, Done: []core.VulnDone{{Machine: ref("app-01")[0], At: day, Version: "1:9.2p1-3", CVEs: 11}}, DoneTotal: 1}}
	for _, scan := range []*core.VulnScan{nil, {State: core.ScanCompleted, At: day, On: ref("app-01"), Gone: p.Done}} {
		q := p
		q.VulnDetail.Scan = scan
		q.fix(demo.Now)
		if r := q.Result; r == nil || r.Tone != "ok" || r.Lead != "app-01 has the update" || !strings.Contains(r.Text, "11 CVEs are closed, 70 wait for the next update from Debian") || q.New != "No newer update from Debian yet" {
			t.Errorf("the update is in: %+v, %q", r, q.New)
		}
	}
	// Installed, and the old one runs: the first step has its mark, the second is next.
	p = vulnPage{VulnDetail: core.VulnDetail{Vulnerability: core.Vulnerability{Kind: core.VulnUpdate, Fix: core.Fix{Kind: core.FixRestart, Distro: "debian", Ecosystem: "deb", Package: "linux"}, CVEs: core.AnswerCounts{NotChecked: 3}, Machines: 1},
		Parts: []core.VulnPart{{Kind: core.FixRestart, CVEs: 3, Machines: 1}}, Hosts: []core.VulnMachine{{Machine: ref("log-01")[0], Part: core.FixRestart, ReadAt: day}}, MayWork: true, Restart: &core.Restart{Kind: core.RestartMachine}}}
	p.fix(demo.Now)
	if len(p.Steps) != 3 || !p.Steps[0].Done || !p.Steps[1].Now || p.Steps[1].Command == nil || p.Steps[1].Command.Parts[0].Text != "sudo reboot" || !p.Steps[2].Again || p.Result == nil {
		t.Errorf("%+v %+v", p.Steps, p.Result)
	}
}

// What was read stays there when the next scan fails. It says since when, and why.
func TestAMachineThatDoesNotAnswer(t *testing.T) {
	day := time.Date(2026, 12, 25, 21, 0, 0, 0, time.UTC)
	for trouble, want := range map[core.Trouble]string{core.TroubleNone: "", core.TroubleNoAnswer: "Not scanned since: no answer", core.TroubleLogin: "Not scanned since: login refused", core.TroubleOutdated: "UTC"} {
		host := func(name string, t core.Trouble) core.VulnMachine {
			return core.VulnMachine{Machine: core.MachineRef{ID: demo.ID("machine", name), Name: name}, ReadAt: day, Trouble: t}
		}
		p := vulnPage{VulnDetail: core.VulnDetail{Vulnerability: core.Vulnerability{Machines: 2}, Hosts: []core.VulnMachine{host("log-01", trouble), host("app-01", core.TroubleNone)}}}
		p.applies(day.Add(time.Hour), listQuery{path: "/vulnerabilities/x"})
		if got := p.Applies.Hosts[0].Not; !strings.HasSuffix(got, want) || want == "" && got != "" {
			t.Errorf("%s: %q, want %q", trouble, got, want)
		}
	}
}

// 2, 24.3: the page of a CVE has every machine, also the paused ones, and "none has it" needs all
// of them to be known.
func TestCVEPage(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/cve/CVE-2024-6387").has(t, 200, "8 machines have it, 9 not known", "Has it", "Not known", "Does not have it", "LoginGraceTime 0 stands in the way", "LoginGraceTime 120", "has the fix", "The machine was never read")
	v.checkPage(a)
	v.get("/cve/cve-2024-6387").has(t, 303)
	v.get("/cve/CVE-2024-6387?show=clear").has(t, 200, "Does not have it").hasNot(t, "Has it 8")
	a = v.get("/cve/CVE-2026-199999").has(t, 200, "Nobody knows yet", "There is no data about this number", "Tell me when there is")
	a.hasNot(t, "No machine has it", "Does not have it")
	v.post("/cve/CVE-2026-199999/watch", url.Values{}).has(t, 200, "You get a message when there is something", "Do not tell me any more")
	v.get("/cve/nonsense").has(t, 404)
	for _, x := range []struct {
		have, unknown, machines int
		want                    string
	}{{0, 0, 12, "None of your 12 machines has it"}, {0, 0, 1, "The machine does not have it"}, {0, 1, 12, "No machine is known to have it, 1 not known"}, {2, 0, 12, "2 machines have it"}, {1, 3, 12, "1 machine has it, 3 not known"}} {
		if got := cveHead(core.CVEPage{Have: x.have, Unknown: x.unknown, Machines: x.machines}); got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
	// Somebody pauses every machine that has it. The page still names them.
	p, ctx, machines := v.who, demo.With(t.Context(), v.w), v.s.opts.Services.Machines
	has, err := v.s.opts.Services.Attacks.Machines(ctx, p, "CVE-2024-6387", core.CVEMachineFilter{Marks: []model.WhyMark{model.MarkHas}}, core.Page{Limit: 100})
	if err != nil || len(has.Items) != 8 {
		t.Fatal(err, len(has.Items))
	}
	var ids []string
	for _, m := range has.Items {
		ids = append(ids, m.Machine.ID)
	}
	if _, err := machines.ChangeMany(ctx, p, core.MachineSelection{IDs: ids}, core.MachineBulkChange{Enabled: new(false)}); err != nil {
		t.Fatal(err)
	}
	v.get("/cve/CVE-2024-6387").has(t, 200, "8 machines have it", "bastion-01", "paused, read today, 05:0")
	v.get("/vulnerabilities").has(t, 200, "paused")
}

// 4: when the lists about attacks are missing, nothing says zero and nothing says "no".
type noLists struct{ core.Vulnerabilities }

func (n noLists) List(ctx context.Context, p core.Principal, f core.VulnFilter, page int) (core.VulnList, error) {
	l, err := n.Vulnerabilities.List(ctx, p, f, page)
	l.AttacksMissing = model.AttackNoData
	return l, err
}

func (n noLists) Home(ctx context.Context, p core.Principal) (core.Home, error) {
	h, err := n.Vulnerabilities.Home(ctx, p)
	h.AttacksMissing, h.Numbers.Attacked = model.AttackNoData, 0
	return h, err
}

// notLoaded is the content in the moments after the start of the console.
type notLoaded struct {
	core.Content
	core.Attacks
	core.ContentStatus
}

func (n notLoaded) Status(context.Context, core.Principal) (core.ContentStatus, error) {
	return n.ContentStatus, nil
}

func (n notLoaded) CVE(_ context.Context, _ core.Principal, id string) (core.CVEPage, error) {
	return core.CVEPage{ID: id}, nil
}

// "There is no data about this number" needs content that was asked. After a start it takes some
// seconds until there is any, and then nobody knows that either.
func TestACVEBeforeTheContentIsLoaded(t *testing.T) {
	for _, loading := range []bool{true, false} {
		v := visit(t, demo.Options{}, "j.hale")
		n := notLoaded{v.s.opts.Services.Content, v.s.opts.Services.Attacks, core.ContentStatus{Loading: loading}}
		v.s.opts.Services.Content, v.s.opts.Services.Attacks = n, n
		a := v.get("/cve/CVE-2024-6387").has(t, 200, "The detection content is not loaded yet")
		a.hasNot(t, "There is no data about this number", "Nobody knows yet", "no lists about attacks", "Not rated")
		if strings.Contains(a.text(), "a moment after a start") != loading {
			t.Errorf("loading %v: %s", loading, a.text())
		}
	}
}

func TestListsAboutAttacksAreMissing(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Vulnerabilities = noLists{v.s.opts.Services.Vulnerabilities}
	a := v.get("/vulnerabilities").has(t, 200, sentence(core.AttacksMissingText(model.AttackNoData)))
	if strings.Contains(a.Body, `value="attacked"`) {
		t.Error("the list offers a filter that nobody can answer")
	}
	home := v.get("/").has(t, 200, "Used in attacks: not known")
	if strings.Contains(home.Body, `href="/vulnerabilities?more=attacked"`) {
		t.Error("the dashboard leads to a filter that is empty because nobody knows")
	}
}

// When one of the two lists is there, what it names is known, and there can be more.
type oneList struct{ core.Vulnerabilities }

func (n oneList) List(ctx context.Context, p core.Principal, f core.VulnFilter, page int) (core.VulnList, error) {
	l, err := n.Vulnerabilities.List(ctx, p, f, page)
	l.AttacksMissing = model.AttackOneList
	return l, err
}

func (n oneList) Home(ctx context.Context, p core.Principal) (core.Home, error) {
	h, err := n.Vulnerabilities.Home(ctx, p)
	h.AttacksMissing = model.AttackOneList
	return h, err
}

func TestOneListAboutAttacksIsThere(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	v.s.opts.Services.Vulnerabilities = oneList{v.s.opts.Services.Vulnerabilities}
	v.get("/").has(t, 200, "Used in attacks, or more").hasNot(t, "Used in attacks: not known", "no lists about attacks")
	if a := v.get("/vulnerabilities").has(t, 200, "Only CISA's list of attacked flaws was read"); !strings.Contains(a.Body, `value="attacked"`) {
		t.Error("the list does not offer what the list of CISA names")
	}
}

// 5: who takes care of a part says so: "2 of 48 machines". Nobody has the rest.
func TestCareOfAPart(t *testing.T) {
	a := core.Assignee{Team: &core.TeamRef{ID: "x", Name: "Back office"}}
	for _, x := range []struct {
		care     core.VulnCare
		machines int
		want     Who
	}{{core.VulnCare{Assignee: a, InTask: 2}, 48, Who{"Back office", "2 of 48 machines"}}, {core.VulnCare{Assignee: a, InTask: 48}, 48, Who{"Back office", ""}}, {core.VulnCare{Assignee: a, InTask: 48, Others: 2}, 48, Who{"Back office", "and 2 more"}}, {core.VulnCare{}, 3, Who{}}} {
		if got := careOf(core.Vulnerability{Care: x.care, Machines: x.machines}); got != x.want {
			t.Errorf("%+v, want %+v", got, x.want)
		}
	}
}

// Words: no number of CVEs adds what was not checked to what applies, and days left are days of
// the calendar (24.4).
func TestWordsOfVulnerabilities(t *testing.T) {
	for _, x := range []struct {
		c     core.AnswerCounts
		n, of string
	}{{core.AnswerCounts{Yes: 240, NotInUse: 475}, "240", "715"}, {core.AnswerCounts{NotChecked: 17}, "17", ""}, {core.AnswerCounts{Yes: 3}, "3", ""}, {core.AnswerCounts{Yes: 1, NotChecked: 5}, "1", "6"}, {core.AnswerCounts{Protected: 2, NotInUse: 1}, "3", ""}} {
		if n, of := cveCount(core.Vulnerability{Kind: core.VulnUpdate, CVEs: x.c}); n != x.n || of != x.of {
			t.Errorf("%+v: %q of %q", x.c, n, of)
		}
	}
	now := demo.Now
	for days, want := range map[int]string{0: "Today", 1: "26 Dec", 17: "11 Jan", -3: "3 days late", -1: "1 day late", 400: "29 Jan 2028"} {
		if got := dueWord(now, now.AddDate(0, 0, days)); got != want {
			t.Errorf("in %d days: %q, want %q", days, got, want)
		}
	}
	many := []core.MachineRef{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	for n, want := range map[int]string{1: "a", 2: "a, b", 3: "3 machines", 48: "48 machines"} {
		if got := onMachines(many[:min(n, 3)], n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

// What the organisation has written about a CVE or a package stands beside it, with its day
// and who may get it. An address that is no safe link is left out.
func TestThreatReports(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(opensshPage()).has(t, 200, "Threat reports", "Advisory to our customers about sshd", "3 July 2024, TLP:CLEAR")
	if !strings.Contains(a.Body, `href="https://www.example/advisories/2024-07" target="_blank" rel="noopener noreferrer"`) {
		t.Error("the report has no link")
	}
	v.get(opensshPage()).hasNot(t, "Loader review")
}

// A decision about one CVE on one machine, as version 1 had them, is not told as one about all
// of it.
func TestADecisionAboutAPart(t *testing.T) {
	hale := core.Actor{Kind: core.KindUser, Name: "j.hale", DisplayName: "J. Hale"}
	page := &vulnPage{}
	page.VulnDetail.Events = []core.VulnEvent{
		{Kind: core.VulnAcceptedNow, By: hale, Text: "Behind the jump host", Flaw: "CVE-2024-6387", Machine: "web-02"},
		{Kind: core.VulnAcceptedNow, By: hale, Machine: "web-02", Alarm: true},
		{Kind: core.VulnOpenedAgain, By: hale, Flaw: "CVE-2024-6387"},
		{Kind: core.VulnAcceptedNow, By: hale},
		{Kind: core.VulnOpenedAgain},
	}
	page.events(time.Now())
	want := []string{"J. Hale accepted the risk of CVE-2024-6387 on web-02", "J. Hale marked it on web-02 as a false alarm", "J. Hale opened CVE-2024-6387 again", "J. Hale accepted the risk", "The end of the exception opened it again"}
	for i, x := range page.Events {
		if x.Text != want[i] {
			t.Errorf("%q, want %q", x.Text, want[i])
		}
	}
}
