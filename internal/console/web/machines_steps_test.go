package web

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// A scan that failed after the last good check counts: the steps say what went wrong, with the
// command, and never four ticks from before. A machine that was scanned is not added again.
func TestStepsAfterAFailedScan(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	id := machineOf("print-gw-02")
	result, err := v.s.opts.Services.Machines.AccessResult(t.Context(), v.who, id)
	if err != nil || result.Error != "" {
		t.Fatalf("the last result that was stored is a good one: %+v %v", result, err)
	}
	a := v.get(machineHref(id)).has(t, 200, "The login was refused", "Fix the login")
	a.href(t, wizardHref(id, stepAccess))
	v.checkPage(a)
	fix := v.get(wizardHref(id, stepAccess)).has(t, 200, "Check print-gw-02", "The login was refused", "This puts the key on the machine again:", "authorized_keys", "The user provaset is gone", "Check again")
	fix.hasNot(t, "Scan now", "Add print-gw-02")
	fix.href(t, machineHref(id))
	if v.checkPage(fix); strings.Contains(fix.Body, `<li class="d">`) {
		t.Error("a part that the last scan could not read has a tick")
	}
	// The same for a machine that did not answer, and for one that was never read.
	m, err := v.s.opts.Services.Machines.Get(t.Context(), v.who, id)
	if err != nil {
		t.Fatal(err)
	}
	r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
	m.LastError, m.Access.ErrorKind = "dial tcp 10.60.0.12:22: i/o timeout", core.ErrorUnreachable
	if x, err := v.s.addAccessOf(r, m); err != nil || x.State != "failed" || !strings.HasPrefix(x.Problem.Lead, "Nobody answers at ") {
		t.Errorf("no answer: %+v %v", x, err)
	}
	m.LastScanAt = time.Time{} // and a check after the scan is the newer one
	if x, err := v.s.addAccessOf(r, m); err != nil || x.State != "read" {
		t.Errorf("checked since then: %+v %v", x, err)
	}
}

// The second step has its tick when a login has worked, and not before: who leaves before the
// commands have run comes back to them, and a refusal shows all of them.
func TestStepsBeforeTheFirstLogin(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
	step := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {demo.Refusing}, "mname": {"late-01"}})
	id := idIn(t, step)
	seen := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(step, "/machines/"+id+"/host-key/fetch")).has(t, 200, "Compare the key")
	ticked := func(a answer) bool { return strings.Contains(a.text(), "DoneLet Provaset in") }
	if !strings.Contains(seen.text(), "DoneThe machine") || ticked(seen) {
		t.Errorf("before the first login: %.400s", seen.text())
	}
	// Away, and back over the list: the commands come first, and the key is no worry yet.
	v.get(machineHref(id)).has(t, 200, "It is not set up yet", "Go on adding it").hasNot(t, "Its host key waits")
	v.get("/machines/new?machine="+id).has(t, 200, "Run this on late-01", "sudo useradd", "I did it, go on")
	form := fieldsOn(seen, "/machines/"+id+"/host-key")
	form.Set("by", "hand")
	v.post("/machines/"+id+"/host-key", form).has(t, 200, "Check and scan")
	time.Sleep(20 * time.Millisecond)
	a := v.get("/machines/new?machine="+id).has(t, 200, "The login was refused", "Run this on late-01", "sudo useradd", "Red Hat, Rocky or Alma", "Alpine", "It still does not work", "journalctl")
	if v.checkPage(a); ticked(a) {
		t.Error("the commands have a tick, and the machine lets nobody in")
	}
	if m := (core.Machine{Access: core.AccessState{Level: core.AccessNone, Facts: []string{"os"}}}); !m.LetIn() {
		t.Error("a machine that let somebody in before is as if it never had")
	}
}

// "What runs" has a tick only when the page of the machine will have all of it.
func TestWhatRunsInTheCheck(t *testing.T) {
	user, root := core.Machine{Kind: core.AccessSSH, Target: "ssh://provaset@10.0.0.1:22"}, core.Machine{Kind: core.AccessSSH, Target: "ssh://root@10.0.0.1:22"}
	pkg := core.AccessSource{Fact: "pkg", Read: true, N: 139}
	for name, tc := range map[string]struct {
		m       core.Machine
		sources []core.AccessSource
		class   string
		text    string
	}{
		"all hidden":              {user, []core.AccessSource{pkg, {Fact: "proc", Read: true, N: 1}, {Fact: "listeners", Read: true, N: 10, Hidden: 10}}, "q", "10 ports. Only root sees their programs"},
		"and a start":             {user, []core.AccessSource{pkg, {Fact: "instances.sshd"}, {Fact: "listeners", Read: true, N: 2, Hidden: 2}}, "q", "2 ports. Only root sees their programs"},
		"a start alone":           {user, []core.AccessSource{pkg, {Fact: "instances.sshd"}, {Fact: "listeners", Read: true, N: 2}}, "q", "How sshd is started could not be read"},
		"some hidden":             {user, []core.AccessSource{pkg, {Fact: "listeners", Read: true, N: 10, Hidden: 3}}, "q", "10 ports. Only root sees the programs of 3"},
		"one":                     {user, []core.AccessSource{pkg, {Fact: "listeners", Read: true, N: 1, Hidden: 1}}, "q", "1 port. Only root sees its program"},
		"nothing hidden":          {user, []core.AccessSource{pkg, {Fact: "listeners", Read: true, N: 2}}, "d", "2 ports"},
		"root, a port of nobody":  {root, []core.AccessSource{pkg, {Fact: "listeners", Read: true, N: 2, Hidden: 1}}, "d", "2 ports"},
		"a program and no ports":  {user, []core.AccessSource{pkg, {Fact: "proc", Read: true, N: 1}}, "q", "The open ports could not be read"},
		"nobody has asked for it": {user, []core.AccessSource{pkg}, "q", "The open ports could not be read"},
	} {
		for _, x := range readsOf(tc.m, core.AccessResult{Sources: tc.sources}) {
			if x.Head == "What runs" && (x.Class != tc.class || x.Text != tc.text) {
				t.Errorf("%s: %q %q, want %q %q", name, x.Class, x.Text, tc.class, tc.text)
			}
		}
	}
}

// A web address that answers with a certificate of its own has answered, and no page names a
// flaw where a probe could not ask.
func TestWebAddressWithABadCertificate(t *testing.T) {
	const probe = `CVE-2021-23017 on https://shop.example.com:8443: probe p1: target did not answer the probe: Get "https://shop.example.com:8443/": `
	for why, want := range map[string]string{
		"tls: failed to verify certificate: x509: certificate signed by unknown authority":                                            "Nobody that Provaset knows has signed its certificate",
		"tls: failed to verify certificate: x509: certificate is valid for intra.example.com, not shop.example.com":                   "Its certificate is for another name",
		"tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-12-25 is after 2026": "Its certificate has expired, or is not valid yet",
		"dial tcp 10.0.0.9:8443: connect: connection refused":                                                                         "The web server did not answer",
	} {
		x := webProblem(probe + why)
		if x.Lead != want || strings.Contains(x.Raw, "CVE-") || (x.Command != nil) != strings.Contains(why, "authority") {
			t.Errorf("%s: %+v", why, x)
		}
		if strings.Contains(why, "intra") && x.Text != "intra.example.com" {
			t.Errorf("the name of the certificate: %q", x.Text)
		}
		m := core.Machine{ID: machineOf("x"), Name: "shop", Kind: core.AccessWeb, Enabled: true, LastError: probe + why, LastGoodScanAt: demo.Now.Add(-48 * time.Hour), LastScanAt: demo.Now, Access: core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorOther}}
		top := &machineTop{ID: m.ID, Name: m.Name, Href: machineHref(m.ID), machine: m}
		top.trouble(demo.Now, core.LineOf(m), true)
		if top.Trouble == nil || top.Trouble.Lead != want || strings.Contains(top.Trouble.Text, "CVE-") || top.Trouble.Href == "" {
			t.Errorf("on its page: %+v", top.Trouble)
		}
	}
}

// A name that nobody knows is a mistake in the name, and not a server that is off.
func TestNameThatNobodyKnows(t *testing.T) {
	for _, message := range []string{"The name shpo-03 has no address.", "shpo-03 does not answer: dial tcp: lookup shpo-03: no such host"} {
		if x := noAnswer("shpo-03", "22", message, []string{"10.5.0.8"}, false); x.Command != nil || len(x.Folds) > 0 || x.Lead != "This server does not know the name shpo-03" || !x.Address {
			t.Errorf("%s: %+v", message, x)
		}
	}
}

// A form that is sent twice leads to what it has made the first time.
func TestSentTwice(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Hour}, "j.hale")
	form := url.Values{"kind": {"linux"}, "addr": {"10.20.1.15"}, "mname": {"shop-03"}}
	id := idIn(t, v.post("/machines", form))
	again := v.post("/machines", form).has(t, 400, "The machine was not added.", "in the list already, as shop-03.", "Go on with shop-03")
	again.href(t, wizardHref(id, ""))
	v.checkPage(again)
	v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.20.1.11"}}).has(t, 400, "Open web-01").href(t, machineHref(machineOf("web-01")))

	web := machineOf("web-01")
	scans := func() int {
		n, err := v.s.opts.Services.Scans.Count(t.Context(), v.who, core.ScanFilter{MachineID: web, Kind: core.KindScan})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	was := scans()
	for range 2 {
		v.post(machineHref(web)+"/check", nil).has(t, 200, "web-01")
	}
	if n := scans() - was; n != 1 {
		t.Errorf("pressed twice, and %d scans were made", n)
	}
}

// What was changed is said, also when everything is stopped and nobody can try the new login.
func TestNewLoginWhileStopped(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Stopped: true}, "j.hale")
	keys, err := v.s.opts.Services.Credentials.List(t.Context(), v.who, core.Page{})
	if err != nil {
		t.Fatal(err)
	}
	id := machineOf("web-02")
	get := func() core.Machine {
		m, err := v.s.opts.Services.Machines.Get(context.Background(), v.who, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	was, next := get().CredentialID, ""
	for _, k := range keys.Items {
		if k.ID != was {
			next = k.ID
		}
	}
	form := fieldsOn(v.get("/machines/change?machine="+id), "/machines/change")
	v.post("/machines/change", with(form, "mkey", next)).has(t, 200, "1 machine changed. The new login was not tried", "stopped")
	if get().CredentialID != next {
		t.Error("the page says that the login was changed, and it was not")
	}
}

// The first sentence of an empty console names what can be added, and nothing else.
func TestFirstSentenceIsTrue(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Empty}, "j.hale")
	v.get("/").has(t, 200, "Add your first machine", "Linux over SSH, Windows over SSH, a web address or a mounted disk.").hasNot(t, "VMware")
	kinds := v.get("/machines/new")
	for _, k := range addKinds([]string{"x"}) {
		kinds.has(t, 200, k.Name)
	}
	if got := kindsSaid(nil); got != "Linux over SSH, Windows over SSH or a web address" {
		t.Errorf("without a mounted disk: %q", got)
	}
}

// One scan has one time, in the head of a machine, in its history and in the list.
func TestOneScanHasOneTime(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	for _, name := range []string{"web-01", "db-replica-01", "media-01"} {
		page := v.get(machineHref(machineOf(name))+"/history").has(t, 200).text()
		head, last := regexp.MustCompile(`Scanned today, (\d\d:\d\d)`).FindStringSubmatch(page), regexp.MustCompile(`(\d\d:\d\d)Scanned`).FindStringSubmatch(page)
		if head == nil || last == nil || head[1] != last[1] {
			t.Errorf("%s: the head says %q and the history %q", name, head, last)
			continue
		}
		v.get("/machines?q="+name).has(t, 200, "Today, "+head[1])
	}
}
