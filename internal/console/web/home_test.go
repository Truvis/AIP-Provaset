package web

import (
	"context"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

// The dashboard shows whether the numbers of the area agree: it has those of the list, the
// first rows of the list, and the picture ends with today.
func TestDashboard(t *testing.T) {
	for _, opts := range []demo.Options{{}, {Size: demo.Large}, {Size: demo.One}} {
		v := visit(t, opts, "j.hale")
		l := v.list(core.VulnFilter{})
		a := v.get("/").has(t, 200, "Dashboard", "Friday, 25 December 2026", num(l.Numbers.ToFix)+"to fix", num(l.Numbers.Waiting)+" wait", "Fix these first", "All "+num(l.Numbers.ToFix), "Last scan")
		v.checkPage(a)
		got := things(a)
		if len(got) < min(5, l.Total) || len(got) > core.HomeFirst {
			t.Fatalf("%s: %d rows", opts.Size, len(got))
		}
		for i, x := range got {
			if x != vulnHref(l.Items[i].Key) {
				t.Errorf("%s: row %d is not that of the list", opts.Size, i)
			}
		}
		for _, level := range rated {
			n := num(l.Numbers.Severities.Get(level))
			if !strings.Contains(a.Body, `href="/vulnerabilities?sev=`+string(level)+`"><span class="v">`+n+`</span>`) {
				t.Errorf("%s: %s is not %s", opts.Size, level, n)
			}
			// The number leads to a list of that length.
			if list := v.list(core.VulnFilter{Severities: []model.Level{level}}); list.Total != l.Numbers.Severities.Get(level) {
				t.Errorf("%s: %s leads to %d rows", opts.Size, level, list.Total)
			}
		}
	}
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/").has(t, 200, "35 of 41 machines", "Not scanned", "4 more", "Machines most at risk", "All 41", "17 more")
	if n := strings.Count(a.Body, `<ol class="sky">`); n != 1 {
		t.Errorf("%d pictures of the machines", n)
	}
	// A machine that was not scanned is never shown as clean: its column is an outline.
	if !strings.Contains(a.Body, `, not scanned" class="x"`) {
		t.Error("a machine that was not scanned looks like the others")
	}
	// An open scan, a word for somebody who may not start one.
	v.as("l.costa")
	v.get("/").has(t, 200, "Fix these first").hasNot(t, "New scan", "Make a report")
}

// What the last scan could not say is one line for each of two reasons. Each leads to a list of
// these machines: "Not scanned, 1 more" led to an empty one when that machine was not compared.
func TestWhatTheLastScanLeftOut(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	body := v.get("/").has(t, 200).Body
	total := 0
	for _, x := range []struct{ word, href string }{{"Not scanned", "/machines?checked=false"}, {"Not compared", "/machines?st=not_compared"}} {
		more := 0
		if m := regexp.MustCompile(regexp.QuoteMeta(`<a href="`+html.EscapeString(x.href)+`">`) + `(\d+) more</a>`).FindStringSubmatch(body); m != nil {
			more, _ = strconv.Atoi(m[1])
		}
		shown := strings.Count(body, x.word+`</span><a href="/machines/`)
		listed := regexp.MustCompile(`name="machine" value="`).FindAllString(v.get(x.href).has(t, 200).Body, -1)
		if len(listed) != more+shown {
			t.Errorf("%s: %d here and %d more, and the list has %d", x.word, shown, more, len(listed))
		}
		total += more + shown
	}
	if home, err := v.s.opts.Services.Vulnerabilities.Home(context.Background(), v.who); err != nil || home.MissingTotal != total {
		t.Errorf("%d machines, and the service says %d, %v", total, home.MissingTotal, err)
	}
	// Three that could not be compared, one of them with its name, and no other that was not scanned.
	off := core.HomeMachine{MachineState: core.MachineState{Machine: core.MachineRef{ID: demo.ID("machine", "a"), Name: "a"}, Trouble: core.TroubleNoAnswer}}
	blind := core.HomeMachine{MachineState: core.MachineState{Machine: core.MachineRef{ID: demo.ID("machine", "b"), Name: "b"}, Versions: core.VersionNone}}
	p := homePage{Home: core.Home{Missing: []core.HomeMachine{off, blind}, MissingTotal: 4, MissingFailed: 1}}
	if p.scan(v.s, &Request{Now: demo.Now, Principal: v.who}); p.Scan.MissingMore != 0 || p.Scan.NotComparedMore != 2 {
		t.Errorf("%+v", p.Scan)
	}
}

// The first days: no machine, the first scan, and a server on which nothing can be fixed. No
// number and no zero stands where nobody has looked (rule 2 of MUST-HOLD).
func TestFirstDays(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Empty}, "j.hale")
	a := v.get("/").has(t, 200, "Add your first machine", "Add a machine", "Look in the network")
	a.hasNot(t, "to fix", "Used in attacks", "Trend", "Nothing to fix", "0 new")
	v.get("/vulnerabilities").has(t, 200, "No machine yet", "Add a machine").hasNot(t, "0 to fix", "Nothing matches", "Filter")
	v.get("/cve/CVE-2024-6387").has(t, 200, "No machine yet", "Add a machine")
	v.as("l.costa")
	v.get("/").has(t, 200, "No machine yet").hasNot(t, "Add a machine")
	v.get("/cve/CVE-2024-6387").has(t, 200, "No machine yet").hasNot(t, "Add a machine")

	v = visit(t, demo.Options{Size: demo.Waiting}, "j.hale")
	l := v.list(core.VulnFilter{})
	if l.Numbers.ToFix != 0 || !l.WaitsOnly || l.Numbers.Waiting != 9 {
		t.Fatalf("%+v", l.Numbers)
	}
	a = v.get("/").has(t, 200, "0to fix", "9 packages wait for an update from Debian", "2 CVEs apply here", "of 194 that wait, 151 not checked", "All 9", "log-01", "4, not scanned", "Runs now", "sshd")
	a.hasNot(t, "Nothing to fix", "0 CVEs apply", "Trend")
	if !strings.Contains(a.Body, `class="five wait"`) {
		t.Error("what waits looks like something to fix")
	}
	v.get("/vulnerabilities").has(t, 200, "0 to fix, 9 wait for the maker", "Linux kernel", "Not checked", "Since").hasNot(t, "Assigned to")
	v.get(vulnHref(kernelKey)).has(t, 200, "Linux kernel has 97 known flaws", "No update from Debian yet", "There is no fix yet").hasNot(t, "Scan again to check", "Restart", "Closes")

	for _, x := range []struct {
		state core.DataState
		want  string
		not   string
	}{
		{core.DataState{}, "No machine yet", "Nothing"},
		{core.DataState{Paused: 3}, "The scans of all machines are paused", "Add"},
		{core.DataState{Machines: 2, NotChecked: 2}, "Not scanned yet", "Nothing"},
		{core.DataState{Machines: 2, NotChecked: 2, LastScanAt: demo.Now}, "The last scan did not get into any machine.", "Nothing"},
		{core.DataState{Machines: 5, NotChecked: 2, LastScanAt: demo.Now}, "Nothing to fix on 3 machines 2 machines were not scanned.", "All"},
		{core.DataState{Machines: 5, Paused: 1, LastScanAt: demo.Now}, "Nothing to fix on 5 machines 1 is paused.", "All"},
		{core.DataState{Machines: 5, LastScanAt: demo.Now}, "Nothing to fix All 5 machines were scanned.", "not scanned"},
	} {
		r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
		e, first, err := v.s.firstDays(demo.With(t.Context(), visit(t, demo.Options{Size: demo.Empty}, "").w), r, x.state, "vuln")
		if err != nil || first != nil || e == nil {
			t.Fatal(err, first, e)
		}
		if got := e.Head + " " + e.Text; !strings.Contains(got, x.want) || strings.Contains(got, x.not) {
			t.Errorf("%+v: %q, want %q", x.state, got, x.want)
		}
	}
}

// 21, 22: the picture begins with the first day on which somebody had looked, and its last
// column is the number above it.
func TestTrend(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	h, err := v.s.opts.Services.Vulnerabilities.Home(demo.With(t.Context(), v.w), v.who)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(h.Trend); n < 2 || h.Trend[n-1].Severities != h.Numbers.Severities {
		t.Fatalf("the last of %d weeks is not today", n)
	}
	p := newPlot(demo.Now, h.Trend)
	if len(p.Columns) != len(h.Trend) || len(p.Table) != len(h.Trend) || p.Words == "" {
		t.Errorf("%+v", p)
	}
	for i, c := range p.Columns {
		if want := num(h.Trend[i].Severities.Total()) + " open"; !strings.Contains(c.Title, want) {
			t.Errorf("column %d says %q, want %q", i, c.Title, want)
		}
	}
	v.get("/").has(t, 200, "Things to fix by severity, each week from") // the same as a table, for a reader
	// One that was added today has no past, and no picture.
	small := visit(t, demo.Options{Size: demo.Small}, "j.hale")
	small.get("/").has(t, 200).hasNot(t, "Trend")
}

// Line 16 of MUST-HOLD: only a login, a network and a host key have something to repair. The
// others need a scan.
func TestWayOutOfATrouble(t *testing.T) {
	s := newServer(t, nil)
	admin := core.Principal{Kind: core.KindUser, UserID: "u", Roles: core.Roles{core.RoleAdmin, core.RoleOperator, core.RoleViewer}}
	for trouble, want := range map[core.Trouble]string{core.TroubleLogin: "Fix", core.TroubleNoAnswer: "Fix", core.TroubleRefused: "Fix", core.TroubleKeyWaits: "Compare", core.TroubleKeyChanged: "Compare", core.TroubleNotSetUp: "Finish",
		core.TroubleNeverScanned: "Scan", core.TroubleOutdated: "Scan", core.TroubleTimeout: "Scan"} {
		m := core.HomeMachine{MachineState: core.MachineState{Machine: core.MachineRef{ID: machineOf("web-01")}, Trouble: trouble}}
		to, do := wayOut(m)
		if do != want || !s.mayOpen(admin, to) || troubleWords(trouble) == "" {
			t.Errorf("%s: %q leads to %s, want %q", trouble, do, to, want)
		}
	}
}

// Nobody reads "0 CVEs apply here" when nobody has looked.
func TestWhatWaitsAndApplies(t *testing.T) {
	for _, c := range []struct {
		n          core.AnswerCounts
		head, text string
	}{
		{core.AnswerCounts{NotChecked: 149, OnlyIf: 45}, "194 CVEs wait for an update", "149 not checked"},
		{core.AnswerCounts{NotChecked: 3}, "3 CVEs wait for an update", "Not checked whether they apply here"},
		{core.AnswerCounts{Yes: 2, NotChecked: 151, NotInUse: 41}, "2 CVEs apply here", "of 194 that wait, 151 not checked"},
		{core.AnswerCounts{NotInUse: 4}, "0 CVEs apply here", "of 4 that wait"},
	} {
		p := &homePage{Calm: true, Scan: &homeScan{}, Home: core.Home{Waiting: c.n}}
		p.lead(demo.Now)
		if p.Lead.Head != c.head || p.Lead.Text != c.text {
			t.Errorf("%+v: %q, %q", c.n, p.Lead.Head, p.Lead.Text)
		}
	}
}

// After the first steps nobody may believe that everything that applies is closed. The kernel has
// an update for most of its flaws and none for others: what stays open stands behind what ends,
// and so does what nobody has checked. The dashboard and the page have the same numbers.
func TestNoStepClosesMoreThanItDoes(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One}, "j.hale")
	l := v.list(core.VulnFilter{})
	i := slices.IndexFunc(l.Items, func(x core.Vulnerability) bool { return x.Key == kernelKey })
	if i < 0 || l.Items[i].Applied() != 25 || l.Items[i].Left.Yes != 2 || l.Items[i].Closes() != 23 || l.Items[i].Left.Total() != 97 {
		t.Fatalf("the sample is another one: %+v", l.Items[i])
	}
	v.get("/").has(t, 200, "One step closes 23 CVEs that apply here, 2 more wait for an update, 569 not checked")
	v.get(vulnHref(kernelKey)).has(t, 200, "Closes 1,081 CVEs, 23 of the 25 that apply. 569 not checked", "97 CVEs wait for the next update from Debian")
	for _, x := range []struct {
		steps, closed, unread, left, unknown int
		want                                 string
	}{
		{3, 72, 0, 35, 440, "Three steps close 72 CVEs that apply here, 35 more wait for an update, 440 not checked"},
		{3, 72, 0, 0, 0, "Three steps close 72 CVEs that apply here"},
		{1, 1, 0, 1, 0, "One step closes 1 CVE that applies here, 1 more waits for an update"},
		{2, 0, 0, 2, 7, "2 CVEs that apply here wait for an update, 7 not checked"},
		{5, 2, 2, 0, 9, "Five steps close 2 CVEs that apply here, 2 of them not reviewed, 9 not checked"},
		{5, 1, 1, 0, 5, "Five steps close 1 CVE that applies here, not reviewed, 5 not checked"},
		{2, 0, 0, 0, 7, ""}, // nobody reads "0 apply" when nobody has looked
	} {
		if got := leadWords(x.steps, x.closed, x.unread, x.left, x.unknown); got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
}

// An ordinary account does not see which program has a port. The card "Runs now" then says what
// follows from the port and that the rest is not known, and never that nothing listens.
func TestRunsNow(t *testing.T) {
	all := []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 22}, {Proto: "tcp", Address: "::", Port: 22}}
	prog := func(name, pack, account string, hidden bool, ports ...model.OpenPort) model.RunningProgram {
		return model.RunningProgram{Name: name, Package: pack, Account: account, Processes: 1, PortsHidden: hidden, Ports: ports}
	}
	got := homeRunsOf(core.Machine{}, &model.Inventory{Ports: all, Programs: []model.RunningProgram{
		prog("dbus-daemon", "dbus-daemon", "messagebus", true), prog("sshd", "openssh-server", "provaset", false), prog("sshd", "openssh-server", "root", true), {Name: "apt.systemd.daily", Package: "apt"},
	}})
	if len(got) != 2 || got[0].Name != "sshd" || got[0].Ports != "22" || got[0].Reach != "The whole network" || got[1].Name != "dbus-daemon" || !got[1].Hidden || got[1].Ports != "" {
		t.Errorf("an ordinary account: %+v", got)
	}
	// Somebody who sees everything knows that a program has no port.
	got = homeRunsOf(core.Machine{}, &model.Inventory{Complete: true, Programs: []model.RunningProgram{prog("cron", "cron", "root", false), prog("sshd", "openssh-server", "root", false, all...)}})
	if len(got) != 2 || got[0].Name != "sshd" || got[1].Name != "cron" || got[1].Hidden {
		t.Errorf("the user root: %+v", got)
	}
}
