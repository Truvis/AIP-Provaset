package web

import (
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

var (
	listRow = regexp.MustCompile(`(?s)<tr><td class="pick">.*?</tr>`)
)

// allMachines are the rows of every page of the list.
func (v *visitor) allMachines(q core.MachineQuery) []core.MachineRow {
	v.t.Helper()
	var out []core.MachineRow
	for page := 1; ; page++ {
		list, err := v.s.opts.Services.Vulnerabilities.Machines(v.t.Context(), v.who, q, page)
		if err != nil {
			v.t.Fatal(err)
		}
		if out = append(out, list.Items...); len(out) >= list.Total || len(list.Items) == 0 {
			if len(out) != list.Total {
				v.t.Errorf("%d rows of %d", len(out), list.Total)
			}
			return out
		}
	}
}

// The list: five numbers that are counted, whoever was not scanned in front, a filter with the
// system and the owner, and a list that is cut names its total.
func TestMachineList(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	all := v.allMachines(core.MachineQuery{})
	stands, worst := map[core.MachineStanding]int{}, map[model.Level]int{}
	seen := map[string]bool{}
	for i, m := range all {
		stands[m.Standing]++
		if seen[m.ID] {
			t.Errorf("%s stands there twice", m.Name)
		}
		if seen[m.ID] = true; i > 0 && m.Standing == core.StandingNotScanned && all[i-1].Standing != core.StandingNotScanned {
			t.Errorf("%s was not scanned and stands below %s", m.Name, all[i-1].Name)
		}
	}
	if len(all) != 500 || stands[core.StandingNotScanned] == 0 {
		t.Fatalf("%d machines: %v", len(all), stands)
	}
	page := v.get("/machines").has(t, 200, "500 machines, ", num(stands[core.StandingNotScanned])+" not scanned", "1 to 25 of 500", "Add a machine", "New scan", "System", "Owner")
	v.checkPage(page)
	if n := len(listRow.FindAllString(page.Body, -1)); n != core.MachinePageSize {
		t.Errorf("%d rows", n)
	}
	// Each chip has the number of the list below it.
	for _, l := range rated {
		list := v.allMachines(core.MachineQuery{Severities: []model.Level{l}})
		worst[l] = len(list)
		for _, m := range list {
			if m.Severities.Get(l) == 0 {
				t.Errorf("%s has nothing that is %s", m.Name, l)
			}
		}
		v.get("/machines?sev="+string(l)).has(t, 200, sevWord(l)+" "+num(len(list)))
	}
	if worst[model.LevelHigh] == 0 {
		t.Errorf("the sample shows nothing: %v", worst)
	}
	v.get("/machines?st=not_scanned").has(t, 200, "1 to 25 of "+num(stands[core.StandingNotScanned])).hasNot(t, "Today, 05:12")
	v.get("/machines?page=20").has(t, 200, "476 to 500 of 500")
	v.get("/machines?page=99").has(t, 200, "476 to 500 of 500")
	web := v.allMachines(core.MachineQuery{Owners: []string{"Web"}})
	v.get("/machines?who==Web").has(t, 200, fmt.Sprintf("1 to 25 of %d", len(web)))
	nobody := v.allMachines(core.MachineQuery{Owners: []string{""}})
	v.get("/machines?who=none").has(t, 200, "Nobody")
	if n := len(listRow.FindAllString(v.get("/machines?who=none").Body, -1)); n != len(nobody) || n == 0 {
		t.Errorf("%d rows for %d machines of nobody", n, len(nobody))
	}
	v.get("/machines?sys==Debian+12&who==Web").has(t, 200, "Debian 12").hasNot(t, "Ubuntu 22.04 High")
	v.get("/machines?q=nothing-has-this-name").has(t, 200, "Nothing matches", "500 machines")
	for _, wrong := range []string{"?sev=hihg", "?st=clean", "?who=Web", "?sys=Debian", "?nonsense=1", "?tga=web"} {
		v.get("/machines"+wrong).has(t, 400)
	}
	// What a link of before asks for is still said, and can be taken away.
	v.get("/machines?tag=web&group=owner&sort=name").has(t, 200, "Tag: web")
	v.as("l.costa")
	v.get("/machines").has(t, 200, "500 machines").hasNot(t, "Add a machine", "Select ", "New scan")
}

// The line below the title: its parts add up to all machines, and "today" is today.
func TestMachinesSaid(t *testing.T) {
	type whole = map[core.MachineStanding]int
	for want, list := range map[string]core.MachinePage{
		"303 machines, 3 scanned today, 300 scanned in the last 8 days":        {All: 303, Today: 3, Whole: whole{core.StandingRead: 303}},
		"9 machines, 2 scanned today, 4 not scanned, 1 not compared, 2 paused": {All: 9, Today: 2, Whole: whole{core.StandingRead: 2, core.StandingNotScanned: 4, core.StandingNotCompared: 1, core.StandingPaused: 2}},
		"One machine, scanned today":                                           {All: 1, Today: 1, Whole: whole{core.StandingRead: 1}},
		"One machine, not scanned":                                             {All: 1, Whole: whole{core.StandingNotScanned: 1}},
		"One machine, paused":                                                  {All: 1, Whole: whole{core.StandingPaused: 1}},
		"One machine, not compared":                                            {All: 1, Whole: whole{core.StandingNotCompared: 1}},
		"One machine, scanned in the last 8 days":                              {All: 1, Whole: whole{core.StandingRead: 1}},
	} {
		if got := machinesSaid(list); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Long names of systems become the short ones of everybody, and a name that nobody knows stays.
func TestShortOS(t *testing.T) {
	for long, want := range map[string]string{"Debian GNU/Linux 12 (bookworm)": "Debian 12", "Ubuntu 24.04.1 LTS": "Ubuntu 24.04.1", "Alpine Linux v3.19": "Alpine 3.19", "Red Hat Enterprise Linux 9.4 (Plow)": "RHEL 9.4", "Rocky Linux 9.4 (Blue Onyx)": "Rocky Linux 9.4", "Debian 12": "Debian 12", "FortiOS 7.4": "FortiOS 7.4", "": ""} {
		if got := shortOS(long); got != want {
			t.Errorf("%q becomes %q, want %q", long, got, want)
		}
	}
}

// The numbers of a machine are the same in the list, in its head, in its first tab and on the
// page of the vulnerabilities, and the dashboard names the same machines as not scanned.
func TestNumbersOfAMachineAgree(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	ctx := t.Context()
	all := v.allMachines(core.MachineQuery{})
	home, err := v.s.opts.Services.Vulnerabilities.Home(ctx, v.who)
	if err != nil {
		t.Fatal(err)
	}
	notRead := 0
	for _, m := range all {
		if m.Standing == core.StandingNotScanned || m.Standing == core.StandingNotCompared {
			notRead++
		}
		list := v.list(core.VulnFilter{Machine: m.ID})
		if list.WaitsOnly {
			if m.Severities.Total() != 0 || m.Waiting != list.Total {
				t.Errorf("%s: %d wait, and the list of machines has %+v", m.Name, list.Total, m.MachineVulns)
			}
		} else if list.Severities != m.Severities {
			t.Errorf("%s: the list of machines has %v, its own %v", m.Name, m.Severities, list.Severities)
		}
		if m.LastGoodScanAt.IsZero() {
			continue
		}
		a := v.get(machineHref(m.ID))
		tab := regexp.MustCompile(`aria-current="true">Vulnerabilities <span class="c">([\d,]+)</span>`).FindStringSubmatch(a.Body)
		if want := num(m.Severities.Total() + m.Waiting); tab == nil || tab[1] != want {
			t.Errorf("%s: its tab has %v, want %s", m.Name, tab, want)
		}
		for _, l := range rated {
			if n := num(m.Severities.Get(l)); m.Severities.Total() > 0 { // the chip, and the head
				a.has(t, 200, sevWord(l)+" "+n, n+sevWord(l))
			}
		}
	}
	if home.MissingTotal != notRead {
		t.Errorf("the dashboard has %d machines that were not read, the list %d", home.MissingTotal, notRead)
	}
}

// Nobody reads "nothing to fix" about a machine that nobody has looked into, that is paused or
// that could not be compared.
func TestNoMachineIsCleanBySilence(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const clean = "Nothing to fix"
	never := machineHref(machineOf("kiosk-lobby-01"))
	for _, tab := range []string{"", tabSoftware, tabServices} {
		a := v.get(never+tab).has(t, 200, "Never scanned", "Not scanned", "It is not set up yet", "Go on adding it", "Nothing read yet")
		if a.hasNot(t, clean, "Scan now", "None"); strings.Contains(a.Body, `<div class="mid"`) {
			t.Error("a machine that was never read has numbers")
		}
		v.checkPage(a)
	}
	v.get(never+tabHistory).has(t, 200, "Added by")
	changed := machineHref(machineOf("legacy-billing-02"))
	v.get(changed).has(t, 200, "Last scanned on 16 December", "Not scanned", "It shows another host key than the one you confirmed", "What stands here is from 16 December.", "sudo is out of date").hasNot(t, clean, "Scan now")
	if a := v.get("/machines/new?machine=" + machineOf("legacy-billing-02") + "&step=identity"); a.Status != 303 || a.Header.Get("Location") != "/settings/logins/host-keys/"+machineOf("legacy-billing-02") {
		t.Errorf("a changed key: %d to %s", a.Status, a.Header.Get("Location"))
	}
	v.get(machineHref(machineOf("print-gw-02"))).has(t, 200, "The login was refused", "Fix the login", "Not scanned").hasNot(t, clean)

	// A machine where nothing is open says so only as long as its scans go on.
	all := v.allMachines(core.MachineQuery{Standings: []core.MachineStanding{core.StandingRead}})
	i := slices.IndexFunc(all, func(m core.MachineRow) bool { return m.Severities.Total()+m.Waiting == 0 && m.Kind == core.AccessSSH })
	if i < 0 {
		t.Fatal("the sample has no machine without a vulnerability")
	}
	calm := machineHref(all[i].ID)
	v.get(calm).has(t, 200, clean, "Scanned today")
	paused := fieldsOn(v.get(calm+"/edit"), calm)
	delete(paused, "enabled")
	v.post(calm, paused).has(t, 200, "Saved", "Paused", "Nobody scans it: it is paused", "Last scanned today", "Nothing was open at the last good scan").hasNot(t, clean, "Scan now")
	v.get("/machines").has(t, 200, "1 paused")
	v.get("/machines?st=paused").has(t, 200, all[i].Name, "Paused 1")
}

// A system for which the content knows nothing is as bad as a scan that failed.
func TestMachineThatCannotBeCompared(t *testing.T) {
	m := core.Machine{ID: machineOf("web-01"), Name: "web-01", Kind: core.AccessSSH, OS: "Plan 9", Enabled: true, HostKey: core.HostKeyApproved, LastGoodScanAt: demo.Now.Add(-time.Hour), VersionState: core.VersionNone, Access: core.AccessState{Level: core.AccessFull}}
	if !m.VersionState.Blind() {
		t.Fatal("this state compares something")
	}
	line := core.LineOf(m)
	top := &machineTop{ID: m.ID, Name: m.Name, Href: machineHref(m.ID), machine: m}
	top.facts(demo.Now, line)
	top.trouble(demo.Now, line, true)
	if top.Pill != "Not compared" || top.Mid != nil || len(top.Notes) == 0 {
		t.Errorf("the head: %q, numbers %v, notes %q", top.Pill, top.Mid, top.Notes)
	}
	if e := top.nothing(0); e.Head != "Nothing could be compared" || e.Icon == "check" {
		t.Errorf("without a vulnerability: %+v", e)
	}
	if x := newMachineLine(demo.Now, core.MachineRow{Machine: m, Standing: line.Standing()}, true); x.HasNumbers || x.Pill != "Not compared" {
		t.Errorf("in the list: %+v", x)
	}
	// What single detections found has numbers, and the row says all the same that nobody knows the rest.
	found := core.MachineRow{Machine: m, MachineVulns: core.MachineVulns{Severities: core.SeverityCounts{High: 1}}, Standing: line.Standing()}
	if x := newMachineLine(demo.Now, found, true); !x.HasNumbers || !x.Old || x.Pill != "Not compared" || x.Why != core.VersionStateLabel(m.VersionState) {
		t.Errorf("in the list with a number: %+v", x)
	}
}

// The tabs: what is installed with what runs, and what runs with its port, its account and who
// reaches it.
func TestSoftwareAndServices(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	web := machineHref(machineOf("web-01"))
	have, err := v.s.opts.Services.InUse.Contents(t.Context(), v.who, machineOf("web-01"))
	if err != nil || have.Inventory == nil {
		t.Fatal(have, err)
	}
	a := v.get(web+"/software").has(t, 200, "openssh-server", "Part of openssh", "1:8.9p1-3ubuntu0.7", "Runs now", "Not seen", "1 of 2 CVEs", "None")
	v.checkPage(a)
	if n := strings.Count(a.Body, `<b class="nm">`); n != len(have.Inventory.Packages) {
		t.Errorf("%d rows for %d packages", n, len(have.Inventory.Packages))
	}
	v.get(web+"/software?is=used").has(t, 200, "libc6", "openssh-server").hasNot(t, "nginx-common")
	v.get(web+"/software?is=open").has(t, 200, "openssh-client").hasNot(t, "libc6")
	v.get(web+"/software?q=nginx").has(t, 200, "nginx-core").hasNot(t, "libc6")
	v.get(web+"/software?q=zzz").has(t, 200, "Nothing matches")
	// The search leads to the line of a program.
	if m := regexp.MustCompile(`href="(/machines/\w{26}/software\?[^"]+)"`).FindStringSubmatch(v.get("/search?q=openssh").Body); m == nil {
		t.Error("the search does not lead to the software of a machine")
	} else {
		v.get(html.UnescapeString(m[1])).has(t, 200, "openssh").hasNot(t, "Nothing matches")
	}
	v.get(web+"/software?is=perhaps").has(t, 400)
	v.get(web+"/software?pkg=x").has(t, 400)
	v.checkPage(v.get(web+"/services").has(t, 200, "22tcp", "sshd", "openssh-server", "1:8.9p1-3ubuntu0.7", "Everybody in the internet", "root"))
	v.get(machineHref(machineOf("print-gw-01"))+"/services").has(t, 200, "The whole network", "Without a port", "cups-browsed")
	v.get(web+"/services?q=zzz").has(t, 200, "Nothing matches")
	v.get(web+"/services?reach=somebody").has(t, 400)
}

// What a program says about itself, and who reaches a port.
func TestRowsOfServices(t *testing.T) {
	inv := &model.Inventory{Complete: true, Kernel: &model.KernelPartsFact{Release: "6.1.0-28-amd64"}, Programs: []model.RunningProgram{
		{Name: "postgres", Package: "postgresql-15", Version: "15.9-0+deb12u1", Account: "postgres", Unit: "postgresql@15-main.service", Processes: 6, Ports: []model.OpenPort{{Proto: "tcp", Port: 5432, Address: "127.0.0.1"}, {Proto: "tcp", Port: 5432, Address: "::1"}}},
		{Name: "nginx", Package: "nginx-core", Version: "1.22.1-9", Account: "www-data", Unit: "nginx.service", Processes: 3, Old: true, Ports: []model.OpenPort{{Proto: "tcp", Port: 443, Address: "0.0.0.0"}, {Proto: "tcp", Port: 80, Address: "0.0.0.0"}}},
		{Name: "agent", Place: "/opt/agent/bin/agent", Account: "root", Processes: 1, Ports: []model.OpenPort{{Proto: "udp", Port: 4789, Address: "10.0.0.4"}}},
		{Name: "certbot", Package: "certbot", Version: "2.1.0-4", Starts: model.HowScheduled},
	}, Ports: []model.OpenPort{{Proto: "tcp", Port: 9100, Address: "0.0.0.0"}}}
	var got []string
	for _, x := range portRows(inv, false) {
		got = append(got, x.Port+" "+x.Name+" "+x.Reach)
	}
	want := []string{"80 nginx The whole network", "443 nginx The whole network", "9100 Not known The whole network", "4789 agent Who reaches 10.0.0.4", "5432 postgres Only this machine"}
	if !slices.Equal(got, want) {
		t.Errorf("the ports: %q", got)
	}
	if x := portRows(inv, true)[0]; x.Reach != "Everybody in the internet" {
		t.Errorf("on the internet: %+v", x)
	}
	var page machineServicesPage
	if page.restart(inv, false); page.Restart == nil || page.Restart.Lead != "Restart nginx" || page.Command == nil {
		t.Fatalf("after an update: %+v", page)
	}
	page = machineServicesPage{}
	if page.restart(inv, true); page.Restart == nil || page.Restart.Lead != "Restart the machine" {
		t.Errorf("after an update of the kernel: %+v", page.Restart)
	}
	others := withoutPort(inv)
	if len(others) != 2 || others[0].Name != "Linux kernel" || others[1].Waits != "Started by a timer" {
		t.Errorf("without a port: %+v", others)
	}
	// A unit with a name that is more than a name does not get into a command.
	inv.Programs[1].Unit = "x;reboot.service"
	page = machineServicesPage{}
	if page.restart(inv, false); page.Command != nil {
		t.Errorf("the command has %+v", page.Command)
	}
}

// The history: one time line with every scan once, what it found and closed, and what people
// did to this machine alone. The list says how many scans there are.
func TestMachineHistory(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	id := machineOf("web-01")
	total, err := v.s.opts.Services.Scans.Count(t.Context(), v.who, core.ScanFilter{MachineID: id, Kind: core.KindScan})
	if err != nil || total <= historyScans {
		t.Fatalf("%d scans, %v", total, err)
	}
	a := v.get(machineHref(id)+"/history").has(t, 200, fmt.Sprintf("%d of %d scans", historyScans, total), "No change", "New: OpenSSH is out of date", "Not scanned The scan was stopped", "Nightly scan")
	n := 0
	older := regexp.MustCompile(`rel="next" href="([^"]+)"`)
	scans := regexp.MustCompile(`<b>(Scanned|Not scanned|First scan)</b>`)
	for range 5 {
		v.checkPage(a)
		n += len(scans.FindAllString(a.Body, -1))
		m := older.FindStringSubmatch(a.Body)
		if m == nil {
			break
		}
		a = v.get(html.UnescapeString(m[1])).has(t, 200, "Newest")
	}
	if a.has(t, 200, "First scan", "Added by"); n != total {
		t.Errorf("%d scans stand in the history, %d were made", n, total)
	}
}

// A line about a scan says what it closed and found, also when it is more than one page holds,
// and never that nothing was found when it did not look.
func TestLineOfAScan(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
	at := demo.Now.Add(-time.Hour)
	scan := core.MachineScan{Target: core.ScanTarget{State: core.TargetCompleted, FinishedAt: at}}
	var many []core.ThingChange
	for i := range 20 {
		many = append(many, core.ThingChange{Step: core.ThingFixed, Key: fmt.Sprint("deb/p", i), Name: fmt.Sprint("p", i, " is out of date"), CVEs: 1})
	}
	many = append(many, core.ThingChange{Step: core.ThingNew, Key: "deb/x", Name: "x is out of date", CVEs: 3}, core.ThingChange{Step: core.ThingNew, Key: "deb/y", Name: "y is out of date", CVEs: 1, Waits: true})
	lost := scan
	lost.Target.Lost = []string{"instances.sshd"}
	failed := core.MachineScan{Target: core.ScanTarget{State: core.TargetFailed, ErrorKind: core.ErrorLogin, FinishedAt: at}}
	for name, tc := range map[string]struct {
		scan   core.MachineScan
		things []core.ThingChange
		seen   core.ContentsChanges
		first  bool
		want   []string
	}{
		"nothing":            {scan: scan, want: []string{"Scanned/No change"}},
		"the first":          {scan: scan, first: true, want: []string{"First scan/"}},
		"failed":             {scan: failed, things: many, want: []string{"Not scanned/" + core.ErrorKindLabel(core.ErrorLogin)}},
		"read less":          {scan: lost, want: []string{"Scanned/", "Cannot be read any more: " + sourceName("instances.sshd") + "/"}},
		"a program changed":  {scan: scan, seen: core.ContentsChanges{N: 1, Changes: []core.ContentsChange{{Kind: core.ContentsPackage, Step: core.ContentsVersion, Name: "curl", From: "7.88.1-10", To: "7.88.1-10+deb12u8"}}}, want: []string{"Scanned/", "curl updated/7.88.1-10 to 7.88.1-10+deb12u8"}},
		"more than it holds": {scan: scan, seen: core.ContentsChanges{N: 40, Changes: []core.ContentsChange{{Kind: core.ContentsPackage, Step: core.ContentsWent, Name: "curl", From: "7.88.1-10"}}}, want: []string{"Scanned/", "curl removed/7.88.1-10", "39 more changes in this scan/"}},
	} {
		var got []string
		for _, x := range v.s.historyOfScan(r, tc.scan, tc.things, tc.seen, tc.first) {
			got = append(got, x.Text+"/"+x.Sub)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	lines := v.s.historyOfScan(r, scan, many, core.ContentsChanges{}, false)
	if last := lines[len(lines)-1]; lines[0].Sub != "2 new, 20 fixed" || len(lines) != historyThings+2 || len(last.Rest) != 22-historyThings || last.Text != "14 more vulnerabilities" {
		t.Errorf("many changes: %q, %d lines, %+v", lines[0].Sub, len(lines), lines[len(lines)-1])
	}
}

// Hostile names stand on every page of the area as text, and the pages keep their form.
func TestHostileMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Hostile: true}, "m.okafor")
	for _, m := range v.allMachines(core.MachineQuery{})[:12] {
		for _, tab := range []string{"", tabSoftware, tabServices, tabHistory, "/edit", "/remove"} {
			a := v.get(machineHref(m.ID) + tab)
			hidden := tab != "/edit" && (strings.Contains(a.Body, "\u202e") || strings.Contains(a.Body, "\x1b")) // a form keeps what is stored
			if a.Status != 200 || strings.Contains(a.Body, "<script>alert(1)") || hidden {
				t.Errorf("%s%s: %d", m.ID, tab, a.Status)
			}
			v.checkPage(a)
		}
	}
}

// What is open on a machine stands below what runs: with what was read, how many CVEs need
// it, and what shuts it. What nobody could read is not called shut.
func TestWhatIsOpenHere(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One}, "j.hale")
	a := v.get(machineHref(machineOf("log-01"))+"/services").has(t, 200, "What is open here 2", "Accounts may make a network of their own", "kernel.unprivileged_userns_clone 1", "kernel.unprivileged_userns_clone=0 shuts it", "25 CVEs", "3 accounts", "Not open, or not read 1", "kernel.unprivileged_bpf_disabled 2")
	v.checkPage(a)
	a.hasNot(t, "Nobody has read this flaw yet", "Somebody opens a strange file", "Runs now")
	open, rest := openHere([]model.ConditionRead{
		{ID: "a", Shape: "kernel-setting", Asks: "A is on", Read: "`a 1`", State: model.ConditionThere, ShutBy: "a=0", Flaws: 9}, // nobody has proven the step
		{ID: "b", Shape: "kernel-module", Asks: "B can be loaded", Read: "every account can have b loaded", State: model.ConditionThere, ShutBy: "`install b /bin/false` in /etc/modprobe.d", Proven: true, Flaws: 2},
		{ID: "c", Shape: "server-setting", Asks: "C is on", Read: "`C no`", State: model.ConditionNotThere, Proven: true, Flaws: 3},
		{ID: "d", Shape: "accounts", Asks: "D", Read: "This account may not read it.", State: model.ConditionNotRead, Flaws: 1},
		{ID: "e", Shape: model.ShapeInUse, Asks: "It is used here", Read: "Runs now: e", State: model.ConditionThere, Flaws: 50},
		{ID: "f", Shape: model.ShapePerson, Asks: "Somebody does", State: model.ConditionPerson, Flaws: 50},
	})
	if len(open) != 2 || open[0].Needs != "B can be loaded" || open[0].Shut == nil || *open[0].Shut != (ShutStep{Code: "install b /bin/false", Rest: " in /etc/modprobe.d", N: 2}) || open[1].Shut != nil || !open[1].Code {
		t.Errorf("open: %+v", open)
	}
	if len(rest) != 2 || rest[0].Said != "Not read" || rest[1].Said != "Not open" {
		t.Errorf("the rest: %+v", rest)
	}
	// The history says it when somebody changes one.
	lines := changesOf(demo.Now, core.ContentsChanges{N: 1, Changes: []core.ContentsChange{{Kind: core.ContentsSetting, Step: core.ContentsVersion, Name: "Accounts may load BPF programs", From: "kernel.unprivileged_bpf_disabled 2", To: "kernel.unprivileged_bpf_disabled 0"}}})
	if len(lines) != 1 || lines[0].Text != "Changed: Accounts may load BPF programs" || lines[0].Sub != "kernel.unprivileged_bpf_disabled 2 to kernel.unprivileged_bpf_disabled 0" {
		t.Errorf("the history: %+v", lines)
	}
}
