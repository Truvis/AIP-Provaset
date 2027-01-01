package web

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// The pages about machines, their access, host keys, SSH keys, discovery,
// scans and schedules.

func machineOf(name string) string { return demo.ID("machine", name) }

var accessArea = regexp.MustCompile(`^/(machines|access|host-keys|credentials|discovery|scans|schedules|logs)\b`)

// accessPages are pages with states that a walk along the links does not
// reach.
func accessPages() []string {
	long, waits := machineOf(demo.LongName), machineOf("kiosk-lobby-01")
	return []string{
		"/machines", "/machines?group=owner", "/machines?group=tag", "/machines?group=unit", "/machines?group=owner&open=g.Web", "/machines?group=os&sort=name", "/machines?group=owner&q=web", "/machines?unsupported=true", "/machines?group=unit&unit=", "/machines?q=web&access=full", "/machines?sort=access", "/machines?q=nothing-has-this-name", "/machines?tag=payments&owner=Web",
		"/machines?columns=address&columns=key&columns=importance&columns=internet&columns=added&columns=next&columns=tag",
		machineHref(long) + "/findings", machineHref(long) + "/activity?kind=access",
		"/machines/new", "/machines/new?like=" + long, "/machines/new?machine=" + long + "&step=key", "/machines/new?machine=" + long + "&step=identity", "/machines/new?machine=" + long + "&step=access", "/machines/new?machine=" + long + "&step=scan", "/machines/new?machine=" + long,
		"/machines/new?machine=" + waits, "/machines/import", "/machines/selection", "/machines/save-filter?tag=web",
		"/access", "/host-keys", "/credentials", "/discovery", "/scans", "/scans?state=completed", "/scans?trigger=api", "/scans?q=web", "/scans?q=nothing-has-this-name", "/scans/new", "/scans/new?tag=web", "/stop", "/schedules", "/schedules/new", "/schedules/new?tag=web",
	}
}

// TestAccessPages walks through every page of the area from the lists, in
// every estate: each link leads somewhere, and each page keeps the rules.
func TestAccessPages(t *testing.T) {
	for _, tc := range []struct {
		opts  demo.Options
		names []string
		most  int
	}{
		{demo.Options{Size: demo.Empty}, []string{"m.okafor"}, 60},
		{demo.Options{Size: demo.Small}, []string{"m.okafor", "l.costa"}, 120},
		{demo.Options{Size: demo.Usual}, []string{"m.okafor", "j.hale", "l.costa"}, 260},
		{demo.Options{Size: demo.Usual, AllRead: true, Stale: true}, []string{"j.hale"}, 60},
		{demo.Options{Size: demo.Large}, []string{"j.hale"}, 120},
		{demo.Options{Size: demo.Usual, Hostile: true}, []string{"m.okafor"}, 260},
	} {
		t.Run(fmt.Sprintf("%s hostile=%v allread=%v", tc.opts.Size, tc.opts.Hostile, tc.opts.AllRead), func(t *testing.T) {
			v := visit(t, tc.opts, tc.names[0])
			for _, name := range tc.names {
				v.as(name)
				operator := name != "l.costa"
				todo, seen, from := accessPages(), map[string]bool{}, map[string]string{}
				for len(todo) > 0 && len(seen) < tc.most {
					path := todo[0]
					todo = todo[1:]
					if seen[path] {
						continue
					}
					seen[path] = true
					a := v.get(path)
					switch {
					case a.Status == 200:
					case a.Status == 303:
						todo = append(todo, a.Header.Get("Location"))
						continue
					case a.Status == 403 && !operator && from[path] == "": // a link to a page that the person may not open is a mistake
						continue
					case a.Status == 404 && tc.opts.Size != demo.Usual && strings.Contains(path, machineOf(demo.LongName)), a.Status == 404 && strings.Contains(path, machineOf("kiosk-lobby-01")):
						continue // not in this estate
					default:
						t.Errorf("%s as %s, from %q: status %d\n%.300s", path, name, from[path], a.Status, a.text())
						continue
					}
					if kind := a.Header.Get("Content-Type"); !strings.HasPrefix(kind, "text/html") {
						continue
					}
					v.checkPage(a)
					if tc.opts.Hostile && strings.Contains(a.Body, "<script>alert(1)") {
						t.Errorf("%s has a hostile text that is no text", path)
					}
					for _, m := range regexp.MustCompile(`<a\b[^>]*href="([^"#]+)`).FindAllStringSubmatch(a.Body, -1) {
						to := strings.ReplaceAll(m[1], "&amp;", "&")
						if accessArea.MatchString(to) && !seen[to] && !strings.Contains(to, "/export") {
							todo = append(todo, to)
							from[to] = path
						}
					}
				}
				if len(seen) < 25 {
					t.Errorf("only %d pages were opened as %s", len(seen), name)
				}
			}
		})
	}
}

// TestAddMachine goes the whole way of "Add a machine" and leaves it in the
// middle once.
func TestAddMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	form := url.Values{"how": {"ssh"}, "addr": {"10.20.1.15"}, "port": {"22"}, "user": {"provaset"}, "mname": {"web-05"}, "mowner": {"Web"}, "mtags": {"web, frankfurt"}, "importance": {"high"}, "internet": {"yes"}}
	key := v.post("/machines", form).has(t, 200, "Add web-05", "step 2 of 5", "used by", "sudo useradd ", "--shell /bin/sh", "restrict ssh-ed25519", "authorized_keys", "Become root")
	id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(key.Path)[1]
	// Somebody goes away and comes back over the list.
	v.get("/machines?q=web-05").has(t, 200, "Key to be installed")
	v.get(machineHref(id)).has(t, 200, "web-05", "10.20.1.15")
	step := v.get("/machines/new?machine="+id).has(t, 200, "step 2 of 5")

	seen := v.post("/machines/"+id+"/host-key/fetch", url.Values{"from": {"new"}, "key": {step.value(t, "key")}}).has(t, 200, "step 3 of 5", "ssh-keygen -l", "Shown to Provaset")
	compare := seen.href(t, "/host-keys/")
	shown := seen.value(t, "fingerprint")
	v.post(compare, url.Values{"from": {"new"}, "line": {""}}).has(t, 400, "Nothing was compared.", "Paste the line that the machine printed.")
	v.post(compare, url.Values{"from": {"new"}, "line": {"256 SHA256:" + strings.Repeat("A", 43) + " x"}}).has(t, 200, "These are two different keys", "Refuse this key")
	// An approval of another key than the one that was shown is refused.
	approve := strings.TrimSuffix(compare, "/compare") + "/approve"
	if a := v.post(approve, url.Values{"from": {"new"}, "fingerprint": {"SHA256:" + strings.Repeat("B", 43)}, "by": {"hand"}}); a.Status < 400 {
		t.Errorf("a key that nobody saw was approved: %d", a.Status)
	}
	v.post(compare, url.Values{"from": {"new"}, "line": {"256 " + shown + " root@web-05 (ED25519)"}}).has(t, 200, "Both are the same", "Approve this host key")
	v.post(approve, url.Values{"from": {"new"}, "fingerprint": {shown}}).has(t, 200, "step 4 of 5", "Access check", "Reading web-05", "Log in as provaset")
}

// TestAddMachineRefused: everything that is wrong is said at once, nothing is
// lost and nothing is stored.
func TestAddMachineRefused(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const evil = `"><script>alert(1)</script>`
	a := v.post("/machines", url.Values{"how": {"ssh"}, "addr": {"203.0.113.40"}, "port": {"22"}, "user": {"bad user"}, "mname": {strings.Repeat("n", 120)}, "mtags": {strings.Repeat("t", 80)}, "mnote": {evil}}).
		has(t, 400, "The machine was not added.", "the address", "the account", "the name", "the tags", "may only reach 10.0.0.0/8", "A name has at most 100 characters.", "Error: Add a machine")
	if !strings.Contains(a.Body, "&lt;script&gt;alert(1)") || strings.Contains(a.Body, evil) {
		t.Error("the note did not come back as text")
	}
	v.checkPage(a)
	v.post("/machines", url.Values{"how": {"ssh"}, "addr": {""}, "port": {"70000"}}).has(t, 400, "Enter a name or an IP address.", "from 1 to 65535", "2 fields need a look")
	v.post("/machines", url.Values{"how": {"web"}, "url": {"javascript:alert(1)"}}).has(t, 400, "starts with https:// or http://")
	v.post("/machines", url.Values{"how": {"ssh"}, "addr": {"10.20.1.11"}}).has(t, 400, "This address is in the list already, as web-01.")
	v.post("/machines", url.Values{"how": {"telnet"}, "addr": {"10.20.1.15"}}).has(t, 400)
	v.get("/machines").has(t, 200, "41 machines")

	silent := v.post("/machines", url.Values{"how": {"ssh"}, "addr": {demo.Silent}, "mname": {"edge-lb-09"}}).has(t, 200, "step 2 of 5")
	id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(silent.Path)[1]
	v.post("/machines/"+id+"/host-key/fetch", url.Values{"from": {"new"}, "key": {silent.value(t, "key")}}).has(t, 200, "edge-lb-09 did not answer", "Nothing accepted a connection", "It connects from 10.5.0.8 to port 22", "Try again")
	v.get("/machines/new?machine="+strings.Repeat("a", 26)).has(t, 404)
	v.get("/machines/new?machine=../../etc").has(t, 404)
}

func TestImportMachines(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const head = "name,address,port,user,credential,tags,owner,rack,importance,internet\n"
	file := head + "web-05,10.20.1.15,22,provaset,fleet,web,Web,3,high,no\n=cmd|' /C calc'!A0,10.20.1.16,22,provaset,fleet,<img src=x>,,,,\nold,10.20.1.11,22,provaset,flet,,,,,\n,not an address,99999,,,,,,,\n"
	a := v.post("/machines/import", url.Values{"lines": {file}, "dkey": {"none"}}).
		has(t, 200, "4 lines, 2 need a correction", "Nothing is stored yet.", "One column was left out: rack", "web-05", "Add 2 machines, leave 2 lines out", "2 with a problem", "2 are ready", "High importance, inside only", "This address is in the list already, as web-01.")
	v.checkPage(a)
	if strings.Contains(a.Body, "<img src=x>") {
		t.Error("a tag of the file is a tag of the page")
	}
	kept := url.Values{"lines": {file}, "dkey": {"none"}, "expect": {a.value(t, "expect")}, "skip": {"yes"}}
	bad := v.post("/machines/import", url.Values{"lines": {file}, "do": {"problems"}})
	if !strings.HasPrefix(bad.Header.Get("Content-Type"), "text/csv") || !strings.Contains(bad.Body, "10.20.1.11") {
		t.Errorf("the file with the problems: %s %.200s", bad.Header.Get("Content-Type"), bad.Body)
	}
	kept.Set("do", "store")
	v.post("/machines/import", with(kept, "expect", "9")).has(t, 400, "Nothing was stored.")
	v.get("/machines").has(t, 200, "41 machines")
	v.post("/machines/import", kept).has(t, 200, "2 machines were added.", "Host keys")
	v.get("/machines").has(t, 200, "43 machines")
	v.post("/machines/import", url.Values{}).has(t, 400, "Choose a file", "Nothing was stored.")
	v.post("/machines/import", url.Values{"lines": {"hostname;ip\nx;y\n"}}).has(t, 400, "Nothing was stored.")
	if a := v.get("/machines/import/template"); a.Body != "name,address,port,user,credential,tags,owner,importance,internet,system\r\n" {
		t.Errorf("the template is %q", a.Body)
	}
}

// A web server is called what somebody has called it, and its address stands
// beside the name.
func TestNameOfAWebServer(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	made := v.post("/machines", url.Values{"how": {"web"}, "url": {"http://10.30.0.40/"}, "mname": {"Shop"}})
	id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(made.Path)
	if id == nil {
		t.Fatalf("%s: %.300s", made.Path, made.text())
	}
	if a := v.get("/machines/"+id[1]).has(t, 200, "http://10.30.0.40"); !strings.Contains(a.Body, `<h1><span class="host">Shop</span></h1>`) {
		t.Errorf("the page has no title with the name: %.300s", a.text())
	}
}

// TestMachineList: the bar has every machine once, the groups have the numbers
// of the board and of the findings, and the most urgent stands first.
func TestMachineList(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	ctx, who := t.Context(), v.who
	board, err := v.s.opts.Services.Groups.Board(ctx, who, core.BoardQuery{By: core.ByOwner})
	if err != nil {
		t.Fatal(err)
	}
	all := v.get("/machines").has(t, 200, "462 of 500 were checked in the last 8 days, "+num(board.ReadToday)+" of them today. 50 have something exposed, 38 were not checked.", "500 machines the most urgent first", "1 to 25 of 500 machines",
		"Exposed "+num(board.Counts[core.BoardExposed]), "Not checked, 3 exposed before "+num(board.Counts[core.BoardNotChecked]), "Set owner", "Go on with scans")
	inOrder(t, all.text(), "payments-ledger-reconciliation-worker-03", "1 to 25")
	sum := 0
	for _, k := range stateKey(board.Counts, 0) {
		sum += k.N
	}
	if sum != board.Machines {
		t.Errorf("the key has %d of %d machines", sum, board.Machines)
	}
	found, err := v.s.opts.Services.Groups.Findings(ctx, who, core.GroupQuery{By: core.ByOwner, Open: []string{}}, core.Page{})
	if err != nil {
		t.Fatal(err)
	}
	web := found.Items[slices.IndexFunc(found.Items, func(g core.Group) bool { return g.Key == "Web" })]
	numbers := fmt.Sprintf("Web84 machines%dexposed%dused%dlate%dnot checked", web.Exposed, web.Used, web.Late, web.NotChecked)
	groups := v.get("/machines?group=owner").has(t, 200, "8 groups, the most urgent first", numbers, "4 of 34 shown", "All machines of Payments", "Show the 84 machines", "Select the 84 machines of this group")
	if n := strings.Count(groups.Body, `<details class="grp" id="g-`); n != 8 || strings.Count(groups.Body, `" open><summary>`) != openGroups {
		t.Errorf("%d groups", n)
	}
	v.get("/machines?group=owner&open=g.Web").has(t, 200, "25 of 84 shown", "Show the 34 machines")
	// A filter counts what it leaves, and the bar of all machines does not stand
	// above a list by owner.
	some, err := v.s.opts.Services.Machines.Count(ctx, who, core.MachineFilter{Query: "web-0", Owner: "Web"}, core.GroupNothing)
	if err != nil {
		t.Fatal(err)
	}
	v.get("/machines?group=owner&q=web-0&owner=Web").has(t, 200, "1 group", fmt.Sprintf("Web%d machines", some[0].Machines)).hasNot(t, "Exposed, used in attacks")
	// A unit is a tag with a name in front.
	at := machineHref(machineOf("web-01"))
	v.post(at, url.Values{"mname": {"web-01"}, "mtags": {"web, unit:Shop"}, "mowner": {"Web"}, "importance": {"high"}, "internet": {"yes"}, "enabled": {"yes"}}).has(t, 200, "The changes are saved.")
	v.checkPage(v.get(at+"/edit").has(t, 200, "Account", "Port", "Where its ssh server listens"))
	form := url.Values{"mname": {"web-01"}, "mtags": {"web, unit:Shop"}, "mowner": {"Web"}, "enabled": {"yes"}, "muser": {"scan"}, "mport": {"2222"}}
	v.post(at, form).has(t, 200, "The changes are saved.", "The next login is that of scan at port 2222. Until then nobody knows whether it works, so check the access.")
	v.post(at, with(form, "mport", "ssh")).has(t, 400, "The changes were not saved.", "the port")
	nobody := with(form)
	nobody["muser"] = []string{""}
	v.post(at, nobody).has(t, 400, "The changes were not saved.", "the account")
	v.post(at, with(form, "muser", "provaset", "mport", "22")).has(t, 200, "The next login is that of provaset at port 22.")
	v.get("/machines?group=unit").has(t, 200, "2 groups", "Shop1 machine", "No unit499 machines")
	v.get("/machines?group=unit&unit=Shop").has(t, 200, "1 group", "web-01").hasNot(t, "No unit")
	v.get("/machines?unit=").has(t, 200, "Unit: No unit", "499 machines")
	v.post("/machines/selection", url.Values{"group": {"g.Shop"}, "list": {"group=unit"}, "do": {"owner"}}).has(t, 200, "web-01").hasNot(t, "web-02")
	v.as("l.costa")
	v.get("/machines").has(t, 200, "500 machines").hasNot(t, "Add a machine", "Select web-01")
}

// TestMachineParts: each part of a machine has its page, and none of them says
// more than what was read.
func TestMachineParts(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	long := machineHref(machineOf(demo.LongName))
	page := v.get(long).has(t, 200, "Debian 12", "High importance", "Checked today, 05:12 UTC", "are open to attack", "What was read", "exposed, ", "with a flaw that attackers use", "sudo apt-get update && sudo apt-get install --only-upgrade", "Make tasks", "Open findings by update", "of the last ", "for this machine", "Last events", "Checked, no change", "parts read")
	page.has(t, 200, "Listens1 port22 sshd", "Runs1 program that a detection asks forsshd")
	v.checkPage(page)
	v.get(long+"/findings").has(t, 200, "3 open findings in 2 packages", "All commands", "What nobody can say", "Programs built by hand, containers", "Closed here", "Select all 3 of this machine", "Is another flaw on it?")
	v.get(long+"/activity").has(t, 200, "What happened here", "Discussion", "How it came here", "Checked ", " times, no change")
	v.get(long+"/activity?kind=person").has(t, 200, "reported as fixed CVE-2024-6387").hasNot(t, "no change")
	v.get(long+"/activity?kind=nothing").has(t, 400)
	v.get(long+"/scans").has(t, 200, "Scan by scan", "Took", "Nothing is closed", "Check again now", "It takes all machines")
	// A machine that nobody has looked into yet, and one that cannot be read.
	waits := v.get(machineHref(machineOf("kiosk-lobby-01"))).has(t, 200, "Never read", "Never checked", "An empty list says nothing about it.", "What is missing", "It has no SSH key yet")
	waits.hasNot(t, "Nothing open", "parts read")
	if strings.Contains(waits.Body, `<span class="n">0</span>`) {
		t.Error("a machine that was never read has a number of findings")
	}
	v.get(machineHref(machineOf("legacy-billing-02"))).has(t, 200, "Not checked since 16 December 2026", "What stands here is from 16 December 2026.", "2 findings from that scan stay open. A failed scan closes nothing.", "Compare the two keys", "Not checked: the host key is not approved")
	v.get(machineHref(machineOf("legacy-billing-02"))+"/scans").has(t, 200, "Not checked, the host key is not approved")
	v.get(machineHref(machineOf("print-gw-01"))+"/access").has(t, 200, "One part is no longer readable", "could be read until 23 Dec", "It is meant to be closed", "7 of 8 parts were read", "Not read, permission denied")
	v.get(machineHref(machineOf("print-gw-02"))+"/access").has(t, 200, "The key is not accepted", "It has failed since 21 December.", "Use another key", "8 of 8 parts were read, on 20 December 2026", "From the scan of 20 December 2026.")
	v.get(machineHref(machineOf("db-replica-01"))+"/access").has(t, 200, "One part cannot be read", "was never readable for this account")
	v.get(machineHref(machineOf("web-03"))+"/findings").has(t, 200, "Nothing is open on this machine", "A flaw that has no detection is not found.")
	v.post("/machines/"+machineOf("web-03"), url.Values{"mname": {"web-03"}, "importance": {"high"}, "internet": {"yes"}}).has(t, 200, "Its scans are paused.", "Not checked since")
	v.as("l.costa")
	if a := v.get(long).has(t, 200, "Watch", "Last events"); strings.Contains(a.Body, long+"/edit") || strings.Contains(a.Body, "/tasks/new") || strings.Contains(a.Body, "/check\"") {
		t.Error("a viewer is offered what only an operator may do")
	}
	v.get(long+"/activity").has(t, 200, "Discussion").hasNot(t, "Write a comment")
	// Everybody sees who is told about a machine, and can join them.
	quiet := machineHref(machineOf("web-03"))
	v.get(quiet+"/activity").has(t, 200, "Who is told", "Nobody watches this machine", "Watch this machine")
	v.post("/watches", url.Values{"on": {"machine"}, "id": {machineOf("web-03")}, "next": {quiet + "/activity"}, "watch": {"yes"}}).has(t, 200, "Who is told", "L. Costa", "You watch it.")
	v.get(long+"/edit").has(t, 403)
}

// TestMachineWithManyFindings: the page shows the first groups and leads to the
// rest.
func TestMachineWithManyFindings(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large}, "j.hale")
	groups, err := v.s.opts.Services.Findings.ByMachine(t.Context(), v.who, core.FindingFilter{States: listStates()}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		t.Fatal(err)
	}
	most := slices.MaxFunc(groups.Items, func(a, b core.MachineGroup) int { return a.Findings - b.Findings })
	usual := machineGroups
	defer func() { machineGroups = usual }()
	machineGroups = 2
	at := machineHref(most.Machine.ID)
	list := v.get(at+"/findings").has(t, 200, count(most.Findings, "open finding", "open findings"), "in the list of all findings")
	if n := strings.Count(list.Body, `<details class="upd"`); n != machineGroups || strings.Count(list.Body, `name="finding"`) > machineGroups*rowsOfGroup {
		t.Errorf("%d updates and %d findings on one page", n, strings.Count(list.Body, `name="finding"`))
	}
	v.checkPage(list)
	rest := list.href(t, "/findings?group=fix&machine="+most.Machine.ID)
	v.get(rest).has(t, 200, num(most.Findings))
}

func TestChangeAndRemoveMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	at := machineHref(machineOf("web-01"))
	v.post(at, url.Values{"mname": {""}, "mtags": {strings.Repeat("x", 80)}, "mnote": {"kept"}, "enabled": {"yes"}}).has(t, 400, "Error:", "kept")
	v.post(at, url.Values{"mname": {"web-one"}, "mtags": {"web, blue"}, "mowner": {"Web"}, "importance": {"high"}, "internet": {"yes"}, "mnote": {`<b onmouseover=alert(1)>`}}).has(t, 200, "web-one")
	one := v.get(at).has(t, 200, "web-one", "blue", "High", "<b onmouseover=alert(1)>")
	v.checkPage(one)
	v.get("/machines?q=web-one").has(t, 200, "Scans paused") // the box "Scan this machine" was not ticked
	v.get(at+"/remove").has(t, 200, "Remove web-one?", "machine removed")
	v.post(at+"/delete", url.Values{"why": {"Gone"}}).has(t, 200, "40 machines")
	v.get(at).has(t, 404)
	// Many at once, each with its confirmation.
	ids := []string{machineOf("web-02"), machineOf("web-04")}
	page := v.post("/machines/selection", url.Values{"machine": ids, "do": {"owner"}}).has(t, 200, "What should happen to 2 machines?", "Selected in the list.", "Set the owner", "Remove them", "Do this for 2 machines")
	if form := formOn(page, "/machines/change"); form.Get("do") != "owner" || len(form["machine"]) != 2 {
		t.Errorf("the form has %v", form)
	}
	for do, says := range map[string]string{"tag": "Write a tag.", "key": "Choose a key.", "importance": "Choose low, normal or high.", "internet": "Choose one of the three.", "remove": "Say why."} {
		again := v.post("/machines/change", url.Values{"machine": ids, "do": {do}, "list": {"tag=web"}}).has(t, 400, "1 field needs a look", says)
		if do == "remove" {
			again.has(t, 400, "machine removed. They are not counted as repaired")
		}
		v.checkPage(again)
	}
	v.post("/machines/change", url.Values{"machine": ids, "do": {"owner"}, "own": {"Shops"}, "list": {"tag=web"}}).has(t, 200, "2 machines belong to Shops now.")
	v.get("/machines/selection?owner=Shops").has(t, 200, "What should happen to 2 machines?", "Owner: Shops.", "To remove many machines, choose them one by one.").hasNot(t, "Remove them")
	v.post("/machines/change", url.Values{"query": {"owner=Shops"}, "do": {"remove"}, "why": {"x"}}).has(t, 200, "2 machines are removed.")
	ids = []string{machineOf("web-03")}
	v.post("/machines/selection", url.Values{"do": {"owner"}}).has(t, 200, "Nothing is selected.")
	v.post("/machines/selection", url.Values{"machine": {"../x"}, "do": {"owner"}}).has(t, 400)
	v.as("l.costa")
	v.get(machineHref(ids[0])).has(t, 200, "web-03").hasNot(t, "Check again", "/edit")
}

// TestChangedHostKey: an operator compares, an admin decides, and nobody else.
func TestChangedHostKey(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	m := machineOf("legacy-billing-02")
	page := v.get(machineHref(m)+"/host-key").has(t, 200, "legacy-billing-02 shows another host key", "Trusted key", "Key shown now", "Only an admin can trust a changed key.")
	page.hasNot(t, "Trust the new key")
	compare := page.href(t, "/host-keys/")
	id := strings.TrimSuffix(strings.TrimPrefix(compare, "/host-keys/"), "/compare")
	k := pendingKey(t, v, m)
	v.post(compare, url.Values{"line": {"no fingerprint"}}).has(t, 400, "Nothing was compared.")
	v.post(compare, url.Values{"line": {k.Fingerprint}}).has(t, 200, "The machine shows the new key too", "Your comparison is stored.")
	v.post("/host-keys/"+id+"/approve-changed", url.Values{"what": {"keep"}, "fingerprint": {k.Fingerprint}}).has(t, 403)
	// Nor as a first key, one by one or many at once.
	for _, form := range []url.Values{{"fingerprint": {k.Fingerprint}, "by": {"hand"}}} {
		if a := v.post("/host-keys/"+id+"/approve", form); a.Status < 400 {
			t.Errorf("an operator approved a changed key: %d", a.Status)
		}
	}
	if a := v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {id + "/" + k.Fingerprint}, "why": {"because"}}); a.Status == 200 && strings.Contains(a.text(), "is approved") {
		t.Error("an operator approved a changed key with the bar")
	}
	v.as("m.okafor")
	v.get(machineHref(m)+"/host-key").has(t, 200, "Trust the new host key of legacy-billing-02?", "J. Hale compared the keys", "What happened to the machine?", "Keep its history", "Start a new one and retire the old one")
	v.post("/host-keys/"+id+"/approve-changed", url.Values{"what": {"keep"}, "fingerprint": {"SHA256:" + strings.Repeat("C", 43)}}).hasNot(t, "is trusted")
	v.post("/host-keys/"+id+"/approve-changed", url.Values{"what": {"keep"}, "fingerprint": {k.Fingerprint}}).has(t, 200, "The new host key is trusted.", "The history was kept.")
	v.get("/host-keys").has(t, 200).hasNot(t, "legacy-billing-02")
}

func pendingKey(t *testing.T, v *visitor, machine string) core.HostKey {
	t.Helper()
	p := core.Principal{Kind: core.KindUser, UserID: "x", Roles: core.Roles{core.RoleViewer}}
	keys, err := v.s.opts.Services.HostKeys.List(t.Context(), p, machine)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.State == core.HostKeyPending {
			return k
		}
	}
	t.Fatal("no key waits")
	return core.HostKey{}
}

// TestHostKeysAtOnce: a list decides which keys are approved, and a key that
// nobody compared needs a reason.
func TestHostKeysAtOnce(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.post("/machines/import", url.Values{"do": {"store"}, "expect": {"3"}, "lines": {"name,address,credential\nweb-05,10.20.1.15,fleet\nweb-06,10.20.1.16,fleet\nweb-07,10.20.1.17,fleet\n"}}).has(t, 200, "3 machines were added.")
	page := v.get("/host-keys").has(t, 200, "web-05", "web-06", "web-07", "Compare many at once")
	var values, lines []string
	for _, m := range regexp.MustCompile(`name="key" value="([^"]+)" data-item="web-0[567]"`).FindAllStringSubmatch(page.Body, -1) {
		value := strings.ReplaceAll(m[1], "&#43;", "+")
		values = append(values, value)
		_, print, _ := strings.Cut(value, "/")
		lines = append(lines, print)
	}
	if len(values) != 3 {
		t.Fatalf("%d keys can be picked", len(values))
	}
	v.post("/host-keys/compare", url.Values{"list": {""}}).has(t, 400, "Paste the lines")
	list := "256 " + lines[0] + " web-05 (ED25519)\n256 SHA256:" + strings.Repeat("D", 43) + " web-06 (ED25519)\n"
	v.post("/host-keys/compare", url.Values{"list": {list}}).has(t, 200, "host keys are the same", "1 differs", "Not in your list", "Shown to Provaset", "In your list", "web-06 shows another key than your list names.")

	v.post("/host-keys/approve", url.Values{"do": {"approve"}}).has(t, 200, "Nothing is selected.")
	v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {values[0]}}).has(t, 200, "1 host key is approved", "It was not scanned yet.")
	v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {values[2]}}).has(t, 200, "Approve 1 host key without a comparison?", "Why is no comparison needed?")
	v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {values[2]}, "why": {"  "}}).has(t, 400, "Nothing was approved.", "Say why no comparison is needed.")
	v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {values[2]}, "why": {"The network is a cable on my desk."}}).has(t, 200, "1 host key is approved")
	if a := v.post("/host-keys/approve", url.Values{"do": {"approve"}, "key": {values[1]}, "why": {"I do not care"}}); a.Status == 200 && strings.Contains(a.text(), "1 host key is approved") {
		t.Error("a key that differs from the one that was pasted was approved")
	}
	v.post("/host-keys/approve", url.Values{"do": {"refuse"}, "key": {values[1]}}).has(t, 200, "1 host key is refused.")
}

func TestAccessCheck(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/access").has(t, 200, "6 machines were not checked, and 2 were read less well than before.", "Host key changed: 1 machine", "Login failed: 1 machine", "No connection: 2 machines", "Read less well than before: 2 machines", "The console connects from 10.5.0.8.", "Commands that install the key", "What the last scan saw", "Jump to a cause", "Never readable")
	run := v.post("/access/check", url.Values{"which": {"trouble"}}).has(t, 200, "Checking the access of", "One login for each machine, nothing is scanned.", "So far", "Before")
	v.checkPage(run)
	v.post("/access/check", url.Values{}).has(t, 200, "Nothing is selected.")
	v.post("/access/acknowledge", url.Values{"machine": {machineOf("print-gw-01")}}).has(t, 200, "Noted. This machine no longer counts as read less well.")
	v.as("l.costa")
	v.get("/access").has(t, 200).hasNot(t, "Commands that install", "Check these", "Check it again")
	v.post("/access/check", url.Values{"which": {"all"}}).has(t, 403)
}

// TestAccessWorksAgain: a scan has failed, somebody repaired the machine, and a
// check of the access got in. A scan is what comes next, and its button is on
// the page. No page says that the last error is one without a name.
func TestAccessWorksAgain(t *testing.T) {
	for _, trouble := range []core.Trouble{core.TroubleLogin, core.TroubleNoAnswer} {
		v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
		list, err := demo.Services(v.w).Machines.List(context.Background(), v.who, core.MachineFilter{Trouble: trouble}, core.SortMachineName, core.Ascending, core.Page{Limit: 1})
		if err != nil || len(list.Items) != 1 || list.Items[0].LastGoodScanAt.IsZero() {
			t.Fatalf("%s: %+v, %v", trouble, list.Items, err)
		}
		page := "/machines/" + list.Items[0].ID
		v.get(page).has(t, 200, "Repair the access").hasNot(t, "Check again")
		v.get(page+"/access").has(t, 200, "Check access again")
		run := v.post("/access/check", url.Values{"machine": {list.Items[0].ID}}).has(t, 200)
		time.Sleep(20 * time.Millisecond)
		v.get(run.Path).has(t, 200, "The login works again")
		a := v.get(page).has(t, 200, "Check again", "The login works again since then, and no scan has looked at it yet.")
		a.hasNot(t, "Repair the access", "Check access again")
		v.checkPage(a)
		v.get(page+"/access").has(t, 200, "Check again").hasNot(t, "has no name here", "Look at the error")
		v.get("/access").has(t, 200, "Works again: 1 machine", "an access check has got in since then", "Scan it again").hasNot(t, "Another problem")
		v.post(page+"/check", nil).has(t, 200)
		time.Sleep(20 * time.Millisecond)
		v.get(page).has(t, 200, "Checked").hasNot(t, "no scan has looked at it")
	}
}

func TestCredentials(t *testing.T) {
	// Somebody who imports a list needs the commands without a new machine.
	keys := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	keys.checkPage(keys.get(keys.get("/credentials").href(t, "/credentials/")).has(t, 200, "Show the commands that put it on a machine", "sudo useradd", "authorized_keys", "Only on Red Hat"))
	v := visit(t, demo.Options{Size: demo.Usual}, "m.okafor")
	const secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP-SECRET-BYTES\n-----END OPENSSH PRIVATE KEY-----"
	a := v.post("/credentials/import", url.Values{"name": {"backup-2026"}, "private_key": {secret}, "passphrase": {"wrong-phrase"}}).has(t, 400, "The key was not stored.", "This passphrase does not open the key.", "Paste the key again.")
	for _, x := range []string{"TOP-SECRET", "wrong-phrase"} {
		if strings.Contains(a.Body, x) {
			t.Errorf("the page sends %q back", x)
		}
	}
	v.checkPage(a)
	v.post("/credentials/import", url.Values{"name": {"backup-2026"}, "private_key": {"ssh-ed25519 AAAA"}}).has(t, 400, "This is no private key")
	v.post("/credentials/import", url.Values{"name": {"backup-2026"}, "private_key": {secret}, "passphrase": {"right"}}).has(t, 200, "The key backup-2026 is ready", "authorized_keys")
	v.post("/credentials/generate", url.Values{"name": {""}}).has(t, 400, "No key was made.")
	v.post("/credentials/generate", url.Values{"name": {"fleet"}}).has(t, 400, "No key was made.")
	made := v.post("/credentials/generate", url.Values{"name": {"fleet-2027"}}).has(t, 200, "The key fleet-2027 is ready", "restrict ssh-ed25519", "It may be seen by anybody.", "Ed25519")
	id := regexp.MustCompile(`/credentials/(\w{26})`).FindStringSubmatch(made.Path)[1]
	v.post("/credentials/"+id+"/delete", nil).has(t, 200, "The key fleet-2027 is deleted.")
	fleet := regexp.MustCompile(`href="(/credentials/\w{26})">fleet</a>`).FindStringSubmatch(v.get("/credentials").Body)[1]
	v.get(fleet).has(t, 200, "Not possible while").hasNot(t, "Delete the key")
	v.post(fleet+"/delete", nil).has(t, 409, "The key was not deleted.", "machines still use it, among them")
	v.as("j.hale")
	v.get("/credentials").has(t, 200, "Only an admin can add or delete one.").hasNot(t, "Make a key")
	v.get("/credentials/new").has(t, 403)
	v.post(fleet+"/delete", nil).has(t, 403)
	v.as("l.costa")
	v.get("/credentials").has(t, 403)
}

func TestDiscovery(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	v.get("/discovery").has(t, 200, "10.20.0.0/16", "65,534 addresses", "A /24 with one port takes about half a minute, a /20 about 10 minutes. Each port more adds a third of that.", "2222 EtherNet/IP or SSH", "Port 2222 is also used by machine controls. Choose it only for networks without them.", "Earlier searches")
	v.post("/discovery", url.Values{"net": {"10.20.0.0/16"}, "part0": {"8.8.8.0/24"}, "port": {"22"}, "other": {"99999, x"}}).has(t, 400, "The search was not started.", "99999 is no port.")
	v.post("/discovery", url.Values{"net": {"10.20.0.0/16"}, "part0": {"8.8.8.0/24"}, "port": {"22"}}).has(t, 400, "that the configuration allows")
	v.post("/discovery", url.Values{"net": {"10.20.0.0/16"}, "part0": {"10.20.0.0/16"}, "port": {"22"}}).has(t, 400, "at most a /20")
	v.post("/discovery", url.Values{"net": {"10.20.0.0/16"}, "part0": {""}}).has(t, 400, "Choose at least one port.", "Name a part of this network")
	many := url.Values{"net": {"192.168.8.0/24"}, "other": {"1,2,3,4,5,6,7,8,9,10,11"}}
	v.post("/discovery", many).has(t, 400, "at most 10 ports")
	run := v.post("/discovery", url.Values{"net": {"192.168.8.0/24"}, "port": {"22", "2222"}}).has(t, 200, "Looking for machines on 192.168.8.0/24", "addresses are done", "Found so far")
	for range 5 {
		v.get(run.Path)
	}
	v.get(run.Path).has(t, 200, "3 new machines on 192.168.8.0/24", "Add to the list")
	v.post(run.Path+"/add", url.Values{"addr": {"192.168.8.99"}}).has(t, 400, "The search has not found 192.168.8.99.")
	v.post(run.Path+"/add", url.Values{}).has(t, 200, "Nothing is selected.")
	form := url.Values{"addr": {"192.168.8.40", "192.168.8.77"}}
	v.post(run.Path+"/add", form).has(t, 200, "Add 2 machines", "Account on the machines")
	form["name"], form["user"], form["do"] = []string{"canary", ""}, []string{"bad user"}, []string{"store"}
	v.post(run.Path+"/add", form).has(t, 400, "Nothing was stored.", "192.168.8.40: An account name")
	form.Set("user", "provaset")
	v.post(run.Path+"/add", form).has(t, 200, "2 machines were added.")
	v.post(run.Path+"/cancel", nil).has(t, 200)
	// An address that nobody wants there is left out of every later search.
	run = v.post("/discovery", url.Values{"net": {"10.50.3.0/24"}, "port": {"22"}})
	for range 5 {
		v.get(run.Path)
	}
	v.post(run.Path+"/leave-out", url.Values{}).has(t, 200, "Nothing is selected.")
	v.post(run.Path+"/leave-out", url.Values{"addr": {"10.50.3.99"}}).has(t, 400, "has not found 10.50.3.99")
	v.checkPage(v.post(run.Path+"/leave-out", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "1 address is left out from now on.", "1 is left out from now on", "No later search tries to connect there."))
	v.checkPage(v.get("/discovery").has(t, 200, "3 addresses are left out", "10.50.3.77", "A machine that gets one of these addresses later is not found."))
	v.post("/discovery", url.Values{"net": {"10.50.3.0/24"}, "port": {"22"}})
	v.post("/discovery/take-back", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "10.50.3.77 is searched again.", "2 addresses are left out")
	v.post("/discovery/take-back", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "This address is not left out.")
	v.as("l.costa")
	v.get("/discovery").has(t, 403)
	v.post(run.Path+"/leave-out", url.Values{"addr": {"10.50.3.40"}}).has(t, 403)
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/discovery").has(t, 200, "Discovery is switched off")
}

// TestAccessAPI calls every address of the area once, and some with a mistake.
func TestAccessAPI(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	var made core.Machine
	v.json("POST", "/api/v1/machines", `{"kind":"ssh","address":"10.20.1.15","name":"web-05","tags":["web"]}`, &made).has(t, 201)
	if made.Name != "web-05" {
		t.Errorf("made %+v", made)
	}
	v.json("POST", "/api/v1/machines", `{"address":"10.20.1.15","adress":"x"}`, nil).has(t, 400, "adress")
	var bad ErrorBody
	v.json("POST", "/api/v1/machines", `{"address":"8.8.8.8","user":"a b","name":"`+strings.Repeat("n", 200)+`"}`, &bad).has(t, 400)
	if len(bad.Error.Fields) != 3 {
		t.Errorf("fields with a problem: %+v", bad.Error.Fields)
	}
	v.json("PATCH", "/api/v1/machines/"+made.ID, `{"owner":"Web"}`, &made).has(t, 200)
	if made.Owner != "Web" || made.Name != "web-05" {
		t.Errorf("changed %+v", made)
	}
	v.json("PATCH", "/api/v1/machines", `{"ids":["`+made.ID+`"],"add_tags":["blue"]}`, nil).has(t, 200, `"changed":1`)
	v.json("PATCH", "/api/v1/machines", `{"filter":"tag=blue"}`, nil).has(t, 400, "changes nothing")
	v.json("PATCH", "/api/v1/machines", `{"filter":"nonsense=1","owner":"x"}`, nil).has(t, 400)
	v.json("GET", "/api/v1/machines?tag=blue", "", nil).has(t, 200, "web-05")
	v.json("GET", "/api/v1/machines/"+made.ID, "", nil).has(t, 200, "web-05")
	v.json("DELETE", "/api/v1/machines/"+made.ID+"?reason=test", "", nil).has(t, 204)
	v.json("DELETE", "/api/v1/machines/"+made.ID, "", nil).has(t, 404)

	v.json("GET", "/api/v1/access", "", nil).has(t, 200, `"groups"`)
	v.json("POST", "/api/v1/access/check", `{"ids":["`+machineOf("print-gw-02")+`"]}`, nil).has(t, 201, `"kind":"access"`)
	v.json("POST", "/api/v1/access/check", `{}`, nil).has(t, 400, "Nothing is selected.")
	v.json("POST", "/api/v1/access/acknowledge", `{"ids":["`+machineOf("print-gw-01")+`"]}`, nil).has(t, 200, `"changed":1`)
	v.json("GET", "/api/v1/credentials", "", nil).has(t, 200, "public_key").hasNot(t, "PRIVATE")

	var scan core.Scan
	v.json("POST", "/api/v1/scans", `{"tags":["web"]}`, &scan).has(t, 201)
	if scan.Trigger != core.TriggerAPI {
		t.Errorf("started by %q", scan.Trigger)
	}
	at := "/api/v1/scans/" + scan.ID
	v.json("POST", "/api/v1/scans", `{"all":true,"tags":["web"]}`, nil).has(t, 400)
	v.json("GET", at, "", nil).has(t, 200, `"machines"`)
	v.json("GET", at+"/targets?state=queued&state=running", "", nil).has(t, 200, `"items"`)
	v.json("GET", at+"/targets?state=lost", "", nil).has(t, 400)
	v.json("GET", at+"/progress", "", nil).has(t, 200, `"marks"`)
	v.json("GET", at+"/report", "", nil).has(t, 404)
	v.json("POST", at+"/cancel", "", nil).has(t, 200, `"cancelled"`)
	v.json("POST", at+"/cancel", "", nil).has(t, 409)
	v.json("GET", "/api/v1/scans?state=cancelled", "", nil).has(t, 200, scan.ID)
	report := v.json("GET", "/api/v1/scans/"+demo.ID("scan", "nightly 25")+"/report", "", nil).has(t, 200, `"targets"`)
	if !strings.Contains(report.Header.Get("Content-Disposition"), "attachment") {
		t.Error("the report is no download")
	}

	var x core.Schedule
	v.json("POST", "/api/v1/schedules", `{"name":"API","tags":["web"],"cadence":{"kind":"daily","hour":4,"zone":"UTC"}}`, &x).has(t, 201)
	if !x.Enabled {
		t.Error("a schedule that does not say so is off")
	}
	v.json("PATCH", "/api/v1/schedules/"+x.ID, `{"latest_start":{"hour":5,"minute":30}}`, &x).has(t, 200)
	if x.LatestStart == nil || x.LatestStart.Hour != 5 || x.Name != "API" || len(x.Tags) != 1 {
		t.Errorf("changed %+v", x)
	}
	x = core.Schedule{}
	v.json("PATCH", "/api/v1/schedules/"+x.ID+"x", `{}`, nil).has(t, 404)
	v.json("GET", "/api/v1/schedules", "", nil).has(t, 200, `"API"`)
	v.as("l.costa")
	v.json("POST", "/api/v1/scans", `{"all":true}`, nil).has(t, 403)
	v.json("GET", "/api/v1/schedules", "", nil).has(t, 403)
	v.json("GET", "/api/v1/credentials", "", nil).has(t, 403)
	v.json("GET", "/api/v1/scans", "", nil).has(t, 200)
}

// TestAddMachineToTheEnd: the check of the access is done, the login works or
// it does not, and after the first scan the machine is in the list.
func TestAddMachineToTheEnd(t *testing.T) {
	add := func(address string) (*visitor, string) {
		v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
		key := v.post("/machines", url.Values{"how": {"ssh"}, "addr": {address}, "mname": {"db-replica-03"}, "mtags": {"database"}})
		id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(key.Path)[1]
		seen := v.post("/machines/"+id+"/host-key/fetch", url.Values{"from": {"new"}, "key": {key.value(t, "key")}})
		v.post(strings.TrimSuffix(seen.href(t, "/host-keys/"), "/compare")+"/approve", url.Values{"from": {"new"}, "by": {"hand"}, "fingerprint": {seen.value(t, "fingerprint")}})
		time.Sleep(20 * time.Millisecond)
		return v, id
	}
	v, id := add("10.30.0.13")
	v.checkPage(v.get("/machines/new?machine="+id+"&step=access").has(t, 200, "The login works, and one part is closed", "Provaset read 6 of 7 parts on db-replica-03.", "What is missing, and what it costs", "Unknown is never good news", "Continue to the first scan", "Approved today"))
	v.get("/machines/new?machine="+id).has(t, 200, "step 5 of 5", "Start the first scan", "Nightly scan", "parts read", "Leave it to the schedule")

	// No schedule does it when the one that takes all machines is switched off, or gone.
	nightly := "/schedules/" + demo.ID("schedule", "Nightly scan")
	v.post(nightly, url.Values{"do": {"off"}}).has(t, 200)
	v.get("/machines/new?machine="+id).has(t, 200, "switched off, so somebody has to start its scans", "Not now").hasNot(t, "Leave it to the schedule")
	v.post(nightly, url.Values{"do": {"on"}}).has(t, 200)
	v.post("/machines/"+id+"/check", url.Values{"from": {"new"}})
	time.Sleep(20 * time.Millisecond)
	// The page that waited for the scan asks with the address of its step.
	v.send("GET", "/machines/new?machine="+id+"&step=scan", nil, map[string]string{"Provaset-Live": "1"}).has(t, 200, "The first scan is done.", "Show the result").hasNot(t, "could not read")
	v.get("/machines/new?machine="+id+"&step=scan").has(t, 200, "db-replica-03 is in the list and checked")
	v.checkPage(v.get("/machines/new?machine="+id).has(t, 200, "db-replica-03 is in the list and checked", "Add one like it", "Nightly scan takes it from now on"))
	v.post(nightly, url.Values{"do": {"off"}}).has(t, 200)
	v.get("/machines/new?machine="+id).has(t, 200, "Nightly scan would take it, but it is switched off.").hasNot(t, "takes it from now on")
	v.get("/machines/new?like="+id).has(t, 200, "How is it reached?").hasNot(t, "10.30.0.13")
	v.post("/machines", url.Values{"how": {"ssh"}, "addr": {"10.30.0.14"}, "mname": {"db-replica-04"}, "like": {id}}).has(t, 200, "step 2 of 5", "Run this on db-replica-04", "sudo useradd")

	v, id = add(demo.Refusing)
	v.checkPage(v.get("/machines/new?machine="+id).has(t, 200, "step 4 of 5", "The machine refused the key", "Nothing was read.", "It puts the public key", "journalctl", "Use another key").has(t, 200, "authorized_keys"))
}

// TestProofOfKeysAndHostKeys: what needs a fresh proof of identity asks for the
// password and then goes on, and a private key never waits on that page.
func TestProofOfKeysAndHostKeys(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "m.okafor")
	key := v.post("/machines", url.Values{"how": {"ssh"}, "addr": {"10.30.0.13"}, "mname": {"db-replica-03"}})
	id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(key.Path)[1]
	v.w.AgeProof()
	ask := v.post("/machines/"+id+"/key", url.Values{"key": {"new"}, "name": {"database-2027"}}).has(t, 403, "Enter your password again", "database-2027")
	form := url.Values{"pw": {demo.Password}}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(ask.Body, -1) {
		form.Add(m[1], strings.ReplaceAll(m[2], "&amp;", "&"))
	}
	v.post("/reauth", form).has(t, 200, "The key database-2027 is made.", "step 2 of 5", "Chosen for this machine.", "provaset-database-2027")

	v.w.AgeProof()
	v.get("/credentials/import").has(t, 200, "Enter your password again").hasNot(t, "Private key")
	a := v.send("POST", "/credentials/import", strings.NewReader(url.Values{"name": {"x"}, "private_key": {"-----BEGIN PRIVATE KEY-----"}}.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	if a.Status != 303 || strings.Contains(a.Body, "BEGIN") {
		t.Errorf("a private key without a proof: %d %.200s", a.Status, a.text())
	}
	m := machineOf("legacy-billing-02")
	k := pendingKey(t, v, m)
	ask = v.post("/host-keys/"+k.ID+"/approve-changed", url.Values{"what": {"new"}, "fingerprint": {k.Fingerprint}, "why": {"It is another machine."}}).has(t, 403, "Trust the new host key of a machine")
	form = url.Values{"pw": {demo.Password}}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(ask.Body, -1) {
		form.Add(m[1], strings.ReplaceAll(strings.ReplaceAll(m[2], "&#43;", "+"), "&amp;", "&"))
	}
	v.post("/reauth", form).has(t, 200, "A new machine was started at this address.", "The old legacy-billing-02 is retired.", "machine removed")
}

// TestInventoryExports: a list as a file has every row of its filter.
func TestInventoryExports(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Large, Hostile: true}, "l.costa")
	for _, tc := range []struct{ path, kind, start string }{
		{"/machines/export?tag=database", "text/csv", "name,target,os"},
		{"/machines/export?format=json", "application/json", "[{"},
		{"/machines/export?format=xlsx", "application/vnd.openxmlformats", "PK"},
		{"/scans/export", "text/csv", "id,kind,state"},
		{"/scans/export?format=xlsx&state=completed", "application/vnd.openxmlformats", "PK"},
	} {
		a := v.get(tc.path)
		if a.Status != 200 || !strings.HasPrefix(a.Header.Get("Content-Type"), tc.kind) || !strings.HasPrefix(strings.TrimPrefix(a.Body, "\ufeff"), tc.start) || !strings.Contains(a.Header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %s %q %.40q", tc.path, a.Status, a.Header.Get("Content-Type"), a.Header.Get("Content-Disposition"), a.Body)
		}
		// A cell that begins like a formula is a text.
		if strings.HasPrefix(tc.kind, "text/csv") && regexp.MustCompile(`(?m)(^|,)"?[=+@]`).MatchString(a.Body) {
			t.Errorf("%s has a cell that a spreadsheet would run", tc.path)
		}
	}
	if n := strings.Count(v.get("/machines/export").Body, "\n"); n < 500 {
		t.Errorf("%d rows for 500 machines", n)
	}
	v.get("/machines/export?format=exe").has(t, 400)
	v.get("/machines/export?nonsense=1").has(t, 400)
}

// TestImportFile sends a file the way a browser does.
func TestImportFile(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	send := func(content string) answer {
		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		part, err := w.CreateFormFile("csv", "../../machines.csv")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(content))
		_ = w.WriteField("lines", "")
		_ = w.WriteField("dkey", "none")
		_ = w.WriteField("dtag", "new")
		_ = w.Close()
		return v.send("POST", "/machines/import", &body, map[string]string{"Content-Type": w.FormDataContentType(), "Origin": "https://console.example.com", "Sec-Fetch-Site": "same-origin"})
	}
	send("\ufeffaddress,name\r\n10.20.1.15,web-05\r\n").has(t, 200, "1 line, and it is ready", "web-05", "new", "Add 1 machine")
	send(strings.Repeat("x", ImportMaxBody+1)).has(t, 413)
	send("\x00\x01\x02PK\x03\x04").has(t, 400, "Nothing was stored.")
}

func TestApprovedKeyWaitsForTheScan(t *testing.T) {
	m := core.Machine{Kind: core.AccessSSH, Enabled: true, HostKey: core.HostKeyApproved, CredentialID: "x", LastGoodScanAt: demo.Now.AddDate(0, 0, -9), LastError: "the host key changed", Access: core.AccessState{ErrorKind: core.ErrorHostKey}}
	if got := accessMark(m).Text; got != "Next scan waits" {
		t.Errorf("an approved key: %q", got)
	}
	m.HostKey = core.HostKeyWaiting
	if got := accessMark(m).Text; got != "Host key waits" {
		t.Errorf("a new key: %q", got)
	}
}

// A form never says that a password is still there.
func TestWhatARefusedFormKeeps(t *testing.T) {
	const kept, lost = "Everything you typed is still here.", "Passwords, codes and keys have to be typed again."
	v := visit(t, demo.Options{}, "m.okafor")
	v.post("/account/password", url.Values{"old": {"wrong"}, "new": {"a better sentence"}, "rep": {"a better sentence"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/credentials/import", url.Values{"name": {"x"}, "private_key": {"no key"}}).has(t, 400, lost).hasNot(t, kept)
	v.post("/schedules", url.Values{"name": {""}, "do": {"save"}}).has(t, 400, kept).hasNot(t, lost)
	v.post("/settings/notifications", url.Values{"kind": {"smtp"}, "port": {"0"}}).has(t, 400, "Give the destination a name.", "Name the mail server.", "The port is a number", "Give at least one address.", "5 fields need a look")
}

// TestScanOnTheMachine: the line about a scan says what was closed, also when more
// than that has changed.
func TestScanOnTheMachine(t *testing.T) {
	for want, x := range map[string]core.MachineScan{
		"Checked, no change":                                  {},
		"Checked, 1 finding opened":                           {Changed: 1, Target: core.ScanTarget{Opened: 1}},
		"Checked, 59 findings closed, 26 changed":             {Changed: 85, Target: core.ScanTarget{Closed: 59}},
		"Checked, 2 findings opened, 3 closed, 1,000 changed": {Changed: 1005, Target: core.ScanTarget{Opened: 2, Closed: 3}},
	} {
		x.Target.State = core.TargetCompleted
		var line activityLine
		if scanHere(&line, x); line.Text != want {
			t.Errorf("%q, want %q", line.Text, want)
		}
	}
}
