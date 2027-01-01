package web

import (
	"bytes"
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

func machineOf(name string) string { return demo.ID("machine", name) }

// machinePages are pages of this area with states that a walk along the links does not reach.
func machinePages() []string {
	long, waits := machineOf(demo.LongName), machineOf("kiosk-lobby-01")
	return []string{
		"/machines", "/machines?group=owner", "/machines?group=tag", "/machines?group=unit", "/machines?group=owner&open=g.Web", "/machines?group=os&sort=name", "/machines?group=owner&q=web", "/machines?unsupported=true", "/machines?group=unit&unit=", "/machines?q=web&access=full", "/machines?sort=access", "/machines?q=nothing-has-this-name", "/machines?tag=payments&owner=Web",
		"/machines?columns=address&columns=key&columns=importance&columns=internet&columns=added&columns=next&columns=tag",
		machineHref(long) + "/history",
		"/machines/new", "/machines/new?like=" + long, "/machines/new?machine=" + long + "&step=key", "/machines/new?machine=" + long + "&step=identity", "/machines/new?machine=" + long + "&step=access", "/machines/new?machine=" + long + "&step=scan", "/machines/new?machine=" + long,
		"/machines/new?machine=" + waits, "/machines/import", "/machines/selection", "/machines/save-filter?tag=web",
	}
}

func TestMachinePages(t *testing.T) { walk(t, machinePages(), `^/machines\b`) }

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
	v.post("/machines/"+machineOf("web-03"), url.Values{"mname": {"web-03"}, "importance": {"high"}, "internet": {"yes"}}).has(t, 200, "Its scans are paused.", "Not checked since")
	v.as("l.costa")
	if a := v.get(long).has(t, 200, "Last events"); strings.Contains(a.Body, long+"/edit") || strings.Contains(a.Body, "/tasks/new") || strings.Contains(a.Body, "/check\"") {
		t.Error("a viewer is offered what only an operator may do")
	}
	v.get(long+"/edit").has(t, 403)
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
