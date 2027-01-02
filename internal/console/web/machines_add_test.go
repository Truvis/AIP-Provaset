package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

var wizardID = regexp.MustCompile(`machine=(\w{26})`)

// idIn is the machine of a page of the steps.
func idIn(t *testing.T, a answer) string {
	t.Helper()
	m := wizardID.FindStringSubmatch(a.Path)
	if m == nil {
		t.Fatalf("%s names no machine: %d %.300s", a.Path, a.Status, a.text())
	}
	return m[1]
}

// Adding a machine: one step at a time, each with its command, and whoever goes away comes
// back to the step that is next.
func TestAddMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	// "Why is my computer not in the list?": the way to add it stands above the list.
	v.get("/machines").href(t, "/machines/new")
	first := v.get("/machines/new").has(t, 200, "Linux", "Windows", "Over SSH", "Web address", "Mounted disk", "Add from a list")
	first.hasNot(t, "VMware", "Network device", "sudo") // no kind that does not work, and no later step
	form := url.Values{"kind": {"linux"}, "addr": {"10.20.1.15"}, "port": {"22"}, "user": {"provaset"}, "mname": {"web-05"}, "mowner": {"Web"}, "mtags": {"web, frankfurt"}}
	key := v.post("/machines", form).has(t, 200, "Add web-05", "Let Provaset in", "sudo useradd ", "--shell /bin/sh", "restrict ssh-ed25519", "authorized_keys", "Alpine", "Use another login")
	v.checkPage(key)
	key.hasNot(t, "ssh-keygen", "Check now")
	id := idIn(t, key)
	// Somebody goes away and comes back over the list.
	v.get("/machines?q=web-05").has(t, 200, "web-05", "Not scanned")
	v.get(machineHref(id)).has(t, 200, "web-05", "10.20.1.15", "Go on adding it", "Never scanned")
	step := v.get("/machines/new?machine="+id).has(t, 200, "Let Provaset in", "sudo useradd")

	seen := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(step, "/machines/"+id+"/host-key/fetch")).has(t, 200, "Somebody answers at 10.20.1.15", "ssh-keygen -l", "Line from web-05")
	v.checkPage(seen)
	to, hostkey, shown := "/machines/"+id+"/host-key", seen.value(t, "hostkey"), seen.value(t, "fingerprint")
	with := func(name, value string) url.Values {
		return url.Values{"hostkey": {hostkey}, "fingerprint": {shown}, name: {value}}
	}
	v.checkPage(v.post(to, with("line", "")).has(t, 400, "Nothing was compared.", "Paste the line that the machine printed."))
	v.checkPage(v.post(to, with("line", "256 SHA256:"+strings.Repeat("A", 43)+" x")).has(t, 200, "These are two different keys", "Do not go on before you know why", "What it can be", "Refuse this key"))
	// A yes for another key than the one that was shown is refused.
	if a := v.post(to, url.Values{"hostkey": {hostkey}, "by": {"hand"}, "fingerprint": {"SHA256:" + strings.Repeat("B", 43)}}); a.Status < 400 {
		t.Errorf("a key that nobody saw was confirmed: %d", a.Status)
	}
	v.get("/machines/new?machine="+id+"&step=identity&again=1").has(t, 200, "ssh-keygen -l", "Compare")
	// The command prints the key of the kind that was shown. Who prints all three pastes them into
	// one field, which makes spaces of the line breaks: the right one is among them.
	seen.has(t, 200, "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub")
	other := "SHA256:" + strings.Repeat("A", 43)
	a := v.post(to, with("line", "256 "+other+" root@web-05 (ECDSA) 256 "+shown+" root@web-05 (ED25519) 3072 "+other+" root@web-05 (RSA)")).has(t, 200, "Check and scan", "Login", "Software", "What runs", "Settings", "Checking")
	v.checkPage(a)
	if a.hasNot(t, "ssh-keygen", "sudo useradd"); !strings.Contains(a.Body, "data-follow") {
		t.Error("the page does not follow the check")
	}
	v.as("l.costa")
	v.get("/machines/new").has(t, 403)
	v.post("/machines", form).has(t, 403)
}

// Who types an address and no name has a machine that is called like its address. Every
// sentence has the whole of it: "Run this on 10" names no machine.
func TestAddAnAddressWithoutAName(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
	const addr = "10.30.0.13"
	whole := func(a answer) answer {
		t.Helper()
		if m := regexp.MustCompile(`\b(?:on|from|of|Add|Open|with|Scanning) 10(?:[^.0-9]|$)[^.]{0,20}`).FindString(a.text()); m != "" {
			t.Errorf("%s calls the machine 10: %q", a.Path, m)
		}
		return a
	}
	step := whole(v.post("/machines", url.Values{"kind": {"linux"}, "addr": {addr}}).has(t, 200, "Add "+addr, "Run this on "+addr))
	id := idIn(t, step)
	seen := whole(v.post("/machines/"+id+"/host-key/fetch", fieldsOn(step, "/machines/"+id+"/host-key/fetch")).has(t, 200, "Show the key on "+addr+" itself", "Line from "+addr))
	form := fieldsOn(seen, "/machines/"+id+"/host-key")
	form.Set("by", "hand")
	whole(v.post("/machines/"+id+"/host-key", form))
	time.Sleep(20 * time.Millisecond)
	whole(v.post("/machines/"+id+"/check", nil))
	time.Sleep(20 * time.Millisecond)
	page := whole(v.get(machineHref(id)).has(t, 200, "Scanned today"))
	if !regexp.MustCompile(`<h1>\s*` + regexp.QuoteMeta(addr)).MatchString(page.Body) {
		t.Errorf("the title cuts the address: %.300s", page.text())
	}
	windows := v.post("/machines", url.Values{"kind": {"windows"}, "addr": {"10.30.0.15"}})
	whole(windows.has(t, 200, "Save this file on 10.30.0.15"))
	for name, want := range map[string]string{"web-01.prod.example.com": "web-01", "10.0.0.5": "10.0.0.5", "10.0.0.5:2222": "10.0.0.5:2222", "2001:db8::7": "2001:db8::7", "::ffff:10.0.0.5": "::ffff:10.0.0.5", "7.example.com": "7", "db": "db"} {
		if got := shortName(name); got != want {
			t.Errorf("%s is called %s, and not %s", name, got, want)
		}
	}
}

// Everything that is wrong is said at once, nothing is lost and nothing is stored.
func TestAddMachineRefused(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const evil = `"><script>alert(1)</script>`
	a := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"203.0.113.40"}, "port": {"22"}, "user": {"bad user"}, "mname": {strings.Repeat("n", 120)}, "mtags": {strings.Repeat("t", 80)}, "mowner": {evil}}).
		has(t, 400, "The machine was not added.", "may only reach 10.0.0.0/8", "A name has at most 100 characters.", "Error: Add a machine")
	if !strings.Contains(a.Body, "&lt;script&gt;alert(1)") || strings.Contains(a.Body, evil) {
		t.Error("the owner did not come back as text")
	}
	v.checkPage(a)
	v.post("/machines", url.Values{"kind": {"linux"}, "addr": {""}, "port": {"70000"}}).has(t, 400, "Enter a name or an IP address.", "from 1 to 65535")
	v.post("/machines", url.Values{"kind": {"web"}, "url": {"javascript:alert(1)"}}).has(t, 400, "starts with https:// or http://")
	v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.20.1.11"}}).has(t, 400, "This address is in the list already, as web-01.")
	for _, kind := range []string{"telnet", "vmware"} {
		v.post("/machines", url.Values{"kind": {kind}, "addr": {"10.20.1.15"}}).has(t, 400)
	}
	v.get("/machines").has(t, 200, "41 machines")
	v.get("/machines/new?machine="+strings.Repeat("a", 26)).has(t, 404)
	v.get("/machines/new?machine=../../etc").has(t, 404)

	// A machine that does not answer: what to look at, and the command for it.
	silent := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {demo.Silent}, "mname": {"edge-lb-09"}})
	id := idIn(t, silent)
	no := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(silent, "/machines/"+id+"/host-key/fetch")).has(t, 200, demo.Silent, "ss -lntp", "Try again", "Change the address", "A firewall stands between them", "10.5.0.8")
	v.checkPage(no)
}

// A web address and a mounted disk have no key and no login, and no page asks for them.
func TestAddWithoutALogin(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	a := v.post("/machines", url.Values{"kind": {"web"}, "url": {"http://10.30.0.40/"}, "mname": {"Shop"}}).has(t, 200, "Add Shop", "Check and scan", "Check now")
	v.checkPage(a)
	a.hasNot(t, "Let Provaset in", "Compare the key", "host key", "Login", "SSH")
	page := v.get(machineHref(idIn(t, a))).has(t, 200, "http://10.30.0.40", "Web address", "Never scanned").hasNotKey(t)
	if !strings.Contains(page.Body, "<h1>Shop</h1>") {
		t.Errorf("the page has no title with the name: %.300s", page.text())
	}
	disk := v.post("/machines", url.Values{"kind": {"disk"}, "mount": {"build-image"}, "mname": {"image"}}).has(t, 200, "Add image", "Check and scan").hasNotKey(t)
	v.checkPage(disk)
	v.get(machineHref(idIn(t, disk))).has(t, 200, "Mounted disk", "Never scanned").hasNotKey(t)
}

// hasNotKey: a page about a machine without a login has no word about keys.
func (a answer) hasNotKey(t testing.TB) answer {
	t.Helper()
	for _, word := range []string{"host key", "Compare the key", "Let Provaset in", "ssh-keygen", "sudo useradd"} {
		if strings.Contains(a.text(), word) {
			t.Errorf("%s has %q", a.Path, word)
		}
	}
	return a
}

// The check is done: the login works and a part is closed, or it does not work. After the
// first scan the steps are over.
func TestAddMachineToTheEnd(t *testing.T) {
	add := func(address string) (*visitor, string) {
		v := visit(t, demo.Options{Size: demo.Usual, Pace: time.Millisecond}, "j.hale")
		step := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {address}, "mname": {"db-replica-03"}, "mtags": {"database"}})
		id := idIn(t, step)
		seen := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(step, "/machines/"+id+"/host-key/fetch"))
		form := fieldsOn(seen, "/machines/"+id+"/host-key")
		form.Set("by", "hand")
		v.post("/machines/"+id+"/host-key", form).has(t, 200)
		time.Sleep(20 * time.Millisecond)
		return v, id
	}
	v, id := add("10.30.0.13")
	done := v.get("/machines/new?machine="+id).has(t, 200, "could not be opened", "Let the scanner read it", "sudo ", "Start the first scan", "Check again")
	v.checkPage(done)
	if n := strings.Count(done.Body, `<li class="d">`); n == 0 || n >= 4 {
		t.Errorf("%d of 4 parts have a tick, and one is closed", n)
	}
	v.post("/machines/"+id+"/check", nil).has(t, 200, "db-replica-03")
	time.Sleep(20 * time.Millisecond)
	v.get(machineHref(id)).has(t, 200, "Scanned today")
	if a := v.get("/machines/new?machine=" + id); a.Status != 303 || a.Header.Get("Location") != machineHref(id) {
		t.Errorf("the steps of a machine that is done: %d to %q", a.Status, a.Header.Get("Location"))
	}
	like := v.get("/machines/new?like="+id).has(t, 200, "Add a machine")
	if f := fieldsOn(like, "/machines"); f.Get("mtags") != "database" || f.Get("addr") != "" {
		t.Errorf("one like it: %v", f)
	}
	v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.30.0.14"}, "mname": {"db-replica-04"}, "like": {id}}).has(t, 200, "Run this on db-replica-04", "sudo useradd")

	v, id = add(demo.Refusing)
	no := v.get("/machines/new?machine="+id).has(t, 200, "The login was refused", "sudo useradd", "authorized_keys", "journalctl", "Use another login", "Check again", "It still does not work")
	v.checkPage(no)
	no.hasNot(t, "This puts the key on the machine again")
}

// Each thing that can go wrong has a clear sentence, and what repairs it.
func TestEveryProblemOfAnAccess(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
	m, err := v.s.opts.Services.Machines.Get(t.Context(), v.who, machineOf("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind           core.ErrorKind
		message        string
		lead, say, run string
	}{
		{core.ErrorLogin, "ssh: unable to authenticate", "The login was refused", "This puts the key on the machine again:", "authorized_keys"},
		{core.ErrorUnreachable, "connect: no route to host", "Nobody answers at 10.20.1.11", "Is it on, and is the address right?", "sudo ss -lntp"},
		{core.ErrorUnreachable, "connect: connection refused", "Port 22 is closed at 10.20.1.11", "no SSH server does", "sudo ss -lntp"},
		{core.ErrorTimeout, "deadline exceeded", "web-01 is too slow", "Try again", ""},
		{core.ErrorPlatform, "no dpkg, rpm or apk", "This system cannot be read over this way", "Remove it here", ""},
		{core.ErrorNoFacts, "no command answers", "The login works, and no command gives an answer", "/bin/sh", "sudo usermod --shell /bin/sh provaset"},
		{core.ErrorHostKey, "knownhosts: key is unknown", "Its key is not confirmed yet", "", ""},
		{core.ErrorOther, "EOF", "The check did not work", "Try again", ""},
	} {
		x, err := v.s.accessProblem(t.Context(), r, m, core.AccessResult{Error: tc.message, ErrorKind: tc.kind, CheckedAt: demo.Now})
		if err != nil {
			t.Fatal(err)
		}
		command := ""
		if x.Command != nil {
			for _, part := range x.Command.Parts {
				command += part.Text
			}
		}
		if x.Lead != tc.lead || !strings.Contains(x.Say, tc.say) || !strings.Contains(command, tc.run) || (tc.run == "") != (command == "") {
			t.Errorf("%s (%s): %q, %q, %q", tc.kind, tc.message, x.Lead, x.Say, command)
		}
	}
	for _, message := range []string{"This address is in no network that the console is allowed to reach."} {
		if x := noAnswer("192.0.2.1", "22", message, nil, false); x.Command != nil || !strings.Contains(x.Lead, "may not connect") || !strings.Contains(x.Text, "allowed to reach") {
			t.Errorf("an address that is not allowed: %+v", x)
		}
	}
}

// A Windows machine: the same steps, with one script in the place of the commands. Nothing of
// Linux stands on its pages, and it stays a Windows machine when its port changes.
func TestAddAWindowsMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	key := v.post("/machines", url.Values{"kind": {"windows"}, "addr": {"10.20.1.17"}, "port": {"22"}, "user": {"erika"}, "mname": {"pc-17"}}).
		has(t, 200, "Add pc-17", "Windows, pc-17, 10.20.1.17", "Save this file on pc-17", "Prepare-ProvasetTarget.ps1", "SHA-256: ", "Open Windows PowerShell as administrator", "Unblock-File", `C:\Program Files\ProvasetSetup`, "where only administrators can change it", "-From 10.5.0.8", "pc-17 sees Provaset as 10.5.0.8", "20 minutes", "domain controller", "-Check", "-Undo", "I did it, go on")
	v.checkPage(key)
	key.hasNot(t, "sudo", "Alpine", "useradd", "authorized_keys", "erika", "Red Hat", core.FromPlaceholder)
	id := idIn(t, key)
	if a := v.get(key.href(t, "/downloads/")); a.Status != 200 || !strings.Contains(a.Header.Get("Content-Disposition"), "Prepare-ProvasetTarget.ps1") || !strings.Contains(a.Body, "Prepares this Windows machine") {
		t.Errorf("the script: %d, %d bytes", a.Status, len(a.Body))
	}
	seen := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(key, "/machines/"+id+"/host-key/fetch")).has(t, 200, "Somebody answers at 10.20.1.17", `ssh-keygen.exe -l -f C:\ProgramData\ssh\ssh_host_`)
	v.checkPage(seen)
	seen.hasNot(t, "/etc/ssh")
	compare := v.get("/settings/logins/host-keys/"+id).has(t, 200, "pc-17", "ssh-keygen.exe -l -f") // the page of the settings prints it the same way
	v.checkPage(compare)
	compare.hasNot(t, "sudo", "/etc/ssh")
	edit := v.get(machineHref(id)+"/edit").has(t, 200, "Port", "Login")
	v.checkPage(edit)
	edit.hasNot(t, "User on the machine")
	v.post(machineHref(id), url.Values{"mname": {"pc-17"}, "mport": {"2222"}, "enabled": {"yes"}, "importance": {"normal"}, "internet": {"unknown"}})
	v.get("/machines/new?machine="+id+"&step=key").has(t, 200, "Windows, pc-17, 10.20.1.17:2222", "Prepare-ProvasetTarget.ps1").hasNot(t, "sudo")
	gone := v.get(machineHref(id)+"/remove").has(t, 200, "-Undo")
	v.checkPage(gone)
	gone.hasNot(t, "userdel")
	v.get("/machines/new?like="+id).has(t, 200, "Add a machine")

	silent := v.post("/machines", url.Values{"kind": {"windows"}, "addr": {demo.Silent}, "mname": {"pc-18"}})
	id = idIn(t, silent)
	no := v.post("/machines/"+id+"/host-key/fetch", fieldsOn(silent, "/machines/"+id+"/host-key/fetch")).has(t, 200, "Get-Service sshd", "Try again")
	v.checkPage(no)
	no.hasNot(t, "ss -lntp")

	// The pages of the settings know that it is a Windows machine too.
	a := v.get("/settings/logins/refused/"+id).has(t, 200, "pc-18")
	v.checkPage(a)
	a.hasNot(t, "sudo", "/etc/ssh", "sshd_config")
	m := core.Machine{ID: machineOf("x"), Name: "pc-18", Kind: core.AccessSSH, Target: "ssh+windows://provaset@10.20.1.18:22", CredentialID: machineOf("y")}
	key18 := &core.Credential{ID: machineOf("y"), Name: "fleet", PublicKey: "ssh-ed25519 " + strings.Repeat("A", 68) + " fleet"}
	for _, trouble := range []core.Trouble{core.TroubleLogin, core.TroubleNotSetUp, core.TroubleNoAnswer, core.TroubleRefused, core.TroubleTimeout, core.TroublePlatform, core.TroubleNoFacts, core.TroubleNone} {
		for _, k := range []*core.Credential{key18, nil} {
			p := &repairPage{ID: m.ID, Name: "pc-18", Operator: true}
			p.steps(trouble, m, 22, k, []string{"10.5.0.8"})
			said := p.Text
			for _, x := range append(p.Steps, p.More...) {
				if said += " " + x.Text; x.Command != nil {
					for _, part := range x.Command.Parts {
						said += part.Text
					}
				}
			}
			if strings.TrimSpace(said) == "" || strings.Contains(said, "sudo") || strings.Contains(said, "/bin/sh") {
				t.Errorf("%s: the page says %q", trouble, said)
			}
			if k != nil && (trouble == core.TroubleLogin || trouble == core.TroubleNoFacts) && !strings.Contains(said, "-Check") {
				t.Errorf("%s: nothing says what is wrong: %q", trouble, said)
			}
		}
	}
}

// In a container the console does not know its own address. Then a person has to write it.
func TestScriptWithoutTheAddress(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	setup, err := core.WindowsSetupFor(core.Credential{Name: "fleet", PublicKey: "ssh-ed25519 " + strings.Repeat("A", 68) + " fleet"}, core.WindowsFrom([]string{"172.18.0.2"}))
	if err != nil {
		t.Fatal(err)
	}
	page := &addPage{Form: NewForm(nil), ID: machineOf("web-01"), Name: "pc-17", Steps: []addStep{{N: 1, Class: "done", Head: "The machine", Said: "Windows, pc-17"}, {N: 2, Class: "now", Head: "Let Provaset in"}, {N: 3, Head: "Compare the key"}},
		LetIn: &letIn{Name: "pc-17", Login: machineOf("x"), Script: &scriptSetup{File: setup.File, Href: scriptHref, SHA256: setup.SHA256, Lines: tasksOf(setup.Commands), Check: newCommand(setup.Check.Text), Undo: newCommand(setup.Undo.Text), From: setup.From}}}
	w := httptest.NewRecorder()
	r := &Request{Request: httptestRequest(), Principal: v.who, Now: demo.Now}
	if err := v.s.Render(w, r, http.StatusOK, "machine-add", "Add pc-17", page); err != nil {
		t.Fatal(err)
	}
	a := answer{Status: w.Code, Header: w.Header(), Body: w.Body.String(), Path: "/machines/new"}
	a.has(t, 200, "Put the address of this console into the last line", "-From "+core.FromPlaceholder, "as pc-17 sees it").hasNot(t, "pc-17 sees Provaset as", "172.18.0.2")
	v.checkPage(a)
}

// A machine with Windows needs the script with the address of the console, and never the file for Linux.
func TestImportWindows(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	form := url.Values{"lines": {"name,address,credential,system\npc-20,10.20.1.40,fleet,windows\n"}, "dkey": {"none"}}
	kept := fieldsOn(v.post("/machines/import", form).has(t, 200, "Add 1 machine", "pc-20"), "/machines/import")
	kept.Set("lines", form.Get("lines"))
	kept.Set("do", "store")
	a := v.post("/machines/import", kept).has(t, 200, "1 machine has Windows. The page of each one has its script.")
	a.hasNot(t, "pc-20")
	v.checkPage(a)
}

// The list of many: every line says what happens to it, those with a problem stand first, and
// nothing is stored before somebody says so.
func TestImportMachines(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const head = "name,address,port,user,credential,tags,owner,rack,importance,internet\n"
	file := head + "web-05,10.20.1.15,22,provaset,fleet,web,Web,3,high,no\n=cmd|' /C calc'!A0,10.20.1.16,22,provaset,fleet,<img src=x>,,,,\nold,10.20.1.11,22,provaset,flet,,,,,\n,not an address,99999,,,,,,,\n"
	a := v.post("/machines/import", url.Values{"lines": {file}, "dkey": {"none"}}).
		has(t, 200, "Add 2 machines", "4 lines, 2 are left out", "One column is not known: rack", "web-05", "High importance, inside only", "Line 4:", "This address is in the list already, as web-01.", "Line 5:", "New")
	v.checkPage(a)
	if inOrder(t, a.text(), "Line 4:", "Line 5:", "web-05"); strings.Contains(a.Body, "<img src=x>") {
		t.Error("a tag of the file is a tag of the page")
	}
	v.get("/machines").has(t, 200, "41 machines")
	kept := fieldsOn(a, "/machines/import")
	kept.Set("lines", file)
	kept.Set("expect", "2")
	bad := v.post("/machines/import", url.Values{"lines": {file}, "do": {"problems"}})
	if !strings.HasPrefix(bad.Header.Get("Content-Type"), "text/csv") || !strings.Contains(bad.Body, "10.20.1.11") || strings.Contains(bad.Body, "web-05") {
		t.Errorf("the file with the problems: %s %.200s", bad.Header.Get("Content-Type"), bad.Body)
	}
	kept.Set("do", "store")
	v.post("/machines/import", with(kept, "expect", "9")).has(t, 400, "Nothing was stored.")
	v.get("/machines").has(t, 200, "41 machines")
	// Nobody has run anything on them yet: that comes first, with one file for all of them.
	next := v.post("/machines/import", kept).has(t, 200, "2 machines were added", "1 machine has no login yet", "User provaset, login fleet", "provaset-login.sh", "sudo sh provaset-login.sh")
	next.href(t, "/settings/logins/host-keys")
	v.checkPage(next)
	file = v.get(next.href(t, "/machines/import/login/file?")).Body
	for _, part := range []string{"#!/bin/sh", "useradd ", "adduser ", "restrict ssh-ed25519 ", "restorecon"} {
		if !strings.Contains(file, part) {
			t.Errorf("the file has no %q:\n%s", part, file)
		}
	}
	v.get("/machines").has(t, 200, "43 machines")
	v.post("/machines/import", url.Values{}).has(t, 400, "Choose a file, or paste the lines.")
	// A problem with the list stands at the field that it came from.
	a = v.post("/machines/import", url.Values{"lines": {"name;port\nx;22\n"}}).has(t, 400, "No column has the address")
	if !strings.Contains(a.Body, `id="lines-err"`) || strings.Contains(a.Body, `id="csv-err"`) {
		t.Error("the problem does not stand at the lines that were pasted")
	}
	v.checkPage(a)
	if a := v.get("/machines/import/template"); a.Body != "name,address,port,user,credential,tags,owner,importance,internet,system\r\n" {
		t.Errorf("the template is %q", a.Body)
	}
	// Lines without a first one that names the columns, as the page shows them.
	v.post("/machines/import", url.Values{"lines": {"shop-03,10.20.0.73,Web,shop\nshop-04,nowhere at all,Web,shop\nshop-05,,Web,shop"}, "dkey": {"none"}}).has(t, 200, "Add 1 machine", "3 lines, 2 are left out", "shop-03", "Line 2:", "NoneWebLine 3:")
	// The numbers are those of the lines that were pasted, on the page and in the file.
	twice := url.Values{"lines": {"shop-10,10.20.99.110,Web,shop\nshop-11,8.8.8.8,Web,shop\nshop-12,10.20.99.110,Web,\"shop, internet\""}, "dkey": {"none"}}
	v.post("/machines/import", twice).has(t, 200, "Add 1 machine", "Line 2: It is in no network that Provaset may scan.", "Line 3: Line 1 has the same address.", "Which networks Provaset may scan", "may only reach 10.0.0.0/8")
	if bad := v.post("/machines/import", with(twice, "do", "problems")); !strings.Contains(bad.Body, "\n2,shop-11,") || !strings.Contains(bad.Body, "\n3,shop-12,") {
		t.Errorf("the file with the problems: %s", bad.Body)
	}
	// More lines than the page shows: it names how many there are, and stores all of them.
	var many strings.Builder
	for i := range importRows + 30 {
		fmt.Fprintf(&many, "n-%d,10.99.%d.%d,,\n", i, i/250, i%250+1)
	}
	v.checkPage(v.post("/machines/import", url.Values{"lines": {many.String()}, "dkey": {"none"}}).has(t, 200, fmt.Sprintf("%d of %d lines", importRows, importRows+30), fmt.Sprintf("Add %d machines", importRows+30)))
}

// Changing: what was refused is still there, a machine that is paused says so, and what was
// removed is gone and counts as nothing that was fixed.
func TestChangeAndRemoveMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	at := machineHref(machineOf("web-01"))
	v.checkPage(v.post(at, url.Values{"mname": {""}, "mtags": {strings.Repeat("x", 80)}, "mnote": {"kept"}, "enabled": {"yes"}}).has(t, 400, "Error:", "Nothing was saved.", "kept", "name"))
	form := fieldsOn(v.get(at+"/edit"), at)
	form.Set("mname", "web-one")
	form.Set("mtags", "web, blue")
	form.Set("mnote", `<b onmouseover=alert(1)>`)
	delete(form, "enabled")
	v.post(at, form).has(t, 200, "Saved", "web-one", "Paused")
	v.get("/machines?q=web-one").has(t, 200, "Paused")
	if a := v.get(at + "/edit"); strings.Contains(a.Body, "<b onmouseover") {
		t.Error("a note is a tag of the page")
	}
	// Another login, user or port: nobody knows whether it works before it was tried.
	form = fieldsOn(v.get(at+"/edit"), at)
	form.Set("enabled", "yes")
	v.post(at, with(form, "mport", "ssh")).has(t, 400, "Nothing was saved.", "from 1 to 65535")
	nobody := with(form)
	nobody["muser"] = []string{""}
	v.post(at, nobody).has(t, 400, "Nothing was saved.")
	v.post(at, with(form, "muser", "scan", "mport", "2222")).has(t, 200, "Saved. Check the login now", "Check the login", "10.20.1.11:2222")
	// A machine that has moved stays the same one, with its history.
	v.post(at, with(form, "muser", "scan", "mport", "2222", "maddr", "10.20.1.400")).has(t, 400, "Nothing was saved.", "This is no IP address and no name.")
	form = fieldsOn(v.get(at+"/edit"), at)
	v.post(at, with(form, "maddr", "10.20.1.99")).has(t, 200, "Saved. Check the login now", "10.20.1.99:2222")
	v.get(at+"/history").has(t, 200, "Nightly scan", "Address: scan@10.20.1.99:2222")

	v.checkPage(v.get(at+"/remove").has(t, 200, "Remove web-one", "gone at once, and this cannot be taken back.", "Reports that exist stay.", "Nothing of it counts as fixed.", "sudo userdel"))
	v.post(at+"/delete", url.Values{"why": {""}}).has(t, 400, "Error:")
	v.post(at+"/delete", url.Values{"why": {"Gone"}}).has(t, 200, "40 machines", "web-one is removed")
	v.get(at).has(t, 404)
}

// Many at once: one form, and what somebody does not touch stays as it is.
func TestChangeMany(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	ids := []string{machineOf("web-02"), machineOf("web-04")}
	get := func(id string) core.Machine {
		m, err := v.s.opts.Services.Machines.Get(t.Context(), v.who, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	was := get(ids[0])
	page := v.get("/machines/change?machine="+ids[0]+"&machine="+ids[1]).has(t, 200, "Edit 2 machines", "web-02", "web-04", "Do not change")
	v.checkPage(page)
	form := fieldsOn(page, "/machines/change")
	if !slices.Equal(form["machine"], ids) {
		t.Fatalf("the form has %v", form)
	}
	v.post("/machines/change", form).has(t, 200, "Nothing was changed")
	v.checkPage(v.post("/machines/change", with(form, "mtags", strings.Repeat("t", 80))).has(t, 400, "Error:", "Nothing was saved.", "Edit 2 machines"))
	v.post("/machines/change", with(form, "mtags", "shop", "scans", "off")).has(t, 200, "2 machines changed", "2 paused")
	now := get(ids[0])
	if now.Enabled || !slices.Contains(now.Tags, "shop") || now.Owner != was.Owner || now.CredentialID != was.CredentialID || now.Importance != was.Importance || now.Internet != was.Internet {
		t.Errorf("before %+v\nafter %+v", was, now)
	}
	// An owner that nobody has used yet, one that is taken away, and not both at once.
	v.post("/machines/change", with(form, "mowner", "Night shift")).has(t, 200, "2 machines changed")
	if now = get(ids[1]); now.Owner != "Night shift" {
		t.Errorf("the owner is %q", now.Owner)
	}
	v.checkPage(v.post("/machines/change", with(form, "mowner", "Web", "noowner", "yes")).has(t, 400, "Name an owner or take it away, not both."))
	v.post("/machines/change", with(form, "noowner", "yes")).has(t, 200, "2 machines changed")
	if now = get(ids[1]); now.Owner != "" {
		t.Errorf("the owner is %q", now.Owner)
	}
	// All machines of a filter, and those of an old list.
	v.get("/machines/change?tag=shop").has(t, 200, "Edit 2 machines")
	v.post("/machines/selection", url.Values{"machine": ids, "do": {"key"}}).has(t, 200, "Edit 2 machines")
	v.post("/machines/change", url.Values{"machine": {machineOf("web-03")}, "do": {"scan"}}).has(t, 200, "A scan of 1 machine has begun.")
	v.get("/machines/change").has(t, 303)
	v.post("/machines/selection", url.Values{"machine": {"../x"}, "do": {"key"}}).has(t, 400)
	v.as("l.costa")
	v.get("/machines/change?tag=shop").has(t, 403)
	v.post("/machines/change", form).has(t, 403)
}

// Two people have the same machine open: what the second one has not touched stays as the
// first one has left it, and what both have changed is asked.
func TestTwoPeopleChangeAMachine(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	at := machineHref(machineOf("web-02"))
	opened := fieldsOn(v.get(at+"/edit"), at)
	v.post(at, with(opened, "mowner", "Data", "importance", "high")).has(t, 200, "Saved")
	v.post(at, with(opened, "mnote", "a new note")).has(t, 200, "Saved", "Owner: Data")
	if now := fieldsOn(v.get(at+"/edit"), at); now.Get("mnote") != "a new note" || now.Get("mowner") != "Data" || now.Get("importance") != "high" {
		t.Errorf("after both: %v", now)
	}
	v.checkPage(v.post(at, with(opened, "mowner", "Payments")).has(t, 409, "Somebody else has changed the owner since this page was opened", "Data"))
}
