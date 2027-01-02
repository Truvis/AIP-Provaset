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

// Logins and keys: SSH keys, host keys, machines that refuse the login, and discovery.

func TestAccessPages(t *testing.T) {
	walk(t, []string{"/settings/logins", "/settings/logins/new", "/settings/logins/import", "/settings/logins/refused", "/settings/logins/host-keys", "/settings/discovery"}, `^/settings/(logins|discovery)\b`)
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
	v.post("/machines/import", url.Values{"do": {"store"}, "expect": {"3"}, "lines": {"name,address,credential\nweb-05,10.20.1.15,fleet\nweb-06,10.20.1.16,fleet\nweb-07,10.20.1.17,fleet\n"}}).has(t, 200, "3 machines were added", "Compare their keys next")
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
	run := v.post("/access/check", url.Values{"which": {"trouble"}}).has(t, 200, "Login check", " to go", "Logs in")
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
		v.get(page).has(t, 200, map[core.Trouble]string{core.TroubleLogin: "Fix the login", core.TroubleNoAnswer: "See what to do"}[trouble]).hasNot(t, "works again")
		v.get(page+"/access").has(t, 200, "Check access again")
		run := v.post("/access/check", url.Values{"machine": {list.Items[0].ID}}).has(t, 200)
		time.Sleep(20 * time.Millisecond)
		next := v.get(run.Path).has(t, 200, "Login check", "Works", "Scan this machine")
		next.hasNot(t, "Not scanned", "Nothing new")
		v.checkPage(next)
		if form := formOn(next, "/scans"); form.Get("m") != "some" || form.Get("machine") != list.Items[0].ID {
			t.Errorf("the button scans %v", form)
		}
		a := v.get(page).has(t, 200, "Scan now", "Not scanned", "The last scan failed, and the login works again")
		a.hasNot(t, "Fix the login", "See what to do")
		v.checkPage(a)
		v.get(page+"/access").has(t, 200, "Check again").hasNot(t, "has no name here", "Look at the error")
		v.get("/access").has(t, 200, "Works again: 1 machine", "an access check has got in since then", "Scan it again").hasNot(t, "Another problem")
		v.post(page+"/check", nil).has(t, 200)
		time.Sleep(20 * time.Millisecond)
		v.get(page).has(t, 200, "Scanned today").hasNot(t, "works again", "Not scanned")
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
	id := regexp.MustCompile(`/(?:credentials|settings/logins)/(\w{26})`).FindStringSubmatch(made.Path)[1]
	v.post("/credentials/"+id+"/delete", nil).has(t, 200, "The key fleet-2027 is deleted.")
	fleet := regexp.MustCompile(`href="(/(?:credentials|settings/logins)/\w{26})">fleet</a>`).FindStringSubmatch(v.get("/credentials").Body)[1]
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
	add := strings.TrimPrefix(run.Path, "/settings") + "/add"
	v.post(add, url.Values{"addr": {"192.168.8.99"}}).has(t, 400, "The search has not found 192.168.8.99.")
	v.post(add, url.Values{}).has(t, 200, "Nothing is selected.")
	form := url.Values{"addr": {"192.168.8.40", "192.168.8.77"}}
	v.post(add, form).has(t, 200, "Add 2 machines", "Account on the machines")
	form["name"], form["user"], form["do"] = []string{"canary", ""}, []string{"bad user"}, []string{"store"}
	v.post(add, form).has(t, 400, "Nothing was stored.", "192.168.8.40: An account name")
	form.Set("user", "provaset")
	v.post(add, form).has(t, 200, "2 machines were added.")
	v.post(strings.TrimPrefix(run.Path, "/settings")+"/cancel", nil).has(t, 200)
	// An address that nobody wants there is left out of every later search.
	run = v.post("/discovery", url.Values{"net": {"10.50.3.0/24"}, "port": {"22"}})
	for range 5 {
		v.get(run.Path)
	}
	of := strings.TrimPrefix(run.Path, "/settings")
	v.post(of+"/leave-out", url.Values{}).has(t, 200, "Nothing is selected.")
	v.post(of+"/leave-out", url.Values{"addr": {"10.50.3.99"}}).has(t, 400, "has not found 10.50.3.99")
	v.checkPage(v.post(of+"/leave-out", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "1 address is left out from now on.", "1 is left out from now on", "No later search tries to connect there."))
	v.checkPage(v.get("/discovery").has(t, 200, "3 addresses are left out", "10.50.3.77", "A machine that gets one of these addresses later is not found."))
	v.post("/discovery", url.Values{"net": {"10.50.3.0/24"}, "port": {"22"}})
	v.post("/discovery/take-back", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "10.50.3.77 is searched again.", "2 addresses are left out")
	v.post("/discovery/take-back", url.Values{"addr": {"10.50.3.77"}}).has(t, 200, "This address is not left out.")
	v.as("l.costa")
	v.get("/discovery").has(t, 403)
	v.post(of+"/leave-out", url.Values{"addr": {"10.50.3.40"}}).has(t, 403)
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get("/discovery").has(t, 200, "Discovery is switched off")
}

// TestProofOfKeysAndHostKeys: what needs a fresh proof of identity asks for the
// password and then goes on, and a private key never waits on that page.
func TestProofOfKeysAndHostKeys(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "m.okafor")
	key := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.30.0.13"}, "mname": {"db-replica-03"}})
	id := regexp.MustCompile(`machine=(\w{26})`).FindStringSubmatch(key.Path)[1]
	v.w.AgeProof()
	ask := v.post("/machines/"+id+"/key", url.Values{"key": {"new"}, "name": {"database-2027"}}).has(t, 403, "Enter your password again", "database-2027")
	form := url.Values{"pw": {demo.Password}}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(ask.Body, -1) {
		form.Add(m[1], strings.ReplaceAll(m[2], "&amp;", "&"))
	}
	v.post("/reauth", form).has(t, 200, "The key database-2027 is made.", "Run this on db-replica-03", "provaset-database-2027")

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
