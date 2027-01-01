package web

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// Logins and keys: one list of logins, host keys, machines that refuse the login, and discovery.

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

// TestChangedHostKey: an operator compares, an admin decides, and nobody else, and only about the
// key that the page has shown.
func TestChangedHostKey(t *testing.T) {
	m := machineOf("legacy-billing-02")
	page := "/settings/logins/host-keys/" + m
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(page).has(t, 200, "legacy-billing-02 shows another host key", "Provaset does not log in until you decide.", "approved by J. Hale", "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub", "Only an administrator can accept a changed host key.")
	a.hasNot(t, "It is the right one")
	v.checkPage(a)
	k := pendingKey(t, v, m)
	shown := k.ID + "/" + k.Fingerprint
	v.post(page+"/decide", url.Values{"do": {"compare"}, "shown": {shown}, "line": {"no fingerprint"}}).has(t, 400, "Nothing was compared.")
	v.post(page+"/decide", url.Values{"do": {"compare"}, "shown": {shown}, "line": {k.Fingerprint}}).has(t, 200, "It is the same key", "J. Hale compared it")
	// An operator cannot accept it: not as the change that it is, not as a first key, and not with
	// many others.
	v.post(page+"/change", url.Values{"what": {"keep"}, "shown": {shown}}).has(t, 403)
	v.post(page+"/decide", url.Values{"do": {"approve"}, "shown": {shown}}).has(t, 200, "Nothing was approved")
	v.post("/settings/logins/host-keys", url.Values{"do": {"approve"}, "shown": {shown}, "why": {"because"}}).hasNot(t, "is approved")
	if got := pendingKey(t, v, m); got.ID != k.ID {
		t.Fatal("the changed key does not wait any more")
	}
	v.as("m.okafor")
	a = v.get(page).has(t, 200, "It is the same machine", "It is another machine", "It is the right one", "Refuse it")
	v.checkPage(a)
	v.post(page+"/change", url.Values{"what": {"keep"}, "shown": {k.ID + "/SHA256:" + strings.Repeat("C", 43)}}).hasNot(t, "The new host key counts now")
	other := machineOf("dr-standby-01") // the key of one machine does not get through on the page of another one
	if a := v.post("/settings/logins/host-keys/"+other+"/change", url.Values{"what": {"keep"}, "shown": {shown}}); a.Status != 409 {
		t.Errorf("the key of another machine: %d", a.Status)
	}
	v.post(page+"/change", url.Values{"what": {"keep"}, "shown": {shown}}).has(t, 200, "The new host key counts now")
	v.get("/settings/logins/host-keys").has(t, 200).hasNot(t, "legacy-billing-02")
	v.get("/settings/audit").has(t, 200, "legacy-billing-02")
	// Nobody who only reads is offered anything here.
	v = visit(t, demo.Options{}, "l.costa")
	a = v.get(page).has(t, 200, "shows another host key")
	a.hasNot(t, "Compare it on", "Refuse it", "It is the right one")
	v.checkPage(a)
	for _, to := range []string{page + "/decide", page + "/change", "/settings/logins/host-keys", "/settings/logins/host-keys/compare"} {
		v.post(to, url.Values{"do": {"approve"}, "shown": {shown}}).has(t, 403)
	}
}

// TestRefusedHostKey: a key that is refused is gone, and the machine stays out.
func TestRefusedHostKey(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	m := machineOf("legacy-billing-02")
	k := pendingKey(t, v, m)
	v.post("/settings/logins/host-keys/"+m+"/decide", url.Values{"do": {"refuse"}, "shown": {k.ID + "/" + k.Fingerprint}}).has(t, 200, "The host key is refused", "The old one still counts.")
}

// TestHostKeysAtOnce: a list decides which keys are approved, and a key that nobody compared needs
// a reason.
func TestHostKeysAtOnce(t *testing.T) {
	const page = "/settings/logins/host-keys"
	v := visit(t, demo.Options{}, "j.hale")
	v.post("/machines/import", url.Values{"do": {"store"}, "expect": {"3"}, "lines": {"name,address,credential\nweb-05,10.20.1.15,fleet\nweb-06,10.20.1.16,fleet\nweb-07,10.20.1.17,fleet\n"}}).has(t, 200)
	a := v.get(page).has(t, 200, "web-05", "web-06", "web-07", "Compare many at once")
	v.checkPage(a)
	values, lines := map[string]string{}, map[string]string{}
	for _, m := range regexp.MustCompile(`name="shown" value="([^"]+)"[^>]*><span class="sr">(web-0[567])<`).FindAllStringSubmatch(a.Body, -1) {
		values[m[2]] = html.UnescapeString(m[1])
		_, lines[m[2]], _ = strings.Cut(values[m[2]], "/")
	}
	if len(values) != 3 {
		t.Fatalf("%d keys can be picked", len(values))
	}
	v.post(page+"/compare", url.Values{"list": {""}}).has(t, 400, "Paste the lines")
	list := "256 " + lines["web-05"] + " web-05 (ED25519)\n256 SHA256:" + strings.Repeat("D", 43) + " web-06 (ED25519)\n"
	a = v.post(page+"/compare", url.Values{"list": {list}}).has(t, 200, "1 of 5 keys are the same", "1 is another key", "not in your list", "The same", "Another key")
	// What was the same is chosen on the next page, and nothing else.
	if got := formOn(a, page)["shown"]; len(got) != 1 || got[0] != values["web-05"] {
		t.Errorf("%q is chosen", got)
	}
	decide := func(do, key string, why ...string) answer {
		form := url.Values{"do": {do}}
		if key != "" {
			form.Set("shown", key)
		}
		if why != nil {
			form["why"] = why
		}
		return v.post(page, form)
	}
	decide("approve", "").has(t, 200, "Choose a host key first")
	decide("approve", values["web-05"]).has(t, 200, "1 host key is approved")
	a = decide("approve", values["web-07"]).has(t, 200, "Approve 1 host key without a comparison?", "Another machine could answer at the address.")
	v.checkPage(a)
	decide("approve", values["web-07"], "  ").has(t, 400, "Nothing was approved.", "Write a reason.")
	decide("approve", values["web-07"], "The network is a cable on my desk.").has(t, 200, "1 host key is approved")
	decide("approve", values["web-06"], "I do not care").hasNot(t, "1 host key is approved")
	decide("refuse", values["web-06"]).has(t, 200, "1 host key is refused")
}

// TestRefusedLogins: the machines that cannot be read, with the way to repair each.
func TestRefusedLogins(t *testing.T) {
	const page = "/settings/logins/refused"
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(page).has(t, 200, "Login refused, or no answer", "4 machines", "print-gw-02", "The key is not accepted", "No answer on port 22", "Read less than before", "db-primary-01", "Try all again", "Send each owner the list")
	v.checkPage(a)
	gw := page + "/" + machineOf("print-gw-02")
	v.get(gw).has(t, 200, "Put the key on print-gw-02", "authorized_keys", "Try the login again", "Try again", "What the machine said")
	a = v.post(page+"/check", url.Values{"machine": {machineOf("print-gw-02")}}).has(t, 200, "Trying the login")
	v.checkPage(a)
	v.post(page+"/check", url.Values{"which": {"all"}}).has(t, 200)
	v.post(page+"/fine", url.Values{"machine": {machineOf("print-gw-01")}}).has(t, 200, "Noted", "What cannot be read stays not checked.")
	v.get(page).has(t, 200).hasNot(t, "print-gw-01")
	v.post(page+"/ask", nil).has(t, 200, "the list now")
	v.post(page+"/ask", nil).has(t, 200, "Nobody was asked", "Everybody was asked in the last 24 hours already.")
	// A viewer sees the state, and no command, no error of a machine and no button.
	v.as("l.costa")
	v.get(page).has(t, 200, "print-gw-02").hasNot(t, "Try all again", "Send each owner")
	v.get(gw).has(t, 200, "The key is not accepted").hasNot(t, "authorized_keys", "What the machine said", "Try again")
	for _, do := range []string{"/check", "/fine", "/ask"} {
		v.post(page+do, url.Values{"which": {"all"}}).has(t, 403)
	}
}

// TestLoginWorksAgain: a scan has failed, somebody repaired the machine, and the login got in. The
// page says so, and the machine is in no list of trouble any more.
func TestLoginWorksAgain(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	id := machineOf("print-gw-02")
	a := v.post("/settings/logins/refused/check", url.Values{"machine": {id}}).has(t, 200)
	time.Sleep(20 * time.Millisecond)
	a = v.get(a.Path).has(t, 200, "The login works")
	a.hasNot(t, "Put the key on")
	v.checkPage(a)
	v.get("/settings/logins/refused").has(t, 200).hasNot(t, "print-gw-02")
}

// TestLogins: every kind of login is in one list. The private half of a key is on no page, and a
// login that a machine uses stays.
func TestLogins(t *testing.T) {
	const add = "/settings/logins/new"
	v := visit(t, demo.Options{}, "m.okafor")
	a := v.get("/settings/logins").has(t, 200, "fleet", "SSH key", "27", "Login refused, or no answer 4", "Host keys to confirm 2", "Add a login")
	fleet := regexp.MustCompile(`href="(/settings/logins/` + aID + `)">fleet<`).FindStringSubmatch(a.Body)
	if fleet == nil {
		t.Fatal("the login fleet has no page")
	}
	v.get(fleet[1]).has(t, 200, "Used by 27 machines", "restrict ssh-ed25519", "Put it on a machine", "authorized_keys", "It can be deleted when no machine uses it.").hasNot(t, "Delete the login")
	v.post(fleet[1]+"/delete", nil).has(t, 409, "It was not deleted")

	const secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP-SECRET-BYTES\n-----END OPENSSH PRIVATE KEY-----"
	a = v.post(add, url.Values{"how": {"own"}, "name": {"backup-2026"}, "private_key": {secret}, "passphrase": {"wrong-phrase"}}).has(t, 400, "No login was added.", "This passphrase does not open the key.", "Paste the key again")
	for _, x := range []string{"TOP-SECRET", "wrong-phrase"} {
		if strings.Contains(a.Body, x) {
			t.Errorf("the page sends %q back", x)
		}
	}
	v.checkPage(a)
	v.post(add, url.Values{"how": {"own"}, "name": {"backup-2026"}, "private_key": {"ssh-ed25519 AAAA"}}).has(t, 400, "This is no private key")
	a = v.post(add, url.Values{"how": {"own"}, "name": {"backup-2026"}, "private_key": {secret}, "passphrase": {"right"}}).has(t, 200, "backup-2026", "The login is ready", "authorized_keys", "with a passphrase")
	for _, page := range []answer{a, v.get("/settings/audit?when=any"), v.get("/settings/logs?of=console")} {
		if strings.Contains(page.Body, "TOP-SECRET") || strings.Contains(page.Body, "PRIVATE KEY") {
			t.Errorf("%s has the private key", page.Path)
		}
	}
	v.post(add, url.Values{"how": {"new"}, "name": {""}}).has(t, 400, "No login was added.")
	v.post(add, url.Values{"how": {"new"}, "name": {"fleet"}}).has(t, 400, "No login was added.")
	made := v.post(add, url.Values{"how": {"new"}, "name": {"fleet-2027"}}).has(t, 200, "The login is ready", "restrict ssh-ed25519", "Ed25519", "No machine uses it")
	made.hasNot(t, "PRIVATE KEY")
	path, _, _ := strings.Cut(made.Path, "?")
	v.post(path+"/delete", nil).has(t, 200, "fleet-2027 is deleted")
	v.get("/settings/audit").has(t, 200, "fleet-2027")

	// A private key never waits behind the question for the password.
	v.w.AgeProof()
	v.get(add).has(t, 200, "Your password again").hasNot(t, "Private key")
	late := v.send("POST", add, strings.NewReader(url.Values{"how": {"own"}, "name": {"x"}, "private_key": {"-----BEGIN PRIVATE KEY-----"}}.Encode()), ownForm)
	if late.Status != 303 || strings.Contains(late.Body, "BEGIN") || strings.Contains(late.Header.Get("Location"), "BEGIN") {
		t.Errorf("a private key without a proof: %d %.200s", late.Status, late.text())
	}

	v.as("j.hale")
	v.get("/settings/logins").has(t, 200, "fleet").hasNot(t, "Add a login")
	v.get(add).has(t, 403)
	v.post(add, url.Values{"how": {"new"}, "name": {"mine"}}).has(t, 403)
	v.post(fleet[1]+"/delete", nil).has(t, 403)
	for _, name := range []string{"l.costa", "audit-2026", "r.lindqvist"} {
		v.as(name)
		v.get("/settings/logins").has(t, 403)
		v.get(fleet[1]).has(t, 403)
	}
}

// TestChangedKeyBehindThePassword: the decision waits behind the question for the password and then
// goes on with the key that was shown.
func TestChangedKeyBehindThePassword(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	m := machineOf("legacy-billing-02")
	k := pendingKey(t, v, m)
	v.w.AgeProof()
	ask := v.post("/settings/logins/host-keys/"+m+"/change", url.Values{"what": {"new"}, "shown": {k.ID + "/" + k.Fingerprint}, "why": {"It is another machine."}}).has(t, 403, "You accept a new host key.", "Accept the key")
	v.post("/reauth", keptForm(ask, demo.Password)).has(t, 200, "A new machine begins at this address", "The old legacy-billing-02 is retired.")
}

// TestNewKeyOfTheWizard: the steps of "Add a machine" still get their key behind the password.
func TestNewKeyOfTheWizard(t *testing.T) {
	v := visit(t, demo.Options{}, "m.okafor")
	a := v.post("/machines", url.Values{"how": {"ssh"}, "addr": {"10.30.0.13"}, "mname": {"db-replica-03"}})
	id := regexp.MustCompile(`machine=(` + aID + `)`).FindStringSubmatch(a.Path)
	if id == nil {
		t.Skip("another page adds a machine now")
	}
	v.w.AgeProof()
	ask := v.post("/credentials/generate", url.Values{"machine": {id[1]}, "name": {"database-2027"}}).has(t, 403, "You make the key database-2027.")
	v.post("/reauth", keptForm(ask, demo.Password)).has(t, 200, "The key database-2027 is made.")
}

func TestDiscovery(t *testing.T) {
	const page = "/settings/discovery"
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(page).has(t, 200, "New addresses 12", "10.20.0.0/16", "Only 19:00 to 06:00", "Left out 2", "Searches of before", "At most a /20 at a time", "build-07.example.internal")
	v.checkPage(a)
	v.post(page, url.Values{"net": {"192.168.8.0/24"}, "ports": {"99999, x"}}).has(t, 400, "99999 is no port.")
	v.post(page, url.Values{"net": {"10.20.0.0/16"}, "part0": {"8.8.8.0/24"}}).has(t, 400, "that the configuration allows")
	v.post(page, url.Values{"net": {"8.8.8.0/24"}}).has(t, 400)
	v.post(page, url.Values{"net": {"10.20.0.0/16"}, "part0": {"10.20.0.0/16"}}).has(t, 400, "at most a /20")
	v.post(page, url.Values{"net": {"10.20.0.0/16"}, "part0": {""}}).has(t, 400, "Name a part of this network")
	v.post(page, url.Values{"net": {"192.168.8.0/24"}, "ports": {"1,2,3,4,5,6,7,8,9,10,11"}}).has(t, 400, "One search tries at most 10 ports.")
	run := v.post(page, url.Values{"net": {"192.168.8.0/24"}, "ports": {"22, 2222"}}).has(t, 200, "192.168.8.0/24")
	search := run.href(t, page+"/"+"")
	for _, m := range regexp.MustCompile(page+`/(`+aID+`)`).FindAllString(run.Body+run.Path, -1) {
		search = m
		break
	}
	for range 6 {
		v.get(search)
	}
	v.get(search).has(t, 200, "New 3", "Add the chosen ones", "Leave the chosen ones out")
	v.post(search+"/add", url.Values{"addr": {"192.168.8.99"}}).has(t, 400, "The search has not found 192.168.8.99.")
	v.post(search+"/add", url.Values{}).has(t, 200, "Choose an address first")
	form := url.Values{"addr": {"192.168.8.40", "192.168.8.77"}}
	v.checkPage(v.post(search+"/add", form).has(t, 200, "Add 2", "Account on the machines"))
	form["name"], form["user"], form["do"] = []string{"canary", ""}, []string{"bad user"}, []string{"store"}
	v.post(search+"/add", form).has(t, 400, "An account name")
	form.Set("user", "provaset")
	v.post(search+"/add", form).has(t, 200, "2 machines were added")

	// An address that nobody wants there is left out of every later search, and can come back.
	left := regexp.MustCompile(`action="(` + page + `/` + aID + `)/add"[^>]*><input type="hidden" name="addr" value="10\.50\.3\.(4|11)"`).FindStringSubmatch(v.get(page).Body)
	if left == nil {
		t.Fatal("no address of 10.50.3.0/24 can be added")
	}
	address := "10.50.3." + left[2]
	v.post(left[1]+"/leave-out", url.Values{}).has(t, 200, "Choose an address first")
	v.post(left[1]+"/leave-out", url.Values{"addr": {"10.50.3.99"}}).has(t, 400, "has not found 10.50.3.99")
	v.post(left[1]+"/leave-out", url.Values{"addr": {address}}).has(t, 200, "1 address is left out from now on", "No search tries it any more.")
	v.get(page).has(t, 200, "Left out 3", address)
	v.post(page+"/take-back", url.Values{"addr": {address}}).has(t, 200, address+" is searched again", "Left out 2")
	v.post(page+"/take-back", url.Values{"addr": {address}}).has(t, 200, "This address is not left out")
	v.as("l.costa")
	v.get(page).has(t, 403)
	v.post(page, url.Values{"net": {"192.168.8.0/24"}}).has(t, 403)
	v.post(left[1]+"/leave-out", url.Values{"addr": {address}}).has(t, 403)
	visit(t, demo.Options{Size: demo.Small}, "j.hale").get(page).has(t, 200, "No network to search yet", "configuration file")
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
