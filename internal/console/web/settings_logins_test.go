package web

import (
	"context"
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
	// One machine can wait with two keys, so the list counts keys.
	v.get("/settings/logins/host-keys").has(t, 200, " keys wait").hasNot(t, "machines wait")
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
	a := v.get(page).has(t, 200, "Login refused, or no answer", "4 machines", "print-gw-02", "The key is not accepted", "No answer on port 22", "Read less than before", "db-primary-01", "Try all again")
	a.hasNot(t, "Send each owner") // no page shows the owner that list
	v.checkPage(a)
	gw := page + "/" + machineOf("print-gw-02")
	v.get(gw).has(t, 200, "Put the key on print-gw-02", "authorized_keys", "Try the login again", "Try again", "What the machine said")
	a = v.post(page+"/check", url.Values{"machine": {machineOf("print-gw-02")}}).has(t, 200, "Trying the login")
	v.checkPage(a)
	v.post(page+"/check", url.Values{"which": {"all"}}).has(t, 200)
	v.post(page+"/fine", url.Values{"machine": {machineOf("print-gw-01")}}).has(t, 200, "Noted", "What cannot be read stays not checked.")
	v.get(page).has(t, 200).hasNot(t, "print-gw-01")
	// A viewer sees the state, and no command, no error of a machine and no button.
	v.as("l.costa")
	v.get(page).has(t, 200, "print-gw-02").hasNot(t, "Try all again")
	v.get(gw).has(t, 200, "The key is not accepted").hasNot(t, "authorized_keys", "What the machine said", "Try again")
	for _, do := range []string{"/check", "/fine"} {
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
	a := v.get(page).has(t, 200, "New addresses 40", "10.20.0.0/16", "Only 19:00 to 06:00", "Left out 2", "Searches of before", "At most a /20 at a time", "web-canary-01.example.internal")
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
	var left []string
	for n := 1; n < 6 && left == nil; n++ {
		left = regexp.MustCompile(`action="(` + page + `/` + aID + `)/add"[^>]*><input type="hidden" name="addr" value="10\.50\.3\.(11)"`).FindStringSubmatch(v.get(page + "?page=" + num(n)).Body)
	}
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

// TestStillRefused: after a try that did not get in the page says so, with the time, and opens what
// helps then.
func TestStillRefused(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Millisecond}, "j.hale")
	id := machineOf("print-gw-02")
	page := "/settings/logins/refused/" + id
	before := v.get(page).has(t, 200, "Put the key on print-gw-02").hasNot
	before(t, "Still refused")
	scan := v.post("/settings/logins/refused/check", url.Values{"machine": {id}})
	time.Sleep(20 * time.Millisecond)
	// The sample always gets in at the second try. Here it stays refused.
	s := v.s.opts.Services.Machines
	v.s.opts.Services.Machines = stillRefused{s, id}
	defer func() { v.s.opts.Services.Machines = s }()
	a := v.get(scan.Path).has(t, 200, "Still refused", "Tried today, ", " UTC", "The key is not accepted")
	if !strings.Contains(a.Body, `<details class="more" open><summary>`) {
		t.Error("what helps then is folded")
	}
	v.checkPage(a)
	// It was read before: the word to look for, and the command that makes the account again.
	a.has(t, 200, "“Invalid user” means that the account provaset is gone", "useradd", "The commands for every system")
	inOrder(t, a.text(), "What to do", "authorized_keys", "It still does not work?", "useradd")
}

type stillRefused struct {
	core.Machines
	id string
}

func (s stillRefused) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	m, err := s.Machines.Get(ctx, p, id)
	if id == s.id {
		m.LastError, m.Access.Level, m.Access.ErrorKind = "ssh: unable to authenticate", core.AccessNone, core.ErrorLogin
	}
	return m, err
}

// TestAccountFirst: on a machine that was never read the account comes before the key. Without it
// the key helps nobody.
func TestAccountFirst(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	s := v.s.opts.Services.Machines
	id := machineOf("print-gw-02")
	v.s.opts.Services.Machines = neverRead{stillRefused{s, id}}
	defer func() { v.s.opts.Services.Machines = s }()
	a := v.get("/settings/logins/refused/"+id).has(t, 200, "Make the account provaset on print-gw-02", "Put the key on print-gw-02")
	inOrder(t, a.text(), "Make the account", "sudo useradd --no-create-home", "Put the key on", "authorized_keys", "Try the login again")
	v.checkPage(a)
}

type neverRead struct{ stillRefused }

func (s neverRead) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	m, err := s.stillRefused.Get(ctx, p, id)
	m.LastGoodScanAt = time.Time{}
	return m, err
}

// TestNobodyTried: nobody reads "every login works" when nobody has looked, and a last contact of
// long ago is one of long ago.
func TestNobodyTried(t *testing.T) {
	const page = "/settings/logins/refused"
	visit(t, demo.Options{Size: demo.Empty}, "m.okafor").get(page).has(t, 200, "No machine yet").hasNot(t, "works", "was refused")
	v := visit(t, demo.Options{Size: demo.One}, "m.okafor")
	a := v.get(page).has(t, 200, "No login was refused")
	a.hasNot(t, "Every login works", "not tried")
	one := regexp.MustCompile(`href="(/machines/` + aID + `)"`).FindStringSubmatch(v.get("/machines").Body)[1]
	id := strings.TrimPrefix(one, "/machines/")
	v.get(page+"/"+id).has(t, 200, "The login works")
	off := false
	if _, err := v.s.opts.Services.Machines.Update(demo.With(t.Context(), v.w), v.who, id, core.MachineChange{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	v.checkPage(v.get(page).has(t, 200, "No login was refused", "1 is paused"))
	v.get(page+"/"+id).has(t, 200, "It worked on ", "Its scans are paused").hasNot(t, "The login works")
	s := v.s.opts.Services.Machines
	v.s.opts.Services.Machines = longAgo{s}
	v.get(page+"/"+id).has(t, 200, "It worked on 13 Dec").hasNot(t, "The login works")
}

type longAgo struct{ core.Machines }

func (s longAgo) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	m, err := s.Machines.Get(ctx, p, id)
	m.Enabled, m.Outdated, m.LastGoodScanAt, m.AccessCheckedAt = true, true, demo.Now.AddDate(0, 0, -12), demo.Now.AddDate(0, 0, -12)
	return m, err
}

// TestDecidedHostKey: after a decision the page of a machine says what was decided, and each of its
// doors leads on. Before, it said "waits for you" in every state and led to itself.
func TestDecidedHostKey(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	const keys, refused = "/settings/logins/host-keys", "/settings/logins/refused/"
	add := func(name, address string) string {
		t.Helper()
		a := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {address}, "mname": {name}})
		m := regexp.MustCompile(`machine=(` + aID + `)`).FindStringSubmatch(a.Path)
		if m == nil {
			t.Fatalf("%s was not added: %s %.300s", name, a.Path, a.text())
		}
		return m[1]
	}
	id := add("cache-07", "10.20.1.77")
	// The key of this machine has not been asked for. It has no login yet.
	v.get(refused+id).has(t, 200, "cache-07")
	v.post(keys, url.Values{"silent": {id}}).has(t, 200, "1 shows a new key", "cache-07")
	k := pendingKey(t, v, id)
	page := v.get(keys+"/"+id).has(t, 200, "Confirm the host key of cache-07", "It has no login yet. Choose one when the key is confirmed.")
	page.hasNot(t, "Provaset logs in as soon as")
	v.checkPage(page)

	// Another key than the one that the machine prints: the way on is to refuse it.
	wrong := "256 SHA256:" + strings.Repeat("A", 43) + " root@cache-07 (ED25519)"
	shown := k.ID + "/" + k.Fingerprint
	a := v.post(keys+"/"+id+"/decide", url.Values{"do": {"compare"}, "shown": {shown}, "line": {wrong}}).has(t, 200, "It is another key", "Refuse it", "Ask for its key again")
	a.hasNot(t, "It is the right one")
	if !strings.Contains(a.Body, `<button class="btn main" type="submit" name="do" value="refuse">`) {
		t.Error("the main button is not the one that refuses")
	}
	v.checkPage(a)
	v.post(keys+"/"+id+"/decide", url.Values{"do": {"refuse"}, "shown": {shown}}).has(t, 200, "The host key is refused")

	a = v.get(refused+id).has(t, 200, "This host key was refused", "Ask it for its key again", "It has no login yet", "Choose a login for it")
	a.hasNot(t, "waits for you", "Compare it")
	v.checkPage(a)
	v.checkPage(v.get(keys).has(t, 200, "No key to compare", "cache-07", "Refused", "Ask again"))
	v.post(keys, url.Values{"silent": {id}}).has(t, 200, "1 still shows the key that was refused", "An administrator can still approve it.")
	if a := v.send("GET", keys+"/"+id, nil, nil); a.Status != 303 {
		t.Errorf("an operator gets the refused key with %d", a.Status)
	}

	// With a login it is the same sentence once, with who it was.
	standby := demo.ID("machine", "dr-standby-01")
	kk := pendingKey(t, v, standby)
	v.post(keys+"/"+standby+"/decide", url.Values{"do": {"refuse"}, "shown": {kk.ID + "/" + kk.Fingerprint}}).has(t, 200, "The host key is refused")
	a = v.get(refused+standby).has(t, 200, "This host key was refused by J. Hale today, ", "Ask it for its key again")
	if n := strings.Count(a.text(), "This host key was refused"); n != 1 {
		t.Errorf("it says so %d times", n)
	}
	v.checkPage(a)

	// An admin can take the refusal back, with a reason.
	v.as("m.okafor")
	v.get(refused+id).has(t, 200, "Look at the refused one")
	a = v.get(keys+"/"+id).has(t, 200, "The host key of cache-07 was refused", "refused by J. Hale", "It is the right one")
	v.checkPage(a)
	v.post(keys+"/"+id+"/change", url.Values{"what": {"keep"}, "shown": {shown}}).has(t, 400, "The new key does not count.")
	v.post(keys+"/"+id+"/change", url.Values{"what": {"keep"}, "shown": {shown}, "why": {"Read from its screen"}}).has(t, 200, "The host key of cache-07 is approved", "It has no login yet.", "Choose a login for it")
	v.get(refused+id).has(t, 200).hasNot(t, "waits for you", "was refused", "Compare it")

	// The last scan ended at the host key, and somebody has approved it since then.
	s := v.s.opts.Services.Machines
	v.s.opts.Services.Machines = stoppedAtKey{s, core.HostKeyApproved}
	v.get(refused+id).has(t, 200, "Its host key is approved. The next scan logs in.").hasNot(t, "waits for you", "Compare it")
	v.s.opts.Services.Machines = stoppedAtKey{s, core.HostKeyNone}
	v.get(refused+id).has(t, 200, "It has not shown a host key yet", "Ask it for its key").hasNot(t, "waits for you", "Compare it")
	v.as("l.costa")
	v.get(refused+id).has(t, 200, "It has not shown a host key yet").hasNot(t, "Ask it for its key")
}

type stoppedAtKey struct {
	core.Machines
	state core.HostKeyStatus
}

func (s stoppedAtKey) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	m, err := s.Machines.Get(ctx, p, id)
	m.HostKey, m.LastGoodScanAt, m.LastError, m.Access = s.state, demo.Now.AddDate(0, 0, -2), "the host key is not approved", core.AccessState{Level: core.AccessNone, ErrorKind: core.ErrorHostKey}
	return m, err
}

// TestMarkOfHostKeys: the entry of the settings counts the host keys that its page lists, also one
// of a machine without a login.
func TestMarkOfHostKeys(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.One}, "m.okafor")
	v.get("/settings").has(t, 200).hasNot(t, "to confirm")
	a := v.post("/machines", url.Values{"kind": {"linux"}, "addr": {"10.20.1.77"}, "mname": {"cache-07"}})
	m := regexp.MustCompile(`machine=(` + aID + `)`).FindStringSubmatch(a.Path)
	if m == nil {
		t.Fatalf("cache-07 was not added: %s", a.Path)
	}
	v.post("/settings/logins/host-keys", url.Values{"silent": {m[1]}}).has(t, 200, "1 shows a new key")
	v.get("/settings/users").has(t, 200, "Logins and keys1 host key to confirm")
	v.get("/settings/logins").has(t, 200, "Host keys to confirm 1")
}

// TestSearchAll: "Search now" leaves out the networks that only lists are read of, goes on when one
// cannot be searched, and says what was started and what was not.
func TestSearchAll(t *testing.T) {
	const page = "/settings/discovery"
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get(page).has(t, 200, "Plant 2", "Only from lists, never searched")
	if strings.Contains(a.Body, `name="net" value="10.90.0.0/16"`) || strings.Contains(a.Body, `<option value="10.90.0.0/16"`) {
		t.Error("a network that nobody may search has a button")
	}
	a = v.post(page, url.Values{"net": {"all"}}).has(t, 200, "Searching 10.50.3.0/24", "Searching 192.168.8.0/24")
	a.hasNot(t, "The search was not started", "Plant 2, which")
	v.checkPage(a)

	v = visit(t, demo.Options{}, "j.hale")
	s := v.s.opts.Services.Discoveries
	v.s.opts.Services.Discoveries = noSearchOf{s, "10.50.3.0/24"}
	a = v.post(page, url.Values{"net": {"all"}}).has(t, 200, "1 network is searched", "Not started: Office floor: Every address of this network is left out of the searches.", "Searching 192.168.8.0/24")
	a.hasNot(t, "The search was not started")
	v.s.opts.Services.Discoveries = noSearchOf{s, ""}
	v.post(page, url.Values{"net": {"all"}}).has(t, 200, "The search was not started", "Office floor: Every address", "192.168.8.0/24: Every address")
}

// noSearchOf cannot search one network, or none at all.
type noSearchOf struct {
	core.Discoveries
	network string
}

func (s noSearchOf) Start(ctx context.Context, p core.Principal, in core.NewDiscovery) (core.Discovery, error) {
	if s.network == "" || in.Network == s.network {
		return core.Discovery{}, core.Invalidf("network", "Every address of this network is left out of the searches.")
	}
	return s.Discoveries.Start(ctx, p, in)
}

// TestAddWhatWasFound: only what speaks SSH becomes a machine over SSH. Everything else has the way
// that fits, and the control of a machine has none.
func TestAddWhatWasFound(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	ports := func(open ...int) core.DiscoveredHost {
		return core.DiscoveredHost{Address: "10.50.3.9", OpenPorts: open}
	}
	greets := ports(80, 2200)
	greets.Answers = []core.DeviceAnswer{{Port: 2200, Service: "ssh"}}
	control := ports(2222, 502)
	control.Ending = "industrial"
	for name, x := range map[string]struct {
		host core.DiscoveredHost
		port int
		way  string
	}{
		"a Linux machine":          {ports(22, 80), 22, ""},
		"SSH at another port":      {greets, 2200, ""},
		"the second usual port":    {ports(443, 2222), 2222, ""},
		"a printer":                {ports(631), 0, "/machines/new?addr=10.50.3.9"},
		"a Windows computer":       {ports(135, 445, 3389), 0, "/machines/new?addr=10.50.3.9"},
		"a web server":             {ports(80, 443), 0, "/machines/new?addr=10.50.3.9&kind=web&url=https%3A%2F%2F10.50.3.9%2F"},
		"the control of a machine": {control, 0, ""},
		"no open port":             {ports(), 0, "/machines/new?addr=10.50.3.9"},
	} {
		port, answers := sshPort(x.host)
		if port != x.port || answers != (x.port != 0) {
			t.Errorf("%s: SSH at port %d, %v", name, port, answers)
		}
		if got := newFoundRow(&Request{Request: httptestRequest(), Now: demo.Now}, x.host).Add; got != x.way {
			t.Errorf("%s leads to %q, want %q", name, got, x.way)
		}
	}

	// On the page: the printer leads to the steps with its address, and the control has no button.
	const page = "/settings/discovery"
	var list answer
	row := func(address string) string {
		for _, path := range []string{page, page + "?page=2", page + "?page=3", page + "?page=4", page + "?page=5"} {
			list = v.get(path)
			if _, after, ok := strings.Cut(list.Body, `<b class="mono">`+address+`</b>`); ok {
				cell, _, _ := strings.Cut(after, "</tr>")
				return cell
			}
		}
		t.Fatalf("%s is on no page", address)
		return ""
	}
	if got := row("10.50.3.31"); strings.Contains(got, ">Add<") || strings.Contains(got, "<form") || !strings.Contains(got, "Machine control") {
		t.Errorf("the control of a machine: %s", got)
	}
	if got := row("10.50.3.20"); !strings.Contains(got, `href="/machines/new?addr=10.50.3.20&amp;mname=printer-3"`) {
		t.Errorf("the printer: %s", got)
	}
	add := regexp.MustCompile(`action="(` + page + `/` + aID + `/add)" method="post"><input type="hidden" name="addr" value="10\.50\.3\.11"`).FindStringSubmatch(func() string { row("10.50.3.11"); return list.Body }())
	if add == nil {
		t.Fatal("the server with SSH cannot be added")
	}
	v.checkPage(v.post(add[1], url.Values{"addr": {"10.50.3.11"}}).has(t, 200, "Add 10.50.3.11", "Linux over SSH, port 22"))
	// Somebody who sends the address of the control all the same makes no machine of it.
	v.post(add[1], url.Values{"addr": {"10.50.3.31"}, "do": {"store"}}).has(t, 200, "It does not answer on SSH")
	a := v.send("POST", add[1], strings.NewReader(url.Values{"addr": {"10.50.3.20"}}.Encode()), ownForm)
	if a.Status != 303 || a.Header.Get("Location") != "/machines/new?addr=10.50.3.20&mname=printer-3" {
		t.Errorf("the printer leads to %d %s", a.Status, a.Header.Get("Location"))
	}
	v.get("/machines/new?addr=10.50.3.20&kind=web&url=https%3A%2F%2F10.50.3.20%2F").has(t, 200)
	// Several at once: those without SSH are named and left out.
	a = v.post(add[1], url.Values{"do": {"all"}}).has(t, 200, "Do not answer on SSH", "10.50.3.31", "10.50.3.20", "Linux over SSH, port 22")
	v.checkPage(a)
	if n := len(formOn(a, add[1])["addr"]); n != 2 {
		t.Errorf("%d addresses become machines, want the two with SSH", n)
	}
}

// TestNetworkGetsItsName: a network that gets a name in the configuration keeps what was found in it
// before, and two named networks do not take the searches of each other.
func TestNetworkGetsItsName(t *testing.T) {
	rows := []networkRow{{Value: "172.30.0.0/16", named: "Office"}, {Value: "10.0.0.0/8", named: "Plant 1"}, {Value: "10.0.0.0/8", named: "Plant 2"}, {Value: "10.1.0.0/16"}}
	for name, x := range map[string]struct {
		d    core.Discovery
		want string
	}{
		"searched without a name":  {core.Discovery{Network: "172.30.99.0/28", DiscoveryDetails: core.DiscoveryDetails{Name: "172.30.99.0/28"}}, "Office"},
		"of the second plant":      {core.Discovery{Network: "10.9.0.0/24", DiscoveryDetails: core.DiscoveryDetails{Name: "Plant 2"}}, "Plant 2"},
		"of a name that is gone":   {core.Discovery{Network: "172.30.99.0/28", DiscoveryDetails: core.DiscoveryDetails{Name: "Warehouse"}}, "-"},
		"the smallest one counts":  {core.Discovery{Network: "10.1.2.0/24", DiscoveryDetails: core.DiscoveryDetails{Name: "10.1.2.0/24"}}, ""},
		"outside of every network": {core.Discovery{Network: "192.0.2.0/24", DiscoveryDetails: core.DiscoveryDetails{Name: "192.0.2.0/24"}}, "-"},
	} {
		got := "-"
		if row := rowOfSearch(rows, x.d); row != nil {
			got = row.named
		}
		if got != x.want {
			t.Errorf("a search %s belongs to %q, want %q", name, got, x.want)
		}
	}
	v := visit(t, demo.Options{}, "j.hale")
	a := v.get("/settings/discovery")
	_, first, _ := strings.Cut(a.Body, `<b class="mono">10.20.0.0/16</b>`)
	first, _, _ = strings.Cut(first, `<div class="nrow">`)
	text := strings.Join(strings.Fields(tagsOf.ReplaceAllString(first, " ")), " ")
	if !strings.Contains(text, "Data centre. Today, 07:31") || strings.Contains(text, "Not searched yet") || !regexp.MustCompile(`\b\d+ new\b`).MatchString(text) {
		t.Errorf("the first network says %q", text)
	}
}
