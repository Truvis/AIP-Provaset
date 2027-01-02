package console

import (
	"net/url"
	"strings"

	"golang.org/x/crypto/ssh"
)

// attackDataAndAccess switches the links to threat reports off and on, and sends each owner the list of
// machines that cannot be read.
func (w *tour) attackDataAndAccess() {
	c := w.c
	const content, refused = "/settings/content", "/settings/logins/refused"
	c.page("/settings/attacks", "Sources", "Threat reports").submit(content+"/threat-reports", url.Values{"threat_reports": {}}, 303, content).follow("Threat reports are off").
		submit(content+"/threat-reports", url.Values{"threat_reports": {"on"}}, 303, content).follow("Threat reports are on")
	c.page("/access", "Send each owner the list").submit(refused+"/ask", nil, 303, refused)
}

// changedHostKey lets a machine show another key.
func (w *tour) changedHostKey() {
	t, c := w.t, w.c
	e, sshID := w.e, w.sshID
	// The machine shows another host key: an admin decides.
	e.target.change()
	eventually(t, "all scans to end", w.idle)
	const logins = "/settings/logins"
	c.page(logins+"/refused/"+sshID).submit(logins+"/refused/check", nil, 303, logins+"/refused/"+sshID)
	eventually(t, "the refused login", w.idle)
	c.page("/machines/"+sshID, "It shows another host key than the one you confirmed", "Compare the keys")
	c.page(logins+"/refused/"+sshID, "It shows another host key", "Compare it")
	c.page("/", "db-replica-03", "Its host key has changed")
	c.page("/settings", "A host key has changed")
	c.page(logins+"/host-keys", "db-replica-03", "Changed today")
	page := logins + "/host-keys/" + sshID
	changed := c.page("/machines/"+sshID+"/host-key", "db-replica-03 shows another host key", "Until ", "Since today")
	shown := changed.find(`name="shown" value="([^"]+)"`)
	waiting, fingerprint, _ := strings.Cut(shown, "/")
	if fingerprint != ssh.FingerprintSHA256(e.target.key.PublicKey()) {
		t.Fatalf("the changed key: %s", changed.main())
	}
	// The way of a first key does not lead around the admin.
	if a := c.send("POST", "/host-keys/"+waiting+"/approve", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"fingerprint": {fingerprint}, "by": {"hand"}}.Encode())); a.status != 409 {
		t.Errorf("a changed key as a first one: %d %s", a.status, a.main())
	}
	if a := c.send("POST", page+"/decide", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"shown": {shown}, "do": {"approve"}}.Encode())); a.status != 303 || !strings.HasPrefix(a.header.Get("Location"), page) {
		t.Errorf("a changed key as a first one: %d to %q", a.status, a.header.Get("Location"))
	}
	changed = c.page(page, "Nothing was approved", "shows another host key") // it still waits
	changed.submit(page+"/change", url.Values{"what": {"new"}}, 400, "").has("The new key does not count")
	changed.submit(page+"/change", url.Values{"what": {"new"}, "why": {"It was rebuilt"}}, 303, logins).follow("A new machine begins at this address", "is retired")
	rebuilt := text(c.want("/api/v1/machines?q=db-replica-03"), "items.0.id")
	if rebuilt == sshID {
		t.Error("a machine that starts new keeps its id")
	}
	// The steps of a new machine have forms of their own for the same things.
	machine := url.Values{"machine": {rebuilt}}
	for path, want := range map[string]string{"/access/check": "/settings/logins/refused/" + rebuilt, "/access/acknowledge": "/settings/logins/refused/" + rebuilt, "/credentials/generate": "/machines/new"} {
		machine.Set("name", "fleet-2")
		if a := c.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader(machine.Encode())); a.status != 303 || !strings.HasPrefix(a.header.Get("Location"), want) {
			t.Errorf("%s: %d to %q %s", path, a.status, a.header.Get("Location"), a.main())
		}
	}
	// Another key once more, and this time nobody wants it.
	eventually(t, "its first scan", w.idle)
	e.target.change()
	c.page(logins+"/refused/"+rebuilt).submit(logins+"/refused/check", nil, 303, logins+"/refused/"+rebuilt)
	eventually(t, "the refused login", w.idle)
	c.page(logins+"/host-keys/"+rebuilt).submit(logins+"/host-keys/"+rebuilt+"/decide", url.Values{"do": {"refuse"}}, 303, logins).follow("The host key is refused", "The old one still counts")
}

// discovery looks for machines on a network.
func (w *tour) discovery() {
	t, c := w.t, w.c
	e := w.e
	const page = "/settings/discovery"
	if a := c.send("POST", page, "application/x-www-form-urlencoded", strings.NewReader("net=8.8.8.0%2F24")); a.status != 400 {
		t.Errorf("a network that the configuration does not allow: %d %s", a.status, a.main())
	}
	started := c.page(page).submit(page, url.Values{"net": {"127.91.0.8/29"}, "ports": {e.port}}, 303, page+".*")
	search := text(c.want("/api/v1/discoveries"), "items.0.id")
	started.follow("127.91.0.8/29")
	eventually(t, "the search", func() bool { return text(c.want("/api/v1/discoveries/"+search), "state") == "completed" })
	here := page + "/" + search
	hits := c.page(here, "New 1", "In your list 1")
	hits.submit(here+"/add", url.Values{"addr": {"127.91.0.11"}}, 200, "").has("Add 127.91.0.11").
		submit(here+"/add", url.Values{"name": {"cache-01"}, "tags": {"cache"}}, 303, "/settings/logins/host-keys").follow("1 machine was added")
	// The key is fetched in the background. On a busy computer the page can be faster.
	eventually(t, "the host key of cache-01", func() bool {
		return strings.Contains(c.send("GET", "/settings/logins/host-keys", "", nil).main(), "cache-01")
	})
	cache := text(c.want("/api/v1/machines?q=cache-01"), "items.0.id")
	first, _, _ := strings.Cut(c.page("/settings/logins/host-keys/"+cache).find(`name="shown" value="([^"]+)"`), "/")
	if a := c.send("POST", "/host-keys/"+first+"/reject", "application/x-www-form-urlencoded", nil); a.status != 303 {
		t.Errorf("a first key that is refused: %d %s", a.status, a.main())
	}
	c.page(here).submit(here+"/leave-out", url.Values{"addr": {"127.91.0.11"}}, 303, here).follow("1 address is left out from now on")
	c.page("/discovery", "Left out 1").submit(page+"/take-back", url.Values{"addr": {"127.91.0.11"}}, 303, page).follow("127.91.0.11 is searched again")
	c.page(page).submit(page, url.Values{"net": {"127.91.0.0/24"}, "ports": {"1"}}, 303, page+".*")
	second := page + "/" + text(c.want("/api/v1/discoveries"), "items.0.id")
	c.page(second).submit(second+"/cancel", nil, 303, second)
	c.page(page, "Searches of before")
	if n := at(c.want("/api/v1/discovery-networks"), "items.0.profile"); n != "careful" {
		t.Errorf("the profile of a network without one: %v", n)
	}
	c.want("/api/v1/discoveries")
	c.want("/api/v1/discoveries/" + search + "/hosts")
	if a := c.send("GET", "/api/v1/discoveries/"+search+"/record", "", nil); a.status != 200 || !strings.Contains(string(a.body), `"what":"connect"`) {
		t.Errorf("the record of a search: %d %.300s", a.status, a.body)
	}
	search = text(c.call("POST", "/api/v1/discoveries", map[string]any{"network": "127.91.0.0/24"}, 201), "id")
	c.call("POST", "/api/v1/discoveries/"+search+"/cancel", nil, 200)
	eventually(t, "the end of the stopped search", func() bool { return text(c.want("/api/v1/discoveries/"+search), "stop") == "person" })
}
