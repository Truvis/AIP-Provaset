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
	c.page("/settings/attacks", "Four answers and no fifth.", "Links to threat reports").submit("/settings/attacks", url.Values{"threat_reports": {}}, 303, "/settings/attacks").follow("switched off").
		submit("/settings/attacks", url.Values{"threat_reports": {"on"}}, 303, "/settings/attacks").follow("are shown and count")
	c.page("/attacks/changes", "What became known about attacks")
	c.page("/access", "Send each owner the list").submit("/access/ask", nil, 303, "/access")
}

// changedHostKey lets a machine show another key.
func (w *tour) changedHostKey() {
	t, c := w.t, w.c
	e, sshID := w.e, w.sshID
	// The machine shows another host key: an admin decides.
	e.target.change()
	eventually(t, "all scans to end", w.idle)
	started := c.page("/machines/"+sshID+"/access").submit("/access/check", nil, 303, "/scans/"+anID)
	eventually(t, "the refused login", w.ended(started.id()))
	c.page("/scans/"+started.id(), "Login check", "The login does not work", "Its host key has changed")
	c.page("/machines/"+sshID, "It shows another host key than the one you confirmed", "Compare the keys")
	c.page("/access", "Host key changed: 1 machine", "Provaset stopped before the login")
	c.page("/", "db-replica-03", "Its host key has changed")
	c.page("/host-keys", "1 changed key waits for a decision")
	changed := c.page("/machines/"+sshID+"/host-key", "db-replica-03 shows another host key")
	fingerprint, waiting := changed.find(`name="fingerprint" value="([^"]+)"`), changed.find(`action="/host-keys/([a-z2-7]{26})/approve-changed"`)
	if fingerprint != ssh.FingerprintSHA256(e.target.key.PublicKey()) {
		t.Fatalf("the changed key: %s", changed.main())
	}
	// The way of a first key does not lead around the admin.
	if a := c.send("POST", "/host-keys/"+waiting+"/approve", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"fingerprint": {fingerprint}, "by": {"hand"}}.Encode())); a.status != 409 {
		t.Errorf("a changed key as a first one: %d %s", a.status, a.main())
	}
	changed.submit("/host-keys/"+waiting+"/approve-changed", url.Values{"what": {"new"}}, 400, "").has("1 field needs a look: the reason")
	a := changed.submit("/host-keys/"+waiting+"/approve-changed", url.Values{"what": {"new"}, "why": {"It was rebuilt"}}, 303, "/machines/"+anID)
	a.follow("A new machine was started at this address", "Never scanned")
	rebuilt := a.id()
	if rebuilt == sshID {
		t.Error("a machine that starts new keeps its id")
	}
	// Another key once more, and this time nobody wants it.
	eventually(t, "its first scan", w.idle)
	e.target.change()
	c.page("/machines/"+rebuilt+"/access").submit("/access/check", nil, 303, "/scans/"+anID)
	eventually(t, "the refused login", w.idle)
	changed = c.page("/machines/" + rebuilt + "/host-key")
	waiting = changed.find(`action="/host-keys/([a-z2-7]{26})/approve-changed"`)
	changed.submit("/host-keys/"+waiting+"/reject", nil, 303, "/machines/"+rebuilt).follow("The new host key is refused", "Somebody has decided about its host key since the last scan", "The next scan tries the login again")
}

// discovery looks for machines on a network.
func (w *tour) discovery() {
	t, c := w.t, w.c
	e := w.e
	if a := c.send("POST", "/discovery", "application/x-www-form-urlencoded", strings.NewReader("net=8.8.8.0%2F24&port=22")); a.status != 400 {
		t.Errorf("a network that the configuration does not allow: %d %s", a.status, a.main())
	}
	started := c.page("/discovery").submit("/discovery", url.Values{"net": {"127.91.0.8/29"}, "other": {e.port}, "port": {}}, 303, "/discovery/"+anID)
	search := started.id()
	eventually(t, "the search", func() bool { return text(c.want("/api/v1/discoveries/"+search), "state") == "completed" })
	hits := c.page("/discovery/"+search, "1 new machine", "1 is in your list")
	hits.submit("/discovery/"+search+"/add", url.Values{"addr": {"127.91.0.11"}}, 200, "").has("Add 1 machine", "Way in").
		submit("/discovery/"+search+"/add", url.Values{"name": {"cache-01"}, "tags": {"cache"}}, 303, "/host-keys").follow("1 machine was added")
	// The key is fetched in the background. On a busy computer the page can be faster.
	eventually(t, "the host key of cache-01", func() bool {
		return strings.Contains(c.send("GET", "/settings/logins/host-keys", "", nil).main(), "cache-01")
	})
	c.page("/discovery/"+search).submit("/discovery/"+search+"/leave-out", url.Values{"addr": {"127.91.0.11"}}, 303, "/discovery/"+search).follow("1 address is left out from now on.")
	c.page("/discovery", "1 address is left out").submit("/discovery/take-back", url.Values{"addr": {"127.91.0.11"}}, 303, "/discovery").follow("127.91.0.11 is searched again.")
	started = c.page("/discovery").submit("/discovery", url.Values{"net": {"127.91.0.0/24"}, "other": {"1"}, "port": {}}, 303, "/discovery/"+anID)
	started.follow().submit("/discovery/"+started.id()+"/cancel", nil, 303, "/discovery/"+started.id())
	c.page("/discovery", e.port+" 2 1")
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
