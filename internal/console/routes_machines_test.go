package console

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// keysAndMachines makes a key and adds machines in every way.
func (w *tour) keysAndMachines() {
	t, c := w.t, w.c
	e := w.e
	c.page("/credentials/import").submit("/credentials/import", url.Values{"name": {"old"}, "private_key": {"no key"}}, 400, "").has("The key was not stored", "This is no private key")
	made := c.page("/credentials/new").submit("/credentials/generate", url.Values{"name": {"fleet"}}, 303, "/credentials/"+anID)
	keyID := made.id()
	made.follow("The key fleet is ready", "ssh-ed25519 ")
	c.page("/credentials/"+keyID, "fleet")
	c.page("/credentials", "fleet", "Never")
	add := c.page("/machines/new")
	add.submit("/machines", url.Values{"addr": {"169.254.169.254"}, "port": {"many"}}, 400, "").has("The machine was not added", "from 1 to 65535")
	add.submit("/machines", url.Values{"addr": {"169.254.169.254"}}, 400, "").has("The machine was not added")
	a := add.submit("/machines", url.Values{"how": {"ssh"}, "addr": {"127.91.0.10"}, "port": {e.port}, "mname": {"db-replica-03"}, "mtags": {"database, production"}, "mowner": {"Data"}, "importance": {"high"}, "internet": {"no"},
		"url": {"this field belongs to another kind"}}, 303, "/machines/new")
	sshID := a.id()
	step := a.follow("step 2 of 5", "Run this on db-replica-03", "sudo useradd")
	step = step.submit("/machines/"+sshID+"/key", url.Values{"key": {keyID}}, 303, "/machines/new").follow("used by 1 machine")
	step = step.submit("/machines/"+sshID+"/host-key/fetch", nil, 303, "/machines/new").follow("step 3 of 5", "ssh-keygen -l")
	fingerprint, waiting := step.find(`name="fingerprint" value="([^"]+)"`), step.find(`action="/host-keys/([a-z2-7]{26})/approve"`)
	if fingerprint != ssh.FingerprintSHA256(e.target.key.PublicKey()) {
		t.Errorf("the page shows %q", fingerprint)
	}
	if a = c.send("GET", "/machines/"+sshID+"/host-key", "", nil); a.status != 301 || a.id() != sshID {
		t.Errorf("a machine without an approved key: %d to %q", a.status, a.header.Get("Location"))
	}
	keys := c.page("/host-keys", "db-replica-03", "1 host key waits for you")
	// Nobody has compared it: the page asks why that is not needed.
	keys.submit("/host-keys/approve", url.Values{"key": {waiting + "/" + fingerprint}, "do": {"approve"}}, 200, "").has("Approve 1 host key without a comparison?").
		submit("/host-keys/approve", nil, 400, "").has("Say why no comparison is needed")
	step.submit("/host-keys/"+waiting+"/compare", url.Values{"line": {ssh.FingerprintSHA256(must1(ssh.NewPublicKey(ed25519.PublicKey(make([]byte, 32)))))}}, 303, "/machines/new").follow("These are two different keys")
	step.submit("/host-keys/"+waiting+"/approve", nil, 409, "").has("shows another key than the machine itself")
	a = keys.submit("/host-keys/compare", url.Values{"list": {fingerprint}}, 200, "").has("1 of 1 host key is the same").submit("/host-keys/approve", nil, 200, "").has("1 host key is approved")
	c.page("/machines/new?machine="+sshID, "Check the access")
	started := a.submit("/access/check", nil, 303, "/scans/"+anID)
	started.follow("db-replica-03") // it can be done already
	eventually(t, "the access check", w.ended(started.id()))
	if x := c.want("/api/v1/machines/" + sshID + "/access"); text(x, "error_kind") != "login" {
		t.Errorf("the access check: %v", x)
	}
	c.page("/machines/new?machine=" + sshID)
	c.page("/machines/" + sshID + "/access")
	c.page("/machines/" + sshID)

	mounts := map[string]string{}
	for i, name := range []string{"debian12", "rocky9", "alpine319"} {
		m := c.call("POST", "/api/v1/machines", map[string]any{"kind": "rootfs", "mount": name, "name": []string{"web-01", "build-01", "edge-01"}[i], "tags": []string{"web"}, "owner": "Platform", "internet": "yes"}, 201)
		mounts[name] = text(m, "id")
	}
	if a = c.send("GET", "/machines/import/template", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "name,address,") {
		t.Errorf("the template: %d %s", a.status, a.body)
	}
	// Port 1: a computer that runs the tests can have an ssh server of its own on 22.
	list := "name,address,port,user,credential,tags,owner\nmail-01,127.91.0.77,1,provaset,fleet,mail,Platform\nmail-02,,22,,fleet,,\n"
	a = c.page("/machines/import").submit("/machines/import", nil, 200, "", upload{"csv", "machines.csv", []byte(list)}).has("2 lines, 1 needs a correction", "Enter a name or an IP address")
	if bad := a.submit("/machines/import", url.Values{"do": {"problems"}}, 200, ""); !strings.Contains(string(bad.body), "mail-02") || strings.Contains(string(bad.body), "mail-01") {
		t.Errorf("the lines with a problem: %s", bad.body)
	}
	a.submit("/machines/import", url.Values{"do": {"store"}}, 303, "/host-keys").follow("1 machine was added", "mail-01")
	mail := text(c.want("/api/v1/machines?q=mail-01"), "items.0.id")
	w.keyID, w.sshID, w.mail, w.mounts = keyID, sshID, mail, mounts
}

// oneAndManyMachines changes machines, checks their access and takes some away.
func (w *tour) oneAndManyMachines() {
	t, c := w.t, w.c
	e, keyID, sshID, mail, mounts := w.e, w.keyID, w.sshID, w.mail, w.mounts
	c.page("/machines?tag=web&sort=last_scan", "3 machines the longest not checked first")
	c.page("/machines", "5 machines the most urgent first", "3 of 5 were checked in the last 8 days, 3 of them today. 1 has something exposed, 2 were not checked.", "Exposed 1 Not decided 2 Not checked 2", "Login failed Never", "No connection Never")
	debian := "/machines/" + mounts["debian12"]
	c.page(debian+"/scans", "The last 4 scans", "CVE-2024-6387 is closed and 1 more")
	edit := c.page(debian + "/edit")
	edit.submit(debian, url.Values{"mname": {""}}, 400, "").has("The changes were not saved", "1 to 100 visible characters")
	edit.submit(debian, url.Values{"mname": {"web-01"}, "mtags": {"web, production"}, "importance": {"high"}, "mnote": {"in the first rack"}}, 303, debian+"/edit").follow("The changes are saved", "in the first rack")
	for _, part := range []string{"/software", "/services"} { // pages of their own that are to come
		if a := c.send("GET", debian+part, "", nil); a.status != 302 || !strings.HasPrefix(a.header.Get("Location"), debian) {
			t.Errorf("%s: %d to %q", part, a.status, a.header.Get("Location"))
		}
	}
	c.want("/api/v1" + debian)
	if a := c.send("POST", "/owners", "application/x-www-form-urlencoded", strings.NewReader("owner="), "Origin", c.r.cfg.Server.PublicURL.String()); a.status != 303 {
		t.Errorf("no owner: %d", a.status)
	}
	c.call("PATCH", "/api/v1"+debian, map[string]any{"owner": "Web"}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"filter": "tag=web", "add_tags": []string{"linux"}}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"ids": []string{sshID}, "filter": "", "add_tags": []string{"linux"}}, 400)
	some := url.Values{"machine": {sshID, mail}, "do": {"tag"}}
	tag := c.page("/machines").submit("/machines/selection", some, 200, "").has("What should happen to 2 machines?")
	tag.submit("/machines/change", nil, 400, "")
	tag.submit("/machines/change", url.Values{"newtag": {"ssh"}}, 303, "/machines").follow("5 machines")
	if m := c.want("/api/v1/machines?tag=ssh"); at(m, "items.1.id") == nil || at(m, "items.2.id") != nil {
		t.Errorf("the tag of a selection: %v", m)
	}
	// The settings of the ssh server cannot be read any more. The scan is good
	// all the same, and the pages say what is missing since then.
	file := filepath.Join(e.dir, "mounts", "alpine319", "etc/ssh/sshd_config")
	if err := errors.Join(os.Remove(file), os.Symlink("/nowhere/else", file)); err != nil {
		t.Fatal(err)
	}
	c.page("/machines/selection?tag=web", "What should happen to 3 machines?").submit("/machines/change", url.Values{"do": {"again"}}, 303, "/machines")
	eventually(t, "a scan of a selection", w.idle)
	edge := "/machines/" + mounts["alpine319"]
	c.page("/access", "1 was read less well than before", "Read less well than before: 1 machine", "CVE-2024-6387")
	if x := c.want("/api/v1/machines/" + mounts["debian12"] + "/services"); at(x, "ports_state") == nil || at(x, "measured") != true {
		t.Errorf("what listens and runs: %.600v", x)
	}
	less := c.want("/api/v1/logs?last=true&result=part&machine=" + mounts["alpine319"])
	if x := c.want(fmt.Sprintf("/api/v1/scans/%s/targets/%v/log/compare", text(less, "items.0.scan_id"), at(less, "items.0.position"))); text(less, "items.0.cause") != "read_less" || text(x, "changes.0.kind") != "lost" || text(x, "changes.0.name") != "sshd" {
		t.Errorf("a scan that read less: %.900s\n%.900s", fmt.Sprint(less), fmt.Sprint(x))
	}
	today := time.Now().UTC().Format("2 Jan")
	c.page(edge+"/access", "One part is no longer readable", "could be read until "+today).
		submit("/access/acknowledge", nil, 303, edge+"/access").follow("What cannot be read stays unknown, and unknown is never shown as good")
	c.page(edge).submit(edge+"/check", nil, 303, edge)
	eventually(t, "one more scan", w.idle)
	c.page("/access").submit("/access/check", nil, 303, "/scans/"+anID)
	c.want("/api/v1/access")
	c.call("POST", "/api/v1/access/check", map[string]any{"ids": []string{sshID}}, 201)
	c.call("POST", "/api/v1/access/acknowledge", map[string]any{"ids": []string{sshID}}, 200)
	c.want("/api/v1/credentials")
	c.page("/credentials/"+keyID, "2 machines use it", "Not possible while 2 machines use it")
	if a := c.send("POST", "/credentials/"+keyID+"/delete", "application/x-www-form-urlencoded", nil); a.status != 409 {
		t.Errorf("deleting a key that machines use: %d %s", a.status, a.main())
	}
	c.page("/machines/"+mail+"/remove", "Remove mail-01?").submit("/machines/"+mail+"/delete", url.Values{"why": {"It is gone"}}, 303, "/machines").follow("mail-01 is removed")
	if a := c.send("DELETE", "/api/v1/machines/"+mounts["rocky9"]+"?reason=gone", "", nil); a.status != 204 {
		t.Errorf("deleting a machine: %d %s", a.status, a.body)
	}
	if a := c.send("GET", "/machines/"+mounts["rocky9"], "", nil); a.status != 404 {
		t.Errorf("a deleted machine: %d", a.status)
	}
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
	c.page("/scans/"+started.id(), "The machine still needs work", "db-replica-03 Host key changed")
	c.page("/machines/"+sshID, "The host key changed. The login was refused")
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
	a.follow("A new machine was started at this address", "Never checked")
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
	changed.submit("/host-keys/"+waiting+"/reject", nil, 303, "/machines/"+rebuilt).follow("The new host key is refused", "A person has decided about its host key. The next scan tries the login again")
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
