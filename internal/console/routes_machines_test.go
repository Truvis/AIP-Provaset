package console

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// keysAndMachines makes a key and adds machines in every way.
func (w *tour) keysAndMachines() {
	t, c := w.t, w.c
	e := w.e
	const logins = "/settings/logins"
	c.page(logins+"/new").submit(logins+"/new", url.Values{"how": {"own"}, "name": {"old"}, "private_key": {"no key"}}, 400, "").has("No login was added", "This is no private key").hasNot("no key")
	made := c.page(logins+"/new").submit(logins+"/new", url.Values{"how": {"new"}, "name": {"fleet"}}, 303, logins+"/"+anID)
	keyID := made.id()
	made.follow("The login is ready", "ssh-ed25519 ", "No machine uses it")
	c.page(logins+"/"+keyID, "fleet")
	c.page(logins, "fleet", "Never")
	add := c.page("/machines/new")
	add.submit("/machines", url.Values{"addr": {"169.254.169.254"}, "port": {"many"}}, 400, "").has("The machine was not added", "from 1 to 65535")
	add.submit("/machines", url.Values{"addr": {"169.254.169.254"}}, 400, "").has("The machine was not added")
	a := add.submit("/machines", url.Values{"kind": {"linux"}, "addr": {"127.91.0.10"}, "port": {e.port}, "mname": {"db-replica-03"}, "mtags": {"database, production"}, "mowner": {"Data"},
		"url": {"this field belongs to another kind"}}, 303, "/machines/new")
	sshID := a.id()
	step := a.follow("Add db-replica-03", "Run this on db-replica-03", "sudo useradd")
	step = step.submit("/machines/"+sshID+"/key", url.Values{"key": {keyID}}, 303, "/machines/new").follow("sudo useradd", "fleet")
	step = step.submit("/machines/"+sshID+"/host-key/fetch", nil, 303, "/machines/new").follow("Somebody answers at 127.91.0.10", "ssh-keygen -l")
	fingerprint, waiting := step.find(`name="fingerprint" value="([^"]+)"`), step.find(`name="hostkey" value="([a-z2-7]{26})"`)
	if fingerprint != ssh.FingerprintSHA256(e.target.key.PublicKey()) {
		t.Errorf("the page shows %q", fingerprint)
	}
	if a = c.send("GET", "/machines/"+sshID+"/host-key", "", nil); a.status != 301 || a.id() != sshID {
		t.Errorf("a machine without an approved key: %d to %q", a.status, a.header.Get("Location"))
	}
	keys := c.page(logins+"/host-keys", "db-replica-03", "1 machine waits")
	// Nobody has compared it: the page asks why that is not needed.
	keys.submit(logins+"/host-keys", url.Values{"shown": {waiting + "/" + fingerprint}, "do": {"approve"}}, 200, "").has("Approve 1 host key without a comparison?").
		submit(logins+"/host-keys", nil, 400, "").has("Write a reason")
	step.submit("/machines/"+sshID+"/host-key", nil, 400, "").has("Nothing was compared", "Paste the line that the machine printed")
	step.submit("/machines/"+sshID+"/host-key", url.Values{"line": {ssh.FingerprintSHA256(must1(ssh.NewPublicKey(ed25519.PublicKey(make([]byte, 32)))))}}, 303, "/machines/new").follow("These are two different keys")
	step.submit("/machines/"+sshID+"/host-key", url.Values{"by": {"hand"}}, 409, "").has("shows another key than the machine itself")
	same := keys.submit(logins+"/host-keys/compare", url.Values{"list": {fingerprint}}, 303, logins+"/host-keys").follow("1 of 1 key is the same")
	same.submit(logins+"/host-keys", url.Values{"do": {"approve"}}, 303, logins+"/host-keys").follow("1 host key is approved")
	c.page("/machines/new?machine="+sshID, "Run this on db-replica-03", "I did it, go on") // nobody has seen that the commands ran
	c.page("/machines/new?machine="+sshID+"&step=access", "Check and scan", "Check now")
	started := c.page(logins+"/refused/"+sshID).submit(logins+"/refused/check", nil, 303, logins+"/refused/"+sshID)
	started.follow("db-replica-03") // it can be done already
	eventually(t, "the try of the login", w.ended(regexp.MustCompile(`scan=([a-z2-7]{26})`).FindStringSubmatch(started.header.Get("Location"))[1]))
	c.page(logins+"/refused", "db-replica-03", "The key is not accepted")
	// Nobody has read it yet: the account comes before the key. And the page says what the try has said.
	c.page(started.header.Get("Location"), "Still refused", "Tried today, ", "Make the account provaset on db-replica-03", "sudo useradd", "Put the key on db-replica-03")
	if x := c.want("/api/v1/machines/" + sshID + "/access"); text(x, "error_kind") != "login" {
		t.Errorf("the access check: %v", x)
	}
	c.page("/machines/new?machine="+sshID, "The login was refused", "Check again")
	c.page("/settings/logins/refused/" + sshID)
	c.page("/machines/"+sshID, "Nothing read yet", "Not scanned")

	mounts := map[string]string{}
	for i, name := range []string{"debian12", "rocky9", "alpine319"} {
		m := c.call("POST", "/api/v1/machines", map[string]any{"kind": "rootfs", "mount": name, "name": []string{"web-01", "build-01", "edge-01"}[i], "tags": []string{"web"}, "owner": "Platform", "internet": "yes"}, 201)
		mounts[name] = text(m, "id")
	}
	if a = c.send("GET", "/downloads/Prepare-ProvasetTarget.ps1", "", nil); a.status != 200 || !strings.Contains(string(a.body), "Prepares this Windows machine") {
		t.Errorf("the script for Windows: %d, %d bytes", a.status, len(a.body))
	}
	if a = c.send("GET", "/machines/import/template", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "name,address,") {
		t.Errorf("the template: %d %s", a.status, a.body)
	}
	// Port 1: a computer that runs the tests can have an ssh server of its own on 22.
	list := "name,address,port,user,credential,tags,owner\nmail-01,127.91.0.77,1,provaset,fleet,mail,Platform\nmail-02,,22,,fleet,,\n"
	a = c.page("/machines/import").submit("/machines/import", nil, 200, "", upload{"csv", "machines.csv", []byte(list)}).has("Add 1 machine", "2 lines, 1 is left out", "Enter a name or an IP address")
	if bad := a.submit("/machines/import", url.Values{"do": {"problems"}}, 200, ""); !strings.Contains(string(bad.body), "mail-02") || strings.Contains(string(bad.body), "mail-01") {
		t.Errorf("the lines with a problem: %s", bad.body)
	}
	file := strings.ReplaceAll(a.submit("/machines/import", url.Values{"do": {"store"}}, 303, "/machines/import/login").follow("1 machine was added", "mail-01", "provaset-login.sh").find(`href="(/machines/import/login/file[^"]*)"`), "&amp;", "&")
	if a = c.send("GET", file, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "#!/bin/sh") {
		t.Errorf("the file with the login: %d %s", a.status, a.body)
	}
	mail := text(c.want("/api/v1/machines?q=mail-01"), "items.0.id")
	w.keyID, w.sshID, w.mail, w.mounts = keyID, sshID, mail, mounts
}

// oneAndManyMachines changes machines, checks their access and takes some away.
func (w *tour) oneAndManyMachines() {
	t, c := w.t, w.c
	e, keyID, sshID, mail, mounts := w.e, w.keyID, w.sshID, w.mail, w.mounts
	c.page("/machines?tag=web&sort=last_scan", "edge-01").hasNot("db-replica-03")
	c.page("/machines", "5 machines, 1 scanned today, 2 not scanned, 2 not compared", "Login refused")
	debian := "/machines/" + mounts["debian12"]
	c.page(debian+"/history", "Scanned", "Fixed: ", "First scan", "Added by")
	edit := c.page(debian + "/edit")
	edit.submit(debian, url.Values{"mname": {""}}, 400, "").has("Nothing was saved", "1 to 100 visible characters")
	edit.submit(debian, url.Values{"mname": {"web-01"}, "mtags": {"web, production"}, "importance": {"high"}, "mnote": {"in the first rack"}}, 303, debian).follow("Saved")
	c.page(debian+"/edit", "in the first rack")
	c.page(debian+"/software", "In use", "openssh-server")
	c.page(debian+"/software?q=openssh", "openssh-server")
	c.page(debian+"/software?is=open", "With vulnerabilities")
	c.page(debian + "/services")
	has := c.want("/api/v1" + debian + "/contents")
	if at(has, "measured") != true || text(has, "inventory.packages.0.name") == "" {
		t.Errorf("what is on the machine: %v", has)
	}
	c.want("/api/v1" + debian + "/contents/changes")
	if a := c.send("GET", "/api/v1"+debian+"/contents/export?list=package", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "package,version,") {
		t.Errorf("the packages as a file: %d %.200s", a.status, a.body)
	}
	if a := c.send("GET", "/api/v1"+debian+"/contents/export?list=files", "", nil); a.status != 400 {
		t.Errorf("a list that is not there: %d %.200s", a.status, a.body)
	}
	c.want("/api/v1" + debian)
	if a := c.send("POST", "/owners", "application/x-www-form-urlencoded", strings.NewReader("owner="), "Origin", c.r.cfg.Server.PublicURL.String()); a.status != 303 {
		t.Errorf("no owner: %d", a.status)
	}
	c.call("PATCH", "/api/v1"+debian, map[string]any{"owner": "Web"}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"filter": "tag=web", "add_tags": []string{"linux"}}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"ids": []string{sshID}, "filter": "", "add_tags": []string{"linux"}}, 400)
	some := url.Values{"machine": {sshID, mail}, "do": {"key"}}
	if a := c.send("POST", "/machines/selection", "application/x-www-form-urlencoded", strings.NewReader(some.Encode())); a.status != 200 || !strings.Contains(a.text, "Edit 2 machines") {
		t.Errorf("two chosen machines: %d %s", a.status, a.main())
	}
	tag := c.page("/machines/change?machine="+sshID+"&machine="+mail, "Edit 2 machines", "db-replica-03", "mail-01")
	tag.submit("/machines/change", nil, 303, "/machines").follow("Nothing was changed")
	tag.submit("/machines/change", url.Values{"mtags": {"ssh"}}, 303, "/machines").follow("5 machines")
	if m := c.want("/api/v1/machines?tag=ssh"); at(m, "items.1.id") == nil || at(m, "items.2.id") != nil {
		t.Errorf("the tag of a selection: %v", m)
	}
	// The history of a machine tells what somebody did to this one alone.
	c.page("/machines/"+mail+"/history", "Added by", "changed a machine").hasNot("6 times", "mail-02")
	// The settings of the ssh server cannot be read any more. The scan is good
	// all the same, and the pages say what is missing since then.
	file := filepath.Join(e.dir, "mounts", "alpine319", "etc/ssh/sshd_config")
	if err := errors.Join(os.Remove(file), os.Symlink("/nowhere/else", file)); err != nil {
		t.Fatal(err)
	}
	c.page("/machines/change?tag=web", "Edit 3 machines", "web-01")
	c.page("/machines").submit("/machines/change", url.Values{"machine": {mounts["debian12"], mounts["rocky9"], mounts["alpine319"]}, "do": {"scan"}}, 303, "/scans/"+anID)
	eventually(t, "a scan of a selection", w.idle)
	edge := "/machines/" + mounts["alpine319"]
	c.page("/settings/logins/refused", "Read less than before 1", "edge-01")
	if x := c.want("/api/v1/machines/" + mounts["debian12"] + "/services"); at(x, "ports_state") == nil || at(x, "measured") != true {
		t.Errorf("what listens and runs: %.600v", x)
	}
	less := c.want("/api/v1/logs?last=true&result=part&machine=" + mounts["alpine319"])
	if x := c.want(fmt.Sprintf("/api/v1/scans/%s/targets/%v/log/compare", text(less, "items.0.scan_id"), at(less, "items.0.position"))); text(less, "items.0.cause") != "read_less" || text(x, "changes.0.kind") != "lost" || text(x, "changes.0.name") != "sshd" {
		t.Errorf("a scan that read less: %.900s\n%.900s", fmt.Sprint(less), fmt.Sprint(x))
	}
	c.page(edge+"/access", "Not read any more 1", "CVE-2024-6387", "read until").
		submit("/settings/logins/refused/fine", nil, 303, "/settings/logins/refused/"+mounts["alpine319"]).follow("What cannot be read stays not checked", "Never read")
	c.page(edge).submit(edge+"/check", nil, 303, edge)
	eventually(t, "one more scan", w.idle)
	c.page("/settings/logins/refused").submit("/settings/logins/refused/check", nil, 303, "/.*"+anID)
	c.want("/api/v1/access")
	c.call("POST", "/api/v1/access/check", map[string]any{"ids": []string{sshID}}, 201)
	c.call("POST", "/api/v1/access/acknowledge", map[string]any{"ids": []string{sshID}}, 200)
	c.want("/api/v1/credentials")
	c.page("/settings/logins/"+keyID, "Used by 2 machines", "It can be deleted when no machine uses it")
	if a := c.send("POST", "/settings/logins/"+keyID+"/delete", "application/x-www-form-urlencoded", nil); a.status != 409 {
		t.Errorf("deleting a key that machines use: %d %s", a.status, a.main())
	}
	c.page("/machines/"+mail+"/remove", "Remove mail-01").submit("/machines/"+mail+"/delete", url.Values{"why": {"It is gone"}}, 303, "/machines").follow("mail-01 is removed")
	if a := c.send("DELETE", "/api/v1/machines/"+mounts["rocky9"]+"?reason=gone", "", nil); a.status != 204 {
		t.Errorf("deleting a machine: %d %s", a.status, a.body)
	}
	if a := c.send("GET", "/machines/"+mounts["rocky9"], "", nil); a.status != 404 {
		t.Errorf("a deleted machine: %d", a.status)
	}
}
