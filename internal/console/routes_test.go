package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/console/core"
	"provaset/internal/content"
)

// estateOf is a console with sample content, three mounted systems and two
// servers that show a host key and refuse every login.
type estateOf struct {
	t      *testing.T
	dir    string
	r      *running
	target *fakeSSH
	port   string
}

func newEstate(t *testing.T) *estateOf {
	t.Helper()
	dir, cfg := environment(t)
	public, private, err := content.GenerateKeyPair("test-1")
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg.Content.Source = filepath.Join(dir, "content")
	signSample(t, cfg.Content.Source, private, 1)
	for _, name := range []string{"debian12", "rocky9", "alpine319"} {
		must(os.CopyFS(filepath.Join(dir, "mounts", name), os.DirFS("../collect/testdata/rootfs/"+name)))
		cfg.Mounts = append(cfg.Mounts, Mount{Name: name, Path: filepath.Join(dir, "mounts", name)})
	}
	// Two packages of the version data, one of them with a fix.
	installed, err := os.OpenFile(filepath.Join(dir, "mounts", "debian12", "var/lib/dpkg/status"), os.O_APPEND|os.O_WRONLY, 0)
	must(err)
	for _, name := range []string{"libssl3", "openssl"} {
		fmt.Fprintf(installed, "\nPackage: %s\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n", name)
	}
	must(installed.Close())
	cfg.ReviewDir = filepath.Join(dir, "review")
	must(os.CopyFS(cfg.ReviewDir, os.DirFS("../../content/detections")))
	here := netip.MustParsePrefix("127.91.0.0/24")
	cfg.Network.Allowed = append(cfg.Network.Allowed, here)
	cfg.Network.Discovery = []netip.Prefix{netip.MustParsePrefix("127.91.0.8/29"), here}
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	target := sshServer(t, "127.91.0.10:0")
	sshServer(t, "127.91.0.11:"+target.port)
	return &estateOf{t: t, dir: dir, r: runWithin(t, cfg, nil, patient), target: target, port: target.port}
}

const firstPassword = "a tram to the harbour"

// TestEveryRoute goes through the console as people and programs use it: every
// route of the table is called at least once with real services behind it, the
// forms are those of the pages, and every answer of the API fits
// docs/openapi.yaml.
func TestEveryRoute(t *testing.T) {
	e := newEstate(t)
	k := newTracker(t, e.r)
	c := &client{t: t, r: e.r, cookies: map[string]string{}, tracker: k}
	ended := func(id string) func() bool {
		return func() bool {
			s := text(c.want("/api/v1/scans/"+id), "state")
			return s != "queued" && s != "running"
		}
	}

	idle := func() bool { // a scan that waits runs next, so the waiting ones come first
		return at(c.want("/api/v1/scans?state=queued"), "items.0") == nil && at(c.want("/api/v1/scans?state=running"), "items.0") == nil
	}

	// The first start.
	setup := c.page("/setup")
	account := url.Values{"token": {"wrong"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {"a tram"}}
	if a := setup.submit("/setup", account, 400, ""); strings.Contains(string(a.body), "harbour") || !strings.Contains(string(a.body), `value="anna"`) {
		t.Errorf("the refused setup: %s", a.text)
	}
	account.Set("token", setupToken(e.r))
	account.Set("pw2", firstPassword)
	setup.submit("/setup", account, 303, "/")
	c.page("/", "Nothing is known yet", "Add the first machine")
	eventually(t, "the first pull of the content", func() bool { return at(c.want("/api/v1/content"), "active") == true })

	// Keys and machines.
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
	if a = c.send("GET", "/machines/"+sshID+"/host-key", "", nil); a.status != 303 || a.id() != sshID {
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
	eventually(t, "the access check", ended(started.id()))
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
	list := "name,address,port,user,credential,tags,owner\nmail-01,127.91.0.77,22,provaset,fleet,mail,Platform\nmail-02,,22,,fleet,,\n"
	a = c.page("/machines/import").submit("/machines/import", nil, 200, "", upload{"csv", "machines.csv", []byte(list)}).has("2 lines, 1 needs a correction", "Enter a name or an IP address")
	if bad := a.submit("/machines/import", url.Values{"do": {"problems"}}, 200, ""); !strings.Contains(string(bad.body), "mail-02") || strings.Contains(string(bad.body), "mail-01") {
		t.Errorf("the lines with a problem: %s", bad.body)
	}
	a.submit("/machines/import", url.Values{"do": {"store"}}, 303, "/host-keys").follow("1 machine was added", "mail-01")
	mail := text(c.want("/api/v1/machines?q=mail-01"), "items.0.id")

	// A scan, its progress and what it found.
	c.page("/scans/new").submit("/scans", url.Values{"what": {"names"}}, 400, "").has("Name at least one machine")
	started = c.page("/scans/new").submit("/scans", url.Values{"what": {"tag"}, "tag": {"web"}}, 303, "/scans/"+anID)
	scanID := started.id()
	started.follow("Machines with the tag web")
	c.want("/api/v1/scans/" + scanID + "/progress")
	eventually(t, "the end of the scan", ended(scanID))
	// What the scanner has found is in its report, and every page has to agree
	// with it. How many that are follows from the rules of the scanner.
	all, onWeb := 0, 0
	for _, target := range at(c.want("/api/v1/scans/"+scanID+"/report"), "targets").([]any) {
		n := len(at(target, "findings").([]any))
		if all += n; strings.HasSuffix(text(target, "target"), "debian12") {
			onWeb = n
		}
	}
	if all < 10 {
		t.Fatalf("the scanner has found %d flaws on three machines", all)
	}
	if s := c.want("/api/v1/scans/" + scanID); text(s, "state") != "completed" || at(s, "opened") != float64(all) || at(s, "scope.tags.0") != "web" {
		t.Errorf("the scan: %v", s)
	}
	c.page("/scans/"+scanID, "Completed, all 3 machines were checked", fmt.Sprint(all, " findings are new."), "Read in part")
	c.page("/scans?state=completed", "Tag web", fmt.Sprintf("3 of 3 %d 0", all))
	c.want("/api/v1/scans/" + scanID + "/targets?state=completed")
	c.want("/api/v1/scans/" + scanID + "/changes?kind=opened")
	c.want("/api/v1/scans/" + scanID + "/progress")
	c.want("/api/v1/scans?kind=scan")
	for _, path := range []string{"/scans/" + scanID + "/report", "/api/v1/scans/" + scanID + "/report"} {
		if a = c.send("GET", path, "", nil); a.status != 200 || !strings.Contains(a.header.Get("Content-Disposition"), "attachment") || at(a.data, "targets.0.findings") == nil {
			t.Errorf("%s: %d %.200s", path, a.status, a.body)
		}
	}

	logsAndWhy(t, c, scanID, sshID, mounts)

	// An emergency: everything is stopped, seen on every page, and lifted.
	halt := c.page("/stop", "Stop everything", "No scan runs or waits now.")
	halt.submit("/stop", url.Values{"reason": {""}}, 400, "").has("Nothing was stopped")
	halt.submit("/stop", url.Values{"reason": {"storage alarm"}}, 303, "/stop").follow("Every connection to a machine is closed", "The stop has ended no scan")
	c.page("/findings", "Everything is stopped since", "by anna: storage alarm. No machine is contacted.")
	c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 409)
	c.page("/stop").submit("/stop/lift", nil, 303, "/scans").follow("Goes on since", "Nothing has started by that").hasNot("Everything is stopped")
	c.page("/settings/audit", "Stopped everything", "Lifted the stop of everything")

	// What is not checked is never shown as good.
	c.page("/", "3 of 5 machines are checked", "2 exposed findings", "db-replica-03 Not checked", "mail-01 Not checked", "edge-01 Affected, exposure unknown")
	c.page("/machines/"+mounts["debian12"], fmt.Sprintf("Exposed. 2 of %d open findings are exposed, 3 more are exposed by version alone.", onWeb))
	c.page("/machines/"+mounts["alpine319"], "Affected, exposure unknown", "The content has no version data for alpine 3.19")
	c.page("/machines", "Affected, exposure unknown No version data")
	c.page("/machines?versions=none", "edge-01").hasNot("web-01")
	c.page("/machines/"+sshID, "Never checked.", "did not accept the key", "An empty list says nothing about it")

	// A mistyped filter never shows everything.
	for _, path := range []string{"/scans?stat=failed", "/exceptions?kin=x", "/detections?platfrom=x", "/settings/audit?outcome=denied", "/findings?verdit=exposed", "/machines?tga=web", "/scans?state=broken", "/findings?sort=size", "/findings?group=owner", "/findings?order=up", "/machines?order=up",
		"/api/v1/scans?stat=failed", "/api/v1/trend?tga=web", "/api/v1/detections/counts?found=perhaps", "/api/v1/reports?state=broken"} {
		if a := c.send("GET", path, "", nil); a.status != 400 {
			t.Errorf("GET %s: %d", path, a.status)
		}
	}
	c.page("/findings", fmt.Sprint(all, " findings in "), "Known exploited")
	c.page("/findings?group=machine", fmt.Sprint(all, " findings on 3 machines"))
	c.page("/findings?group=none&sort=priority&order=desc", "The highest priority first Group by", "High")
	c.page("/findings?state=open&state=resolved&kev=false&owner=", "2 machines were not checked, so something may be missing here")
	found := c.want("/api/v1/findings?detection=CVE-2024-6387&machine=" + mounts["debian12"])
	id := text(found, "items.0.id")
	c.page("/findings/" + id + "?state=open&sort=urgency&order=desc")
	alpine := text(c.want("/api/v1/findings?detection=CVE-2024-6387&machine="+mounts["alpine319"]), "items.0.id")
	c.page("/findings/" + alpine)
	c.want("/api/v1/findings/" + id)
	c.want("/api/v1/findings/" + id + "/history")
	c.want("/api/v1/findings/counts?state=open")
	c.want("/api/v1/findings?sort=due&order=asc&limit=2")
	if a = c.send("GET", "/api/v1/findings?verdit=exposed", "", nil); a.status != 400 || text(a.data, "error.field") != "verdit" {
		t.Errorf("a mistyped filter: %d %s", a.status, a.body)
	}
	if a = c.send("GET", "/api/v1/findings?limit=100000", "", nil); a.status != 400 {
		t.Errorf("a limit that is too large: %d", a.status)
	}
	c.page("/fixes")
	fixes := c.want("/api/v1/fixes?kev=false")
	key := ""
	for _, f := range at(fixes, "items").([]any) {
		if text(f, "package") == "openssh" && text(f, "kind") == "update" {
			key = text(f, "key")
		}
	}
	c.page("/fixes/" + key)
	c.want("/api/v1/fixes/" + key)
	c.page("/search?q=openssh")
	c.want("/api/v1/search?q=CVE-2024")
	c.want("/api/v1/trend?tag=web")
	for path, begins := range map[string]string{"/findings/export?state=open": "finding_id,", "/findings/export?format=json": "{", "/api/v1/findings/export?format=xlsx&columns=machine,verdict": "PK"} {
		a = c.send("GET", path, "", nil)
		if a.status != 200 || a.header.Get("Provaset-Rows") != fmt.Sprint(all) || !strings.Contains(a.header.Get("Content-Disposition"), fmt.Sprintf("-%d-rows.", all)) || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}
	for path, begins := range map[string]string{"/fixes/export": "package,", "/fixes/" + key + "/export": "machine,", "/machines/export": "name,", "/machines/export?format=xlsx&tag=web": "PK", "/scans/export": "id,", "/scans/export?format=json": "{",
		"/exceptions/export": "", "/detections/export": "detection_id,"} {
		a = c.send("GET", path, "", nil)
		if a.status != 200 || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}

	// Work on findings.
	one := c.page("/findings/" + id)
	one.submit("/findings/"+id, url.Values{"owner": {"Data"}, "due": {"2027-02-31"}, "ticket": {"http://tickets.example.com/1"}}, 400, "").has("2 fields need a look: the due date and the ticket")
	one.submit("/findings/"+id, url.Values{"work": {"in_progress"}, "owner": {"Data"}, "due": {"2027-03-01"}, "ticket": {"https://tickets.example.com/1"}, "note": {"waits for the window"}}, 303, "/findings/"+id).follow("The changes are saved")
	if f := c.want("/api/v1/findings/" + id); text(f, "finding.work.due_at") != "2027-03-01T23:59:59Z" {
		t.Errorf("the due date: %v", at(f, "finding.work"))
	}
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "2027-04-01", "work": "none"}, 200)
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "soon"}, 400)
	if n := c.call("PATCH", "/api/v1/findings", map[string]any{"filter": "state=open&machine=" + mounts["rocky9"], "owner": "Build"}, 200); at(n, "changed") != 5.0 {
		t.Errorf("changed: %v", n)
	}
	c.call("PATCH", "/api/v1/findings", map[string]any{"owner": "Build"}, 400) // nothing is named: never "all"
	both := url.Values{"finding": {id, alpine}, "do": {"owner"}}
	c.page("/findings?group=machine").submit("/findings/selection", both, 200, "").has("Set the owner of 2 findings?", "They are on 2 machines").
		submit("/findings/change", url.Values{"owner": {"Platform"}}, 303, "/findings").follow("2 findings belong to Platform now")
	both.Set("do", "due")
	c.page("/findings").submit("/findings/selection", both, 200, "").submit("/findings/change", url.Values{"due": {"tomorrow"}}, 400, "").has("Give a date as year, month and day")
	c.page("/findings/selection?state=open", fmt.Sprintf("Change all %d findings that match the filter", all)).submit("/findings/change", url.Values{"do": {"note"}, "note": {"seen by the team"}}, 303, "/findings")
	if n := c.want("/api/v1/findings?limit=200"); !strings.Contains(fmt.Sprint(n), "waits for the window") || strings.Count(fmt.Sprint(n), "seen by the team") != all {
		t.Errorf("a note for all of them: %v", n)
	}
	filter := c.page("/findings/save-filter?kev=true", "Matches now 1 finding")
	filter.submit("/filters", url.Values{"name": {""}}, 400, "")
	filter.submit("/filters", url.Values{"name": {"Exploited"}, "overview": {"yes"}}, 303, "/findings").follow("The filter Exploited is saved", "1 Exploited")
	filter = c.page("/findings/save-filter?kev=true")
	filter.submit("/filters/"+filter.find(`action="/filters/([a-z2-7]{26})/delete"`)+"/delete", nil, 303, "/findings/save-filter")
	c.page("/fixes/save-filter?kev=true")
	c.page("/machines/save-filter?tag=web")

	workAndLook(t, c, mounts["debian12"])
	attacksAndOneFlaw(t, c)

	// Exceptions.
	accept := c.page("/exceptions/new?finding=" + id)
	accept.submit("/exceptions", url.Values{"until": {"2099-01-01"}}, 400, "").has("2 fields need a look: the reason and the end date")
	soon, later := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly), time.Now().UTC().AddDate(0, 0, 60).Format(time.DateOnly)
	accept.submit("/exceptions", url.Values{"kind": {"risk"}, "scope": {"one"}, "why": {"No way in from outside"}, "until": {soon}}, 303, "/findings/"+id).follow("The risk of 1 finding is accepted until", "Exposed.")
	c.page("/", "1 finding is exposed on 1 of 5 machines")
	both.Set("do", "accept")
	c.page("/findings").submit("/findings/selection", both, 200, "").has("1 is under an exception already")
	exception := text(c.want("/api/v1/exceptions?state=in_force"), "items.0.id")
	c.page("/exceptions", "1 is in force", "No way in from outside")
	x := c.page("/exceptions/"+exception, "It covers 1 finding, which stays exposed")
	x.submit("/exceptions/extend", url.Values{"until": {later}}, 400, "").has("1 field needs a look: the reason")
	x.submit("/exceptions/extend", url.Values{"until": {later}, "why2": {"The window has moved"}}, 303, "/exceptions/"+exception).follow("The window has moved")
	c.want("/api/v1/exceptions/" + exception)
	c.want("/api/v1/exceptions/" + exception + "/findings")
	c.page("/exceptions/"+exception).submit("/exceptions/revoke", nil, 303, "/exceptions").follow("1 finding is back in the open list", "Ended by a person")
	made2 := c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "false_alarm", "scope": "tag", "tag": "web", "detection_id": "CVE-2023-4911", "reason": "A test", "expires_at": soon}, 201)
	second := text(made2, "exceptions.0.id")
	c.call("POST", "/api/v1/exceptions/extend", map[string]any{"ids": []string{second}, "reason": "Still", "expires_at": time.Now().UTC().AddDate(0, 0, 90).Format(time.DateOnly)}, 200)
	c.call("POST", "/api/v1/exceptions/revoke", map[string]any{"ids": []string{second}}, 200)

	// Due dates.
	due := c.page("/settings/due-dates", "Off. No finding has a due date, so none can be late")
	due.submit("/settings/due-dates", url.Values{"critical-all": {"soon"}, "do": {"save"}}, 400, "").has("Nothing was saved", "Give a whole number from 1 to 3,650")
	days := url.Values{"kev-all": {"14"}, "high-all": {"30"}, "high-net": {"7"}, "critical-all": {""}, "medium-all": {""}, "low-all": {""}, "do": {"preview"}}
	due.submit("/settings/due-dates", days, 200, "").has("Not saved yet").submit("/settings/due-dates", url.Values{"do": {"save"}}, 303, "/settings/due-dates").follow("Version 1 is in force")
	c.want("/api/v1/targets")
	rules := map[string]any{"rules": []any{map[string]any{"name": "Exposed by version", "days": 90, "verdicts": []string{"exposed_by_version"}}}}
	c.call("POST", "/api/v1/targets/preview", rules, 200)
	c.call("POST", "/api/v1/targets", rules, 200)
	c.page("/settings/due-dates", "The policy in force has rules that this page cannot show")

	// A machine is repaired: the finding is resolved.
	status := filepath.Join(e.dir, "mounts", "debian12", "var/lib/dpkg/status")
	packages, err := os.ReadFile(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(status, bytes.ReplaceAll(packages, []byte("1:9.2p1-2+deb12u2"), []byte("1:9.2p1-2+deb12u7")), 0o644); err != nil {
		t.Fatal(err)
	}
	c.page("/findings/"+id).submit("/findings/"+id+"/check", nil, 303, "/findings/"+id)
	eventually(t, "the finding to be resolved", func() bool { return text(c.want("/api/v1/findings/"+id), "finding.state") == "resolved" })
	c.page("/findings/"+id, "Resolved. A scan read the fixed version", "A fixed version is installed")
	c.page("/findings/closed", "2 findings closed in the last 30 days")
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"note": "too late"}, 409)
	both = url.Values{"finding": {alpine}, "do": {"again"}}
	c.page("/findings").submit("/findings/selection", both, 200, "").has("Check 1 machine again?").submit("/findings/check", nil, 303, "/findings").follow("1 machine is being checked now")
	eventually(t, "a third scan", ended(text(c.call("POST", "/api/v1/findings/check", map[string]any{"ids": []string{alpine}}, 201), "id")))
	c.page("/fixes/"+key).submit("/findings/check", nil, 303, ".*")

	// Machines, one and many.
	c.page("/machines?tag=web&sort=last_scan", "3 machines 3 checked today")
	c.page("/machines", "5 machines 3 checked today", "Login failed Never", "No connection Never")
	debian := "/machines/" + mounts["debian12"]
	c.page(debian+"/scans", "Last 3 scans", "CVE-2024-6387 is closed and 1 more")
	edit := c.page(debian + "/edit")
	edit.submit(debian, url.Values{"mname": {""}}, 400, "").has("The changes were not saved", "1 to 100 visible characters")
	edit.submit(debian, url.Values{"mname": {"web-01"}, "mtags": {"web, production"}, "importance": {"high"}, "mnote": {"in the first rack"}}, 303, debian+"/edit").follow("The changes are saved", "in the first rack")
	c.want("/api/v1" + debian)
	c.call("PATCH", "/api/v1"+debian, map[string]any{"owner": "Web"}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"filter": "tag=web", "add_tags": []string{"linux"}}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"ids": []string{sshID}, "filter": "", "add_tags": []string{"linux"}}, 400)
	some := url.Values{"machine": {sshID, mail}, "do": {"tag"}}
	tag := c.page("/machines").submit("/machines/selection", some, 200, "").has("Add a tag to 2 machines?")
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
	c.page("/machines/selection?tag=web", "What should happen to all 3 machines?").submit("/machines/change", url.Values{"do": {"again"}}, 303, "/machines")
	eventually(t, "a scan of a selection", idle)
	edge := "/machines/" + mounts["alpine319"]
	c.page("/access", "1 was read less well than before", "Settings of the ssh server CVE-2024-6387")
	less := c.want("/api/v1/logs?last=true&result=part&machine=" + mounts["alpine319"])
	if x := c.want(fmt.Sprintf("/api/v1/scans/%s/targets/%v/log/compare", text(less, "items.0.scan_id"), at(less, "items.0.position"))); text(less, "items.0.cause") != "read_less" || text(x, "changes.0.kind") != "lost" || text(x, "changes.0.name") != "sshd" {
		t.Errorf("a scan that read less: %.900s\n%.900s", fmt.Sprint(less), fmt.Sprint(x))
	}
	today := time.Now().UTC().Format("2 Jan")
	c.page(edge+"/access", "Lost since the last good scan", "could be read on "+today+" and cannot be read since "+today).
		submit("/access/acknowledge", nil, 303, edge+"/access").follow("What cannot be read stays unknown, and unknown is never shown as good")
	c.page(edge).submit(edge+"/check", nil, 303, edge)
	eventually(t, "one more scan", idle)
	c.page("/access").submit("/access/check", nil, 303, "/scans/"+anID)
	c.want("/api/v1/access")
	c.call("POST", "/api/v1/access/check", map[string]any{"ids": []string{sshID}}, 201)
	c.call("POST", "/api/v1/access/acknowledge", map[string]any{"ids": []string{sshID}}, 200)
	c.want("/api/v1/credentials")
	c.page("/credentials/"+keyID, "2 machines use it", "Not possible while 2 machines use it")
	if a = c.send("POST", "/credentials/"+keyID+"/delete", "application/x-www-form-urlencoded", nil); a.status != 409 {
		t.Errorf("deleting a key that machines use: %d %s", a.status, a.main())
	}
	c.page("/machines/"+mail+"/remove", "Remove mail-01?").submit("/machines/"+mail+"/delete", url.Values{"why": {"It is gone"}}, 303, "/machines").follow("mail-01 is removed")
	if a = c.send("DELETE", "/api/v1/machines/"+mounts["rocky9"]+"?reason=gone", "", nil); a.status != 204 {
		t.Errorf("deleting a machine: %d %s", a.status, a.body)
	}
	if a = c.send("GET", "/machines/"+mounts["rocky9"], "", nil); a.status != 404 {
		t.Errorf("a deleted machine: %d", a.status)
	}

	// The machine shows another host key: an admin decides.
	e.target.change()
	eventually(t, "all scans to end", idle)
	started = c.page("/machines/"+sshID+"/access").submit("/access/check", nil, 303, "/scans/"+anID)
	eventually(t, "the refused login", ended(started.id()))
	c.page("/scans/"+started.id(), "The machine still needs work", "db-replica-03 Host key changed")
	c.page("/machines/"+sshID, "The host key changed. The login was refused")
	c.page("/access", "Host key changed 1", "Provaset stopped before the login")
	c.page("/", "db-replica-03 Not checked The host key changed")
	c.page("/host-keys", "1 changed key waits for a decision")
	changed := c.page("/machines/"+sshID+"/host-key", "db-replica-03 shows another host key")
	fingerprint, waiting = changed.find(`name="fingerprint" value="([^"]+)"`), changed.find(`action="/host-keys/([a-z2-7]{26})/approve-changed"`)
	if fingerprint != ssh.FingerprintSHA256(e.target.key.PublicKey()) {
		t.Fatalf("the changed key: %s", changed.main())
	}
	// The way of a first key does not lead around the admin.
	if a = c.send("POST", "/host-keys/"+waiting+"/approve", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"fingerprint": {fingerprint}, "by": {"hand"}}.Encode())); a.status != 409 {
		t.Errorf("a changed key as a first one: %d %s", a.status, a.main())
	}
	changed.submit("/host-keys/"+waiting+"/approve-changed", url.Values{"what": {"new"}}, 400, "").has("1 field needs a look: the reason")
	a = changed.submit("/host-keys/"+waiting+"/approve-changed", url.Values{"what": {"new"}, "why": {"It was rebuilt"}}, 303, "/machines/"+anID)
	a.follow("A new machine was started at this address", "Never checked")
	rebuilt := a.id()
	if rebuilt == sshID {
		t.Error("a machine that starts new keeps its id")
	}
	// Another key once more, and this time nobody wants it.
	eventually(t, "its first scan", idle)
	e.target.change()
	c.page("/machines/"+rebuilt+"/access").submit("/access/check", nil, 303, "/scans/"+anID)
	eventually(t, "the refused login", idle)
	changed = c.page("/machines/" + rebuilt + "/host-key")
	waiting = changed.find(`action="/host-keys/([a-z2-7]{26})/approve-changed"`)
	changed.submit("/host-keys/"+waiting+"/reject", nil, 303, "/machines/"+rebuilt).follow("The new host key is refused", "A person has decided about its host key. The next scan tries the login again")

	// Schedules.
	plan := c.page("/schedules/new")
	plan.submit("/schedules", url.Values{"what": {"tag"}, "cadence": {"weekly"}, "time": {"25:99"}, "zone": {"Moon/Crater"}, "do": {"save"}}, 400, "").has("4 fields need a look: Tags , Days , Start at and Time zone")
	weekly := url.Values{"name": {"Nightly"}, "what": {"tag"}, "tag": {"web"}, "cadence": {"weekly"}, "day": {"mon", "thu"}, "time": {"02:30"}, "zone": {"Europe/Berlin"}, "until": {"06:00"}, "do": {"preview"}}
	plan.submit("/schedules", weekly, 200, "").has("The next runs Local time UTC").submit("/schedules", url.Values{"do": {"save"}}, 303, "/schedules").follow("The schedule Nightly is saved")
	schedule := text(c.want("/api/v1/schedules"), "items.0.id")
	nightly := c.page("/schedules/"+schedule, "It scans 2 machines")
	nightly.submit("/schedules/"+schedule, url.Values{"until": {"05:00"}, "do": {"save"}}, 303, ".*")
	nightly.submit("/schedules/"+schedule+"/run", nil, 303, "/scans/"+anID).follow("Nightly")
	eventually(t, "the run of the schedule", idle)
	x2 := c.call("PATCH", "/api/v1/schedules/"+schedule, map[string]any{"cadence": map[string]any{"kind": "daily", "hour": 3, "zone": "UTC"}}, 200)
	if text(x2, "name") != "Nightly" || at(x2, "cadence.weekdays") != nil || at(x2, "enabled") != true {
		t.Errorf("a schedule after a change of its cadence: %v", x2)
	}
	c.want("/api/v1/schedules/" + schedule)
	eventually(t, "the run of the schedule", ended(text(c.call("POST", "/api/v1/schedules/"+schedule+"/run", nil, 201), "id")))
	other := text(c.call("POST", "/api/v1/schedules", map[string]any{"name": "Monthly", "all": true, "cadence": map[string]any{"kind": "monthly", "day": -1, "zone": "UTC"}}, 201), "id")
	if a = c.send("DELETE", "/api/v1/schedules/"+other, "", nil); a.status != 204 {
		t.Errorf("deleting a schedule: %d", a.status)
	}
	c.page("/machines/"+mounts["debian12"]+"/scans", "Nightly", "Takes the machine because of the tag web")
	big := text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
	c.page("/scans/" + big)
	c.send("POST", "/scans/"+big+"/cancel", "application/x-www-form-urlencoded", nil)
	eventually(t, "the end of the cancelled scan", ended(big))
	big = text(c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201), "id")
	c.send("POST", "/api/v1/scans/"+big+"/cancel", "", nil)
	eventually(t, "the end of the cancelled scan", ended(big))

	// Discovery.
	if a = c.send("POST", "/discovery", "application/x-www-form-urlencoded", strings.NewReader("net=8.8.8.0%2F24&port=22")); a.status != 400 {
		t.Errorf("a network that the configuration does not allow: %d %s", a.status, a.main())
	}
	started = c.page("/discovery").submit("/discovery", url.Values{"net": {"127.91.0.8/29"}, "other": {e.port}, "port": {}}, 303, "/discovery/"+anID)
	search := started.id()
	eventually(t, "the search", func() bool { return text(c.want("/api/v1/discoveries/"+search), "state") == "completed" })
	hits := c.page("/discovery/"+search, "1 new machine", "1 is in your list")
	hits.submit("/discovery/"+search+"/add", url.Values{"addr": {"127.91.0.11"}}, 200, "").has("Add 1 machine", "Way in").
		submit("/discovery/"+search+"/add", url.Values{"name": {"cache-01"}, "tags": {"cache"}}, 303, "/host-keys").follow("1 machine was added")
	// The key is fetched in the background. On a busy computer the page can be faster.
	eventually(t, "the host key of cache-01", func() bool {
		return strings.Contains(c.send("GET", "/host-keys", "", nil).main(), "cache-01")
	})
	started = c.page("/discovery").submit("/discovery", url.Values{"net": {"127.91.0.0/24"}, "other": {"1"}, "port": {}}, 303, "/discovery/"+anID)
	started.follow().submit("/discovery/"+started.id()+"/cancel", nil, 303, "/discovery/"+started.id())
	c.page("/discovery", e.port+" 2 1 Completed")

	reportsAndMessages(t, c, mounts["debian12"], schedule)
	settingsAndPeople(t, c)
	c.page("/schedules/"+schedule).submit("/schedules/"+schedule, url.Values{"do": {"off"}}, 303, "/schedules/"+schedule)
	c.page("/schedules/"+schedule).submit("/schedules/"+schedule+"/delete", nil, 303, "/schedules")

	for path, want := range map[string]string{"/static/app.css": "", "/healthz": "ok"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || len(a.body) == 0 || !strings.HasPrefix(string(a.body), want) {
			t.Errorf("%s: %d %.100s", path, a.status, a.body)
		}
	}

	// Every route was called.
	for name, route := range k.routes {
		if !k.called[name] && route.Handler != nil { // web.TestEveryRouteIsBuilt lists the pages that are to come
			t.Errorf("no test calls %s (%s)", name, route.Access)
		}
	}
	for _, line := range strings.Split(e.r.log.String(), "\n") {
		if strings.Contains(line, "panic") || strings.Contains(line, "level=ERROR") {
			t.Errorf("the log has %.600s", line)
		}
	}

	e.r.stop()
	if err := e.r.wait(t); err != nil {
		t.Errorf("the console does not end cleanly: %v", err)
	}
	if err := e.r.Close(); err != nil {
		t.Error(err)
	}
	e.r.client.CloseIdleConnections()
	var left []string
	for range 50 {
		if left = goroutines(ofTheConsole...); len(left) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(left) > 0 {
		t.Errorf("%d goroutines are left behind, the first one:\n%s", len(left), left[0])
	}
}

// reportsAndMessages makes reports in every format, plans one, and sends
// messages to a server whose certificate nobody knows.
func reportsAndMessages(t *testing.T, c *client, machine, schedule string) {
	t.Helper()
	ready := func(id string) {
		t.Helper()
		eventually(t, "the report", func() bool {
			r := c.want("/api/v1/reports/" + id)
			if text(r, "state") == "failed" {
				t.Fatalf("the report failed: %v", r)
			}
			return text(r, "state") == "ready"
		})
	}
	c.page("/reports", "There is no report yet")
	blank := c.page("/reports/new?type=technical&machine=" + machine)
	blank.submit("/reports", url.Values{"title": {""}, "zone": {"Moon/Crater"}}, 400, "").has("2 fields need a look: the title and the time zone")
	draft := blank.submit("/reports", url.Values{"do": {"preview"}}, 200, "").has("What it will contain 1 finding is exposed on 1 of 1 machine.").find(`"(/reports/draft\?[^"]+)"`)
	if a := c.send("GET", draft, "", nil); a.status != 200 || !strings.Contains(string(a.body), "web-01") {
		t.Errorf("the draft: %d %s", a.status, a.main())
	}
	a := blank.submit("/reports", url.Values{"format": {"pdf", "html"}}, 303, "/reports/"+anID)
	id := a.id()
	a.follow("Findings of web-01, in detail")
	ready(id)
	c.page("/reports/"+id, "1 finding is exposed on 1 of 1 machine", "2 pages, A4", "Nobody got this report from Provaset")
	for format, begins := range map[string]string{"pdf": "%PDF-", "html": "<!doctype html>", "csv": "report_id,", "xlsx": "PK", "json": "{"} {
		a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil)
		if a.status != 200 || !strings.HasPrefix(strings.ToLower(string(a.body)), strings.ToLower(begins)) || a.header.Get("Provaset-SHA256") != fmt.Sprintf("%x", sha256.Sum256(a.body)) ||
			!strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %v %.60q", format, a.status, a.header, a.body)
		}
	}
	c.page("/reports/"+id).submit("/reports/"+id, url.Values{"action": {"keep"}}, 303, "/reports/"+id)
	c.page("/reports", "This report is kept without end", "1 report the newest first")
	c.want("/api/v1/reports")
	one := text(c.call("POST", "/api/v1/reports", map[string]any{"type": "executive", "title": "Summary", "formats": []string{"html"}}, 201), "reports.0.id")
	ready(one)
	if a := c.send("GET", "/api/v1/reports/"+one+"/files/html", "", nil); a.status != 200 {
		t.Errorf("a file through the API: %d", a.status)
	}
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{"keep": true}, 200)
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{}, 400)
	c.page("/reports").submit("/reports/selection", url.Values{"report": {one}, "do": {"keep"}}, 303, "/reports")
	zip := c.page("/reports").submit("/reports/selection", url.Values{"report": {one, id}, "do": {"zip"}}, 200, "")
	if !bytes.HasPrefix(zip.body, []byte("PK")) {
		t.Errorf("two reports in one file: %v %.100q", zip.header, zip.body)
	}
	if a := c.send("DELETE", "/api/v1/reports/"+one, "", nil); a.status != 204 {
		t.Errorf("deleting a report: %d %s", a.status, a.body)
	}

	// A brand with a logo, a template with the brand, a plan with the template.
	blank = c.page("/reports/brands/new")
	blank.submit("/reports/brands", url.Values{"name": {"Fennmark"}, "colour": {"yellow"}}, 400, "").has("The brand was not saved", "Write the colour as # and six digits")
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	made := blank.submit("/reports/brands", url.Values{"name": {"Fennmark"}, "colour": {"#1f4e79"}}, 303, "/reports/brands/"+anID, upload{"logo", "logo.png", logo.Bytes()})
	brand := made.id()
	made.follow("The brand Fennmark is saved")
	c.page("/reports/brands", "There is no template yet", "Fennmark")
	if a := c.send("GET", "/reports/brands/logo/"+brand, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo: %d %v", a.status, a.header)
	}
	c.page("/reports/brands/"+brand).submit("/reports/brands/"+brand, url.Values{"foot": {"Internal"}, "nologo": {"1"}}, 303, "/reports/brands/"+brand)
	if a := c.send("GET", "/reports/brands/logo/"+brand, "", nil); a.status != 404 {
		t.Errorf("a removed logo: %d", a.status)
	}
	blank = c.page(c.page("/reports/templates").find(`"(/reports/templates/new\?[^"]*remediation[^"]*)"`), "Remediation plan")
	blank.submit("/reports/templates", url.Values{"name": {""}}, 400, "").has("The template was not saved")
	made = blank.submit("/reports/templates", url.Values{"name": {"Fixes for an owner"}, "brand": {brand}, "format": {"pdf"}}, 303, "/reports/templates/"+anID)
	template := made.id()
	made.follow("The template Fixes for an owner is saved")
	c.want("/api/v1/report-templates")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template, nil, 303, ".*")
	c.page("/reports/brands/"+brand, "1 template uses it").submit("/reports/brands/"+brand, url.Values{"do": {"delete"}}, 409, "").has("Nothing was deleted", "Fixes for an owner")

	// Plans.
	if a := c.send("POST", "/reports/plans", "application/x-www-form-urlencoded", strings.NewReader("type=executive")); a.status != 400 {
		t.Errorf("a plan without a name: %d %s", a.status, a.main())
	}
	plan := c.page("/reports/new?when=plan&template="+template, "From the template Fixes for an owner")
	plan.submit("/reports", url.Values{"when": {"plan"}, "pname": {""}}, 400, "").has("1 field needs a look: the name of the planned report")
	after := plan.submit("/reports", url.Values{"when": {"plan"}, "every": {"after"}, "after": {schedule}, "pname": {"After the nightly scan"}}, 303, "/reports/plans/"+anID).id()
	c.page("/reports/plans/"+after, "It runs when the scan of the schedule has ended")
	monthly := c.page("/reports/new?type=executive").submit("/reports", url.Values{"when": {"plan"}, "every": {"month"}, "mday": {"1"}, "time": {"07:00"}, "pname": {"Every month"}, "period": {"month"}, "format": {"html"}}, 303, "/reports/plans/"+anID)
	to := "/reports/plans/" + monthly.id()
	monthly.follow("The report Every month is planned", "1 January")
	c.page("/reports/plans", "2 of 2 are on")
	c.page(to).submit(to, url.Values{"do": {"off"}}, 303, to)
	c.page(to, "Switch on").submit(to, url.Values{"do": {"on"}}, 303, to)
	c.page(c.page(to).find(`"(/reports/new\?plan=[^"]*)"`)).submit(to, url.Values{"time": {"08:00"}}, 303, to)
	run := c.page(to).submit(to+"/run", nil, 303, "/reports/"+anID)
	ready(run.id())
	c.want("/api/v1/report-plans")
	ready(text(c.call("POST", "/api/v1"+strings.Replace(to, "/reports/plans", "/report-plans", 1)+"/run", nil, 201), "reports.0.id"))
	c.page(to, "Earlier runs").submit(to+"/delete", nil, 303, "/reports/plans")
	c.page("/reports/templates/"+template).submit("/reports/templates/"+template, url.Values{"do": {"delete"}}, 409, "").has("After the nightly scan") // the other plan uses it
	c.page("/reports/plans/"+after).submit("/reports/plans/"+after+"/delete", nil, 303, "/reports/plans")
	if a := c.send("POST", "/reports/templates/"+template+"/delete", "application/x-www-form-urlencoded", nil); a.status != 303 {
		t.Errorf("deleting a template: %d %s", a.status, a.main())
	}
	if a := c.send("POST", "/reports/brands/"+brand+"/delete", "application/x-www-form-urlencoded", nil); a.status != 303 {
		t.Errorf("deleting a brand: %d %s", a.status, a.main())
	}
	customReport(t, c, machine, id, ready)
	mail := c.page("/settings/reports")
	mail.submit("/settings/reports", url.Values{"dom": {"not a domain"}}, 400, "").has("Nothing was changed", "is no mail domain")
	mail.submit("/settings/reports", url.Values{"dom": {"example.com\nexample.org"}}, 303, "/settings/notifications").follow("Reports can go as a file to example.com, example.org")

	// Messages.
	hook := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(hook.Close)
	hook.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.page("/settings/notifications/new?kind=smtp").submit("/settings/notifications", url.Values{"name": {"Mail"}, "srv": {"mail example"}, "from": {"nobody"}, "to": {"x"}}, 400, "").has("Nothing was saved")
	blank = c.page("/settings/notifications/new?kind=webhook")
	blank.submit("/settings/notifications", url.Values{"name": {"Chat"}, "url": {"http://127.0.0.1/"}}, 400, "").has("2 fields need a look: the address and the secret")
	made = blank.submit("/settings/notifications", url.Values{"name": {"Chat"}, "url": {hook.URL + "/hook"}, "sec": {"a shared key of enough letters"}, "event-report-ready": {"now"}, "event-finding-exposed": {"daily"}}, 303, "/settings/notifications/"+anID)
	to = "/settings/notifications/" + made.id()
	made.follow("Chat is added", "No message")
	c.page(to).submit(to, url.Values{"name": {"Chat room"}}, 303, to) // an empty secret keeps what is stored
	tried := c.page(to).submit(to+"/test", nil, 303, to).follow("The test message did not arrive", "signed by nobody whom this console trusts", "Given up after 1 try")
	if strings.Contains(tried.text, "trusts..") {
		t.Error("two full stops after what the server said")
	}
	c.page("/settings/notifications", "1 of them does not accept messages now").submit("/settings/notifications", url.Values{"at": {"08:30"}, "zone": {"Europe/Berlin"}}, 303, "/settings/notifications")
	if a := c.page("/settings/notifications"); !strings.Contains(string(a.body), `value="08:30"`) {
		t.Errorf("the time of the daily summary: %s", a.main())
	}
	// A report that is ready is a reason for a message, and that fails as well.
	ready(text(c.call("POST", "/api/v1/reports", map[string]any{"type": "coverage", "title": "Coverage", "formats": []string{"html"}}, 201), "reports.0.id"))
	eventually(t, "the message about the report", func() bool { return strings.Contains(string(c.page(to).body), `action="`+to+`/resend"`) })
	c.page(to, "The report “Coverage” is ready").submit(to+"/resend", nil, 303, to).follow("The message is sent again")
	c.page(to).submit(to, url.Values{"do": {"delete"}}, 303, "/settings/notifications")
	if a := c.send("POST", to+"/delete", "application/x-www-form-urlencoded", nil); a.status != 404 {
		t.Errorf("deleting what is deleted: %d", a.status)
	}
}

// customReport collects a basket from the lists, and makes, saves, copies and
// plans a report of its own parts through the API. The builder and the page of
// the basket are to come: until then the pages for the nine types must neither
// show such a report wrongly nor take its parts away.
func customReport(t *testing.T, c *client, machine, technical string, ready func(id string)) {
	t.Helper()
	finding := text(c.want("/api/v1/findings?limit=1"), "items.0.id")
	send := func(fill url.Values, status int, to string) answer {
		t.Helper()
		a := c.send("POST", "/reports/basket", "application/x-www-form-urlencoded", strings.NewReader(fill.Encode()))
		if a.status != status || a.header.Get("Location") != to {
			t.Errorf("the basket gets %v: %d to %q %s", fill, a.status, a.header.Get("Location"), a.main())
		}
		return a
	}
	send(url.Values{"do": {"add finding"}, "finding": {finding}}, 303, "/reports/basket")
	send(url.Values{"do": {"add finding"}, "query": {"state=open"}, "next": {"/findings"}}, 303, "/findings")
	send(url.Values{"do": {"add machine"}, "machine": {machine}, "next": {"//evil.example"}}, 303, "/")
	send(url.Values{"do": {"add detection"}, "detection": {"CVE-2024-6387"}}, 303, "/reports/basket")
	send(url.Values{"do": {"add"}, "finding": {finding}}, 400, "")
	send(url.Values{"do": {"add update"}}, 400, "")
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n < 3 {
		t.Errorf("%d entries in the basket", n)
	}
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "machine", "filter": "tag=nowhere"}, 200)
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "update", "ids": []string{"x"}}, 400)
	if a := c.send("DELETE", "/api/v1/report-basket?kind=detection&id=CVE-2024-6387", "", nil); a.status != 200 {
		t.Errorf("taking an entry out: %d %s", a.status, a.body)
	}
	if n := len(at(c.want("/api/v1/report-catalogue"), "starters").([]any)); n != 3 {
		t.Errorf("%d starting points", n)
	}

	definition := map[string]any{"type": "custom", "title": "Only what we chose", "cover_note": "For Monday", "formats": []string{"pdf", "docx", "pptx", "md", "xlsx"},
		"items": []any{map[string]any{"section": "technical.findings", "group": "attacks", "detail": "summary"}, map[string]any{"section": "text", "text": "Hello"}, map[string]any{"section": "executive.answer"}}}
	if size := c.call("POST", "/api/v1/reports/preview", definition, 200); at(size, "exact") != true || at(size, "pages") == 0.0 || len(at(size, "sections").([]any)) != 5 {
		t.Errorf("the preview: %v", size)
	}
	c.call("POST", "/api/v1/reports/preview", map[string]any{"type": "custom"}, 400)
	id := text(c.call("POST", "/api/v1/reports", definition, 201), "reports.0.id")
	ready(id)
	for format, begins := range map[string]string{"docx": "PK", "pptx": "PK", "md": "# Only what we chose"} {
		if a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %.60q", format, a.status, a.body)
		}
	}
	c.page("/reports/"+id, "Custom report", "Only what we chose", "Going on writing in it")
	c.page("/reports?type=custom", "Only what we chose", "1 report")

	// One of the nine types as a Word document, from its page.
	c.page("/reports/"+technical, "Word", "Markdown")
	if a := c.send("GET", "/reports/"+technical+"/files/docx", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "PK") {
		t.Errorf("a report as a Word document: %d %.60q", a.status, a.body)
	}

	// Saved and planned.
	made := text(c.call("POST", "/api/v1/report-templates", map[string]any{"name": "Nightly", "definition": definition}, 201), "id")
	c.want("/api/v1/report-templates/" + made)
	c.call("PATCH", "/api/v1/report-templates/"+made, map[string]any{"name": "Every night"}, 200)
	copied := text(c.call("POST", "/api/v1/report-templates/"+made+"/copy", map[string]any{}, 201), "id")
	again := c.send("POST", "/reports/templates/"+made+"/copy", "application/x-www-form-urlencoded", strings.NewReader("name="))
	if again.status != 303 || !strings.HasPrefix(again.header.Get("Location"), "/reports/builder?template=") {
		t.Errorf("a copy: %d to %q", again.status, again.header.Get("Location"))
	}
	c.page("/reports/templates", "Every night", "Copy of Every night", "3 parts")
	plan := text(c.call("POST", "/api/v1/report-plans", map[string]any{"name": "By a program", "template_id": made, "by_hand": true}, 201), "id")
	c.want("/api/v1/report-plans/" + plan)
	c.page("/reports/plans/"+plan, "Custom report", "3 parts")
	c.call("PATCH", "/api/v1/report-plans/"+plan, map[string]any{"definition": definition}, 200)
	// The forms of the nine types do not know the parts. They lead to the builder,
	// whether somebody opens them or sends them.
	for from, to := range map[string]string{"GET /reports/new?template=" + made: "template=" + made, "GET /reports/new?plan=" + plan: "plan=" + plan, "GET /reports/new?report=" + id: "report=" + id, "GET /reports/templates/" + made: "template=" + made,
		"POST /reports/templates/" + made: "template=" + made, "POST /reports/plans/" + plan: "plan=" + plan} {
		method, path, _ := strings.Cut(from, " ")
		if a := c.send(method, path, "application/x-www-form-urlencoded", strings.NewReader("name=Lost&pname=Lost&type=executive&title=Lost")); a.status != 303 || a.header.Get("Location") != "/reports/builder?"+to {
			t.Errorf("%s: %d to %q", from, a.status, a.header.Get("Location"))
		}
	}
	for path, items := range map[string]string{"/api/v1/report-plans/" + plan: "definition.items", "/api/v1/report-templates/" + made: "definition.items"} {
		if n := len(at(c.want(path), items).([]any)); n != 3 {
			t.Errorf("%s has %d parts after the forms were sent", path, n)
		}
	}

	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	picture := text(c.call("POST", "/api/v1/report-logos", map[string]any{"data": logo.Bytes()}, 201), "id")
	if a := c.send("GET", "/reports/logos/"+picture, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo of a report: %d %v", a.status, a.header)
	}
	c.call("POST", "/api/v1/report-logos", map[string]any{"data": []byte("GIF89a")}, 400)
	for _, path := range []string{"/api/v1/report-plans/" + plan, "/api/v1/report-templates/" + made, "/api/v1/report-templates/" + copied} {
		if a := c.send("DELETE", path, "", nil); a.status != 204 {
			t.Errorf("deleting %s: %d %s", path, a.status, a.body)
		}
	}
	send(url.Values{"do": {"remove finding"}, "finding": {finding}}, 303, "/reports/basket")
	send(url.Values{"do": {"clear"}}, 303, "/reports/basket")
	if n := len(at(c.want("/api/v1/report-basket"), "items").([]any)); n != 0 {
		t.Errorf("%d entries are left in the basket", n)
	}
}

// settingsAndPeople: users, tokens, one-time codes, the review workspace, the
// content and the audit log.
func settingsAndPeople(t *testing.T, c *client) {
	t.Helper()
	// Detections, content, review.
	c.page("/detections", "Provaset checks 18 flaws with content 1. 7 of them were studied one by one", "1 of the 2 machines whose system is known runs a platform with version data", "1 with Alpine 3.19.1")
	c.page("/detections?conditions=true", "Checks: version and settings remove")
	c.page("/detections?origin=feed&platform=debian+12&group=security&product=openssl&type=version", "4 flaws", "Product group: Cryptography remove")
	c.page("/detections/CVE-2024-6387", "Exposed on none of your 4 machines. 1 is affected, and whether it is exposed is unknown")
	c.page("/detections/CVE-2099-0002", "Found by version alone", "Whether an attacker can reach it was not checked")
	if a := c.send("GET", "/api/v1/detections/CVE-2099-0077", "", nil); a.status != 404 || !strings.Contains(string(a.body), "The number was rejected") {
		t.Errorf("a detection that was taken back: %d %s", a.status, a.body)
	}
	if words := c.want("/api/v1/detections/words"); at(words, "groups.0.label") != "Cryptography" {
		t.Errorf("the words of the catalogue: %v", words)
	}
	c.want("/api/v1/detections/coverage")
	c.want("/api/v1/detections?severity=high")
	c.want("/api/v1/detections/counts")
	c.want("/api/v1/detections/CVE-2024-6387")
	c.page("/settings/content", "7 loaded, none skipped").submit("/settings/content/pull", nil, 303, "/settings/content").follow("Version 1 is still the newest")
	c.call("POST", "/api/v1/content/pull", nil, 200)
	c.want("/api/v1/content/versions")
	if a := c.send("GET", "/review", "", nil); a.status != 403 { // an admin is no reviewer (decision C6)
		t.Errorf("an admin opens the review workspace: %d", a.status)
	}

	// Another person, who signs in with a one-time password.
	fresh := c.page("/settings/users/new")
	fresh.submit("/settings/users", url.Values{"name": {"a b"}}, 400, "").has("2 fields need a look")
	made := fresh.submit("/settings/users", url.Values{"name": {"rob"}, "dn": {"R. Hale"}, "role": {"viewer", "reviewer"}}, 200, "").has("It is shown only now")
	first := made.find(`>([a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4})<`)
	rob := ""
	for _, m := range regexp.MustCompile(`"/settings/users/([a-z2-7]{26})"`).FindAllStringSubmatch(string(c.page("/settings/users", "R. Hale").body), -1) {
		if strings.Contains(c.page("/settings/users/"+m[1]).text, "R. Hale") {
			rob = m[1]
		}
	}
	user := "/settings/users/" + rob
	c.page(user, "Has not signed in yet", "The person has to choose a new one")
	other := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	in := other.page("/login?next=" + url.QueryEscape("/review"))
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {"wrong"}}, 401, "").has("The user name or the password is wrong")
	time.Sleep(1100 * time.Millisecond) // the wait after a wrong password
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {first}}, 303, "/account").follow("Choose a password of your own", "It works once")
	if a := other.send("GET", "/review", "", nil); a.status == 200 || !strings.Contains(a.text+a.header.Get("Location"), "password") && a.header.Get("Location") != "/account" {
		t.Errorf("before the new password: %d to %q %s", a.status, a.header.Get("Location"), a.main())
	}
	pass := other.page("/account")
	pass.submit("/account/password", url.Values{"new": {"short"}, "rep": {"short"}}, 400, "").has("Your password was not changed")
	pass.submit("/account/password", url.Values{"new": {"seven grey herons"}, "rep": {"seven grey herons"}}, 303, "/").follow("Your password was changed", "The one-time password does not work any more")

	// The review workspace. The sample detections may have a name already.
	file := filepath.Join(c.r.cfg.ReviewDir, "CVE-2024-6387.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, regexp.MustCompile(`("reviewed_by":\s*)\[[^\]]*\]`).ReplaceAll(data, []byte("${1}[]")), 0o644); err != nil {
		t.Fatal(err)
	}
	other.page("/review", "7 files wait for a person")
	item := "/review/CVE-2024-6387"
	page := other.page(item, "No person has read this file yet")
	machine := regexp.MustCompile(`<option value="([a-z2-7]{26})"[^>]*>edge-01`).FindStringSubmatch(string(page.body))
	if machine == nil {
		t.Fatalf("the machine cannot be chosen: %s", page.main())
	}
	page.submit(item+"/evaluate#tried", url.Values{"machine": {machine[1]}}, 200, "")
	page.submit(item, url.Values{"do": {"reject"}}, 400, "").has("The decision needs a look: the comment")
	page.submit(item, url.Values{"do": {"approve"}}, 400, "").has("14 questions have no answer yet")
	yes := url.Values{"do": {"approve"}}
	for _, m := range regexp.MustCompile(`name="(q-[a-z0-9-]+)" value="yes"`).FindAllStringSubmatch(string(page.body), -1) {
		yes.Set(m[1], "yes")
	}
	if want := len(core.ReviewChecklist()); len(yes)-1 != want {
		t.Errorf("the page asks %d questions, want %d", len(yes)-1, want)
	}
	page.submit(item, yes, 303, "/review").follow("CVE-2024-6387 is approved", "6 files wait for a person")

	// One-time codes.
	const herons = "seven grey herons"
	setup := other.page("/account").submit("/account/totp", nil, 200, "").has("Until the last step nothing changes")
	key := `>([A-Z2-7]{4}(?: [A-Z2-7]{4})+)<`
	setup.submit("/account/totp/confirm", url.Values{"otp": {"000000"}}, 400, "").has("This code is not right")
	secret := strings.ReplaceAll(other.page("/account").submit("/account/totp", nil, 200, "").find(key), " ", "")
	time.Sleep(1100 * time.Millisecond)
	done := setup.submit("/account/totp/confirm", url.Values{"otp": {code(t, secret, time.Now())}}, 200, "").has("Save these ten codes")
	codes := regexp.MustCompile(`name="shown" value="([^"]+)"`).FindAllStringSubmatch(string(done.body), -1)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes: %s", len(codes), done.main())
	}
	if a := done.submit("/account/totp/codes-file", nil, 200, ""); !strings.Contains(string(a.body), codes[9][1]) || !strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
		t.Errorf("the codes as a file: %v %s", a.header, a.body)
	}
	other.page("/account").submit("/logout", nil, 303, "/login").follow("You are signed out")
	in = other.page("/login?next=" + url.QueryEscape("/findings"))
	in.submit("/login", url.Values{"name": {"rob"}, "pw": {herons}}, 303, "/login/code")
	ask := other.page("/login/code?next=%2Ffindings", "Enter your one-time code")
	ask.submit("/login/code", url.Values{"otp": {"123"}}, 400, "").has("neither a code of 6 digits nor one of your unused recovery codes")
	time.Sleep(1100 * time.Millisecond)
	ask.submit("/login/code", url.Values{"rec": {codes[0][1]}}, 303, "/findings")
	proof := other.page("/reauth?next=%2Faccount", "Enter your password again")
	proof.submit("/reauth", url.Values{"pw": {"wrong"}}, 400, "").has("This is not your password")
	time.Sleep(1100 * time.Millisecond)
	proof.submit("/reauth", url.Values{"pw": {herons}}, 303, "/account").follow("9")
	other.page("/account").submit("/account/totp/recovery-codes", nil, 200, "").has("These ten codes are new")
	mine := c.page("/account").submit("/account/totp", nil, 200, "")
	mine.submit("/account/totp/confirm", url.Values{"otp": {code(t, strings.ReplaceAll(mine.find(key), " ", ""), time.Now())}}, 200, "")
	c.page("/account").submit("/account/totp/disable", nil, 303, "/account").follow("The one-time code is off")

	// An admin takes care of the account.
	c.page(user).submit(user, url.Values{"dn": {""}}, 400, "").has("Nothing was changed")
	c.page(user).submit(user, url.Values{"role": {"viewer"}}, 303, user).follow("The changes are saved", "Viewer")
	if a := other.send("GET", "/api/v1/machines", "", nil); a.status != 401 {
		t.Errorf("a session after a change of the roles: %d", a.status)
	}
	c.page(user).submit(user+"/reset-totp", nil, 303, user)
	other.page("/login").submit("/login", url.Values{"name": {"rob"}, "pw": {herons}}, 303, "/")
	c.page(user).submit(user+"/sessions", nil, 303, user)
	if a := other.send("GET", "/account", "", nil); a.status == 200 {
		t.Error("an admin has ended the sessions, and one goes on")
	}
	c.page(user).submit(user+"/reset-password", nil, 200, "").has("It is shown only now", "All sessions of R. Hale have ended")
	c.page(user).submit(user, url.Values{"do": {"disable"}}, 303, user).follow("The account is disabled. All of its sessions have ended")
	own := ""
	for _, m := range regexp.MustCompile(`"/settings/users/([a-z2-7]{26})"`).FindAllStringSubmatch(string(c.page("/settings/users").body), -1) {
		if m[1] != rob {
			own = "/settings/users/" + m[1]
		}
	}
	c.page(own).submit(own, url.Values{"role": {"viewer"}}, 409, "").has("is the last admin who can sign in")
	c.page(user).submit(user+"/delete", nil, 303, "/settings/users").follow("The account of R. Hale is deleted")

	// Tokens.
	blank := c.page("/settings/tokens", "No program uses the API")
	blank.submit("/settings/tokens", url.Values{"name": {""}}, 400, "").has("No token was made")
	token := blank.submit("/settings/tokens", url.Values{"name": {"Pipeline"}, "role": {"operator"}, "ends": {"30"}}, 200, "").has("The token Pipeline was made", "Operator")
	program := &client{t: t, r: c.r, cookies: map[string]string{}, token: token.find(`>(provaset_[A-Za-z0-9_-]+)<`), tracker: c.tracker}
	program.want("/api/v1/machines")
	program.call("POST", "/api/v1/targets", map[string]any{"off": true}, 403)
	if a := program.send("GET", "/machines", "", nil); a.status == 200 {
		t.Errorf("a token on a page: %d", a.status)
	}
	list := c.page("/settings/tokens", "Pipeline")
	revoke := list.find(`action="(/settings/tokens/[a-z2-7]{26}/revoke)"`)
	list.submit(revoke, nil, 303, "/settings/tokens")
	if a := program.send("GET", "/api/v1/machines", "", nil); a.status != 401 {
		t.Errorf("a revoked token: %d", a.status)
	}

	// The audit log knows about it, and has no secret.
	c.page("/settings/audit?area=settings&out=ok&when=any", "Revoked a token Pipeline")
	c.page("/settings/audit?q=nothing-like-this", "0 entries match")
	c.page("/settings/audit?when=two&since=" + time.Now().UTC().Format(time.DateOnly) + "&until=" + time.Now().UTC().Format(time.DateOnly))
	a := c.send("GET", "/settings/audit/export", "", nil)
	if a.status != 200 || bytes.Count(a.body, []byte("\n")) < 50 {
		t.Errorf("the export of the audit log: %d %.200s", a.status, a.body)
	}
	for _, never := range []string{firstPassword, secret, first, codes[0][1], program.token, "a shared key", "PRIVATE KEY"} {
		if bytes.Contains(a.body, []byte(never)) || strings.Contains(c.r.log.String(), never) {
			t.Errorf("the audit log or the log has %q", never)
		}
	}

	// A new password, and the other sessions of the same person.
	c.page("/account").submit("/account/password", url.Values{"old": {firstPassword}, "new": {"a ferry to the island"}, "rep": {"a ferry to the island"}}, 303, "/account")
	again := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	again.page("/login").submit("/login", url.Values{"name": {"anna"}, "pw": {"a ferry to the island"}}, 303, "/")
	c.page("/account").submit("/account/sessions/end", nil, 303, "/account")
	if a := again.send("GET", "/", "", nil); a.status == 200 {
		t.Errorf("an ended session: %d", a.status)
	}
	c.page("/account")
}
