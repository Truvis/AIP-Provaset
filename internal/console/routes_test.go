package console

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/discover"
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
	cfg.Network.Discovery = discover.Careful(netip.MustParsePrefix("127.91.0.8/29"), here)
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	target := sshServer(t, "127.91.0.10:0")
	sshServer(t, "127.91.0.11:"+target.port)
	return &estateOf{t: t, dir: dir, r: runWithin(t, cfg, nil, patient), target: target, port: target.port}
}

const firstPassword = "a tram to the lighthouse"

// tour goes through the console. What a step has made is here for the next ones.
type tour struct {
	t *testing.T
	e *estateOf
	c *client

	keyID       string            // the key fleet
	sshID, mail string            // machines that refuse the login, or are not there
	mounts      map[string]string // the machines that are mounted, by the name of the mount
	scanID      string            // the first scan
	all, onWeb  int               // what it has found, and on debian12
	id, alpine  string            // the finding CVE-2024-6387 on debian12 and on alpine319
	key         string            // the update of openssh
	page        string            // its page among the vulnerabilities
	schedule    string
}

func (w *tour) ended(id string) func() bool {
	return func() bool {
		s := text(w.c.want("/api/v1/scans/"+id), "state")
		return s != "queued" && s != "running"
	}
}

func (w *tour) idle() bool { // a scan that waits runs next, so the waiting ones come first
	return at(w.c.want("/api/v1/scans?state=queued"), "items.0") == nil && at(w.c.want("/api/v1/scans?state=running"), "items.0") == nil
}

// oldAddresses opens every address of before that no other step has opened. Each one leads
// to a page that is there, or says that the thing is not.
func (w *tour) oldAddresses(k *tracker) {
	for name, route := range k.routes {
		if k.called[name] || route.Method != "GET" || route.Pattern == "/healthz" || strings.HasPrefix(route.Pattern, "/api/") || strings.HasPrefix(route.Pattern, "/static/") {
			continue
		}
		path := strings.NewReplacer("{id}", w.id, "{key}", w.key, "{what}", "log", "{format}", "csv", "{file}", "x.css", "{n}", "0", "{$}", "").Replace(route.Pattern)
		a := w.c.send("GET", path, "", nil)
		if a.status != 301 && a.status != 404 {
			w.t.Errorf("no step opens %s, and it is no address that has moved: %d", name, a.status)
			delete(k.called, name)
		} else if to := a.header.Get("Location"); a.status == 301 {
			if b := w.c.send("GET", strings.Split(to, "#")[0], "", nil); b.status != 200 && b.status != 404 && b.status != 301 && b.status != 302 && b.status != 303 && b.status != 403 {
				w.t.Errorf("%s leads to %s, which is %d", path, to, b.status)
			}
		}
	}
}

// TestEveryRoute goes through the console as people and programs use it: every
// route of the table is called at least once with real services behind it, the
// forms are those of the pages, and every answer of the API fits
// docs/openapi.yaml. The steps of an area are in a file of their own,
// routes_<area>_test.go. Whoever builds a page adds what a person does there to
// a step of the area.
func TestEveryRoute(t *testing.T) {
	e := newEstate(t)
	k := newTracker(t, e.r)
	w := &tour{t: t, e: e, c: &client{t: t, r: e.r, cookies: map[string]string{}, tracker: k}}
	w.firstStart()
	w.keysAndMachines()
	w.firstScan()
	logsAndWhy(t, w.c, w.scanID, w.sshID, w.mounts)
	w.emergency()
	w.whatIsNotChecked()
	w.lists()
	w.workOnVulnerabilities()
	workAndLook(t, w.c, w.mounts["debian12"])
	attacksAndOneFlaw(t, w.c)
	w.logsOnPages()
	w.attackDataAndAccess()
	w.exceptions()
	w.dueDates()
	w.repairedMachine()
	w.oneAndManyMachines()
	w.changedHostKey()
	w.schedules()
	w.discovery()
	reportsAndMessages(t, w.c, w.mounts["debian12"], w.schedule)
	settingsAndPeople(t, w.c)
	w.endOfSchedule()
	w.oldAddresses(k)

	for path, want := range map[string]string{"/static/console.css": "", "/healthz": "ok"} {
		if a := w.c.send("GET", path, "", nil); a.status != 200 || len(a.body) == 0 || !strings.HasPrefix(string(a.body), want) {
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
