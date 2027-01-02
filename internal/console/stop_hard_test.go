package console

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/discover"
	"provaset/internal/content"
)

// TestStopWhileTheDatabaseIsLocked: another program holds the database, and the
// person who presses the button has not opened a page for two minutes. That the
// session is alive cannot be written now, and it must not cost the stop.
func TestStopWhileTheDatabaseIsLocked(t *testing.T) {
	_, cfg := environment(t)
	r := runWithin(t, cfg, nil, patient)
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: newTracker(t, r)}
	c.page("/setup").submit("/setup", url.Values{"token": {setupToken(r)}, "dn": {"Anna Smith"}, "name": {"anna"}, "pw": {firstPassword}, "pw2": {firstPassword}}, 303, "/account/totp")
	other, err := sql.Open("sqlite", "file:"+cfg.DatabaseFile()+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	ctx := context.Background()
	for _, q := range []string{"UPDATE sessions SET last_seen_at = last_seen_at - 120000", "BEGIN IMMEDIATE"} {
		if _, err := other.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	free := sync.OnceFunc(func() { other.ExecContext(ctx, "ROLLBACK") })
	defer free()

	begin := time.Now()
	page := c.page("/stop", "Stop everything")
	if took := time.Since(begin); took > 4*time.Second {
		t.Errorf("the page with the button came after %s", took)
	}
	begin = time.Now()
	came := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest("POST", "https://"+r.addr+page.path, strings.NewReader(url.Values{"reason": {"storage alarm"}}.Encode()))
		req.Host = cfg.Server.PublicURL.Host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", cfg.Server.PublicURL.String())
		for name, value := range c.cookies {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		resp, err := r.client.Do(req)
		if err != nil {
			t.Error(err)
			resp = &http.Response{}
		} else {
			resp.Body.Close()
		}
		came <- resp
	}()
	anybody := core.Principal{Kind: core.KindUser, Name: "x", Roles: core.Roles{core.RoleViewer}}
	for {
		stop, err := r.parts.services.Scans.Stopped(ctx, anybody)
		if err != nil {
			t.Fatal(err)
		}
		if stop != nil {
			break
		}
		if time.Since(begin) > 4*time.Second {
			t.Fatal("nothing is stopped after four seconds")
		}
		time.Sleep(5 * time.Millisecond)
	}
	free() // and the rest is stored
	if resp := <-came; resp.StatusCode != 303 {
		t.Errorf("the answer is %d", resp.StatusCode)
	}
	c.page("/stop", "Everything is stopped", "storage alarm").hasNot("could not be stored")
}

// TestStopAgainstEverything: scans of the same machines, a plan, access checks,
// host keys and a search begin at the same moment as two people press Stop. What
// came first is ended, what came later is refused, and no connection is open or
// made after the stop has come back. Lifting it starts nothing. After some rounds
// nothing bad is known of any machine, and all of them can still be scanned.
func TestStopAgainstEverything(t *testing.T) {
	var hosts []string
	for i := range 8 {
		hosts = append(hosts, fmt.Sprintf("127.92.1.%d", i+1))
	}
	d := newDevices(t, hosts...)
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	dir, cfg := environment(t)
	public, private, err := content.GenerateKeyPair("test-1")
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg.Content.Source = filepath.Join(dir, "content")
	signSample(t, cfg.Content.Source, private, 1)
	here := netip.MustParsePrefix("127.92.1.0/24")
	cfg.Network.Allowed, cfg.Network.Discovery = []netip.Prefix{here}, discover.Careful(here)
	cfg.Scan.MachinesAtOnce = 6
	r := runWithin(t, cfg, nil, patient)
	ctx, s := context.Background(), r.parts.services
	signIn, err := s.Setup.CreateAdmin(ctx, core.SetupRequest{Token: setupToken(r), Name: "anna", Password: firstPassword}, core.Client{Address: "127.0.0.1"})
	must(err)
	p := signIn.Principal
	eventually(t, "the first pull of the content", func() bool { x, err := s.Content.Status(ctx, p); return err == nil && x.Active })
	key, err := s.Credentials.Generate(ctx, p, "fleet")
	must(err)
	port := 0
	fmt.Sscan(d.port, &port)
	var ids []string
	for i, host := range hosts {
		m, err := s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessSSH, Name: fmt.Sprintf("m%02d", i+1), Address: host, Port: port, CredentialID: key.ID})
		must(err)
		ids = append(ids, m.ID)
		k, err := s.HostKeys.Fetch(ctx, p, m.ID)
		must(err)
		_, err = s.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
		must(err)
	}
	ended := func(id string) (x core.Scan) {
		t.Helper()
		eventually(t, "the end of a scan", func() bool {
			x, err = s.Scans.Get(ctx, p, id)
			must(err)
			left, err := s.Scans.Targets(ctx, p, id, []core.TargetState{core.TargetQueued, core.TargetRunning}, core.Page{})
			must(err)
			return x.State.Ended() && len(left.Items) == 0
		})
		return x
	}
	healthy := func(when string) {
		t.Helper()
		for _, id := range ids {
			m, err := s.Machines.Get(ctx, p, id)
			must(err)
			f, err := s.Findings.List(ctx, p, core.FindingFilter{Machines: []string{id}, States: []core.FindingState{core.FindingOpen}}, core.SortFindingPriority, core.Descending, core.Page{})
			must(err)
			if m.LastError != "" || m.Access.Level == core.AccessNone || m.Access.ErrorKind != "" || len(f.Items) == 0 {
				t.Errorf("%s, %s: %d open findings, %q, %+v", when, m.Name, len(f.Items), m.LastError, m.Access)
			}
		}
	}
	first, err := s.Scans.Start(ctx, p, core.NewScan{MachineIDs: ids})
	must(err)
	if x := ended(first.ID); x.State != core.ScanCompleted {
		t.Fatalf("the first scan: %+v", x)
	}
	healthy("before")
	plan, err := s.Schedules.Create(ctx, p, core.ScheduleInput{Name: "Nightly", All: true, Enabled: true, Cadence: core.Cadence{Kind: core.CadenceDaily, Hour: 1, Zone: "UTC"}})
	must(err)

	began, refused := 0, 0
	for round := range 8 {
		var work sync.WaitGroup
		var mu sync.Mutex
		var scans []string
		start := func(what string, f func() (scanID string, err error)) {
			later := time.Duration(rand.IntN(100)) * time.Millisecond
			work.Go(func() {
				time.Sleep(later)
				id, err := f()
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					began++
					if id != "" {
						scans = append(scans, id)
					}
				case errors.Is(err, core.ErrStopped):
					refused++
				default:
					t.Errorf("round %d, %s: %v", round, what, err)
				}
			})
		}
		for i := range 3 {
			start("a scan", func() (string, error) {
				x, err := s.Scans.Start(ctx, p, core.NewScan{MachineIDs: ids[i : i+5]})
				return x.ID, err
			})
			start("an access check", func() (string, error) { _, err := s.Machines.CheckAccess(ctx, p, ids[i]); return "", err })
			start("a host key", func() (string, error) { _, err := s.HostKeys.Fetch(ctx, p, ids[i+4]); return "", err })
		}
		start("a plan", func() (string, error) { x, err := s.Schedules.RunNow(ctx, p, plan.ID); return x.ID, err })
		start("a search", func() (string, error) {
			_, err := s.Discoveries.Start(ctx, p, core.NewDiscovery{Network: "127.92.1.0/28", Ports: []int{port}})
			return "", err
		})
		time.Sleep(time.Duration(rand.IntN(120)) * time.Millisecond)
		var two sync.WaitGroup
		stopped := make(chan error, 2)
		for range 2 {
			two.Go(func() { _, err := s.Scans.StopAll(ctx, p, "storage alarm"); stopped <- err })
		}
		two.Wait()
		if a, b := <-stopped, <-stopped; (a == nil) == (b == nil) || !errors.Is(errors.Join(a, b), core.ErrStopped) {
			t.Errorf("round %d, two people pressed Stop: %v, %v", round, a, b)
		}
		time.Sleep(50 * time.Millisecond) // the other side hears of it
		open, made, _, _ := d.state()
		work.Wait()
		time.Sleep(200 * time.Millisecond)
		if _, now, _, _ := d.state(); open != 0 || now != made {
			t.Errorf("round %d: %d connections open after the stop, and %d made", round, open, now-made)
		}
		_, err := s.Scans.GoOn(ctx, p)
		must(err)
		time.Sleep(50 * time.Millisecond)
		if _, now, _, _ := d.state(); now != made {
			t.Errorf("round %d: %d connections made when the stop was lifted", round, now-made)
		}
		for _, id := range scans {
			if x := ended(id); x.State != core.ScanCancelled && x.State != core.ScanCompleted || x.MachinesFailed != 0 {
				t.Errorf("round %d: a scan is %s, and %d machines failed", round, x.State, x.MachinesFailed)
			}
		}
	}
	t.Logf("%d began before a stop, %d were refused", began, refused)
	healthy("after the stops")
	last, err := s.Scans.Start(ctx, p, core.NewScan{All: true})
	must(err)
	if x := ended(last.ID); x.State != core.ScanCompleted || x.Machines != len(ids) {
		t.Errorf("the last scan: %+v", x)
	}
	healthy("at the end")
}
