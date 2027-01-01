package console

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/console/core"
	"provaset/internal/console/discover"
	"provaset/internal/console/notify"
	"provaset/internal/content"
)

// devices are machines on 127.92.0.0/24 with one port. Each has the files of a
// small Debian system and the tools that read them, and answers slowly when a
// test wants that. They count who is connected.
type devices struct {
	t    *testing.T
	port string
	key  ssh.Signer
	root string

	mu      sync.Mutex
	hold    chan struct{} // set while nobody gets an answer
	open    map[string]int
	made    int       // connections since the start
	waits   int       // commands without an answer now
	emptyAt time.Time // when the last connection ended
}

func newDevices(t *testing.T, hosts ...string) *devices {
	t.Helper()
	root, err := filepath.Abs("../collect/testdata/rootfs/debian12")
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &devices{t: t, port: "0", root: root, open: map[string]int{}}
	if d.key, err = ssh.NewSignerFromKey(private); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		ln, err := net.Listen("tcp", host+":"+d.port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		_, d.port, _ = net.SplitHostPort(ln.Addr().String())
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				d.count(host, 1)
				go func() {
					defer d.count(host, -1)
					defer c.Close()
					d.serve(c)
				}()
			}
		}()
	}
	return d
}

func (d *devices) count(host string, by int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open[host] += by; by > 0 {
		d.made++
	}
	for _, n := range d.open {
		if n > 0 {
			return
		}
	}
	d.emptyAt = time.Now()
}

// state is how many connections are open now and how many there ever were.
func (d *devices) state() (open, made, waits int, emptyAt time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range d.open {
		open += n
	}
	return open, d.made, d.waits, d.emptyAt
}

// silent makes every machine keep its answers to itself, answers lets them go.
func (d *devices) silent() { d.mu.Lock(); defer d.mu.Unlock(); d.hold = make(chan struct{}) }

func (d *devices) answers() {
	d.mu.Lock()
	defer d.mu.Unlock()
	close(d.hold)
	d.hold = nil
}

// wait holds an answer back. gone ends with the connection.
func (d *devices) wait(gone <-chan struct{}) {
	d.mu.Lock()
	hold := d.hold
	if hold != nil {
		d.waits++
	}
	d.mu.Unlock()
	if hold == nil {
		return
	}
	select {
	case <-hold:
	case <-gone:
	}
	d.mu.Lock()
	d.waits--
	d.mu.Unlock()
}

// silentHost never says a word: it is the machine whose host key is being
// fetched when everything is stopped.
const silentHost = "127.92.0.9"

func (d *devices) serve(conn net.Conn) {
	if host, _, _ := net.SplitHostPort(conn.LocalAddr().String()); host == silentHost {
		io.Copy(io.Discard, conn) // until the other side hangs up
		return
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(d.key)
	c, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	gone := make(chan struct{})
	go func() { c.Wait(); close(gone) }()
	go ssh.DiscardRequests(reqs)
	for n := range chans {
		ch, requests, err := n.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for r := range requests {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				ssh.Unmarshal(r.Payload, &p)
				r.Reply(true, nil)
				d.wait(gone)
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{d.run(p.Command, ch)}))
				return
			}
		}()
	}
}

var readTools = regexp.MustCompile(`'(stat|head|find|readlink)' `)

// run runs the tools that read files below the directory of the sample. No
// other program exists on these machines.
func (d *devices) run(command string, ch ssh.Channel) uint32 {
	if !readTools.MatchString(command) {
		fmt.Fprintln(ch.Stderr(), "not found")
		return 127
	}
	var out, problems bytes.Buffer
	cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(command, "'/", "'"+d.root+"/"))
	cmd.Stdout, cmd.Stderr = &out, &problems
	err := cmd.Run()
	ch.Write(bytes.ReplaceAll(out.Bytes(), []byte(d.root), nil))
	ch.Stderr().Write(bytes.ReplaceAll(problems.Bytes(), []byte(d.root), nil))
	if e := (*exec.ExitError)(nil); errors.As(err, &e) {
		return uint32(e.ExitCode())
	}
	return 0
}

// TestStopOfTheWholeConsole: eight machines are being read, a network is being
// searched, a host key is being fetched and an access check runs. A stop ends
// all of it within a second, nothing comes after it, also not from the next
// start of the console, and nothing that is known of a machine has changed.
// Messages go on.
func TestStopOfTheWholeConsole(t *testing.T) {
	var hosts []string
	for i := range 10 {
		hosts = append(hosts, fmt.Sprintf("127.92.0.%d", i+1))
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
	here := netip.MustParsePrefix("127.92.0.0/24")
	cfg.Network.Allowed, cfg.Network.Discovery = []netip.Prefix{here}, discover.Careful(here)
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	cfg.Scan.MachinesAtOnce = 8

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
		if ids = append(ids, m.ID); host == silentHost {
			continue
		}
		k, err := s.HostKeys.Fetch(ctx, p, m.ID)
		must(err)
		_, err = s.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
		must(err)
	}
	eight, silent, tenth := ids[:8], ids[8], ids[9]
	end := func(id string) core.Scan {
		t.Helper()
		var x core.Scan
		eventually(t, "the end of the scan", func() bool {
			x, err = s.Scans.Get(ctx, p, id)
			must(err)
			left, err := s.Scans.Targets(ctx, p, id, []core.TargetState{core.TargetQueued, core.TargetRunning}, core.Page{})
			must(err)
			return x.State.Ended() && len(left.Items) == 0
		})
		return x
	}
	first, err := s.Scans.Start(ctx, p, core.NewScan{MachineIDs: append(slices.Clone(eight), tenth)})
	must(err)
	if x := end(first.ID); x.State != core.ScanCompleted || x.Opened == 0 {
		t.Fatalf("the first scan: %+v", x)
	}
	type known struct {
		Machine  core.Machine
		Findings []core.Finding
		Keys     []core.HostKey
	}
	look := func(s core.Services) (out []known) {
		t.Helper()
		for _, id := range ids {
			m, err := s.Machines.Get(ctx, p, id)
			must(err)
			f, err := s.Findings.List(ctx, p, core.FindingFilter{Machines: []string{id}}, core.SortFindingPriority, core.Descending, core.Page{Limit: core.MaxPageSize})
			must(err)
			k, err := s.HostKeys.List(ctx, p, id)
			must(err)
			out = append(out, known{m, f.Items, k})
		}
		return out
	}
	before := look(s)
	if len(before[0].Findings) == 0 || before[0].Machine.LastGoodScanAt.IsZero() || before[9].Machine.Access.Level == core.AccessUnknown {
		t.Fatalf("nothing is known before the stop: %+v", before[0])
	}

	// Everything at once.
	d.silent()
	scan, err := s.Scans.Start(ctx, p, core.NewScan{MachineIDs: eight})
	must(err)
	var fetched, checked = make(chan error, 1), make(chan error, 1)
	go func() { _, err := s.HostKeys.Fetch(ctx, p, silent); fetched <- err }()
	go func() { _, err := s.Machines.CheckAccess(ctx, p, tenth); checked <- err }()
	eventually(t, "nine machines wait in the middle of their answer, and one is asked for its key", func() bool {
		open, _, waits, _ := d.state()
		return waits == 9 && open == 10
	})
	search, err := s.Discoveries.Start(ctx, p, core.NewDiscovery{Network: "127.92.0.0/24", Ports: []int{port + 1}})
	must(err)
	eventually(t, "the search", func() bool {
		x, err := s.Discoveries.Get(ctx, p, search.ID)
		must(err)
		return x.State == core.DiscoveryRunning && x.Done > 0
	})

	began := time.Now()
	stop, err := s.Scans.StopAll(ctx, p, "storage alarm")
	must(err)
	took := time.Since(began)
	eventually(t, "the end of every connection", func() bool { open, _, _, _ := d.state(); return open == 0 })
	open, made, _, emptyAt := d.state()
	if after := emptyAt.Sub(began); after > time.Second {
		t.Errorf("the last connection ended %s after the stop", after)
	} else {
		t.Logf("the last connection ended after %s, StopAll came back after %s", after, took)
	}
	if stop.Unstored || open != 0 {
		t.Errorf("the stop: %+v, %d connections", stop, open)
	}
	for what, ch := range map[string]chan error{"the host key": fetched, "the access check": checked} {
		select {
		case err := <-ch:
			if !errors.Is(err, core.ErrStopped) {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s still waits", what)
		}
	}
	if x := end(scan.ID); x.State != core.ScanCancelled || x.MachinesFailed != 0 {
		t.Errorf("the scan: %+v", x)
	}
	eventually(t, "the end of the search", func() bool {
		x, err := s.Discoveries.Get(ctx, p, search.ID)
		must(err)
		return x.State == core.DiscoveryCancelled && x.Done < 254
	})
	if _, err := s.Machines.CheckAccess(ctx, p, tenth); !errors.Is(err, core.ErrStopped) {
		t.Errorf("an access check after the stop: %v", err)
	}
	if _, err := s.HostKeys.Fetch(ctx, p, silent); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a host key after the stop: %v", err)
	}
	if _, err := s.Discoveries.Start(ctx, p, core.NewDiscovery{Network: "127.92.0.0/30"}); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a search after the stop: %v", err)
	}

	// A message still goes out, through the dialer of the console.
	heard := make(chan string, 1)
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { heard <- r.Header.Get("Provaset-Signature") }))
	defer hook.Close()
	hook.Config.ErrorLog = log.New(io.Discard, "", 0)
	roots := x509.NewCertPool()
	roots.AddCert(hook.Certificate())
	mail := notify.New(notify.Options{Store: r.store, Vault: r.parts.vault, Dialer: r.parts.noticeDialer, On: true, PublicURL: cfg.Server.PublicURL, Roots: roots})
	to, err := mail.Save(ctx, p, core.DestinationInput{Destination: core.Destination{Name: "Hook", Kind: core.DestinationWebhook, Address: hook.URL + "/x", Events: []core.NoticeKind{core.NoticeReportReady}, Enabled: true}, Secret: []byte("a shared key of enough letters")})
	must(err)
	if x, err := mail.Test(ctx, p, to.ID); err != nil || x.State != core.DeliveryDelivered || !strings.HasPrefix(<-heard, "sha256=") {
		t.Errorf("a message during the stop: %+v, %v", x, err)
	}

	time.Sleep(time.Until(began.Add(6 * time.Second)))
	if _, now, _, _ := d.state(); now != made {
		t.Errorf("%d connections were made after the stop", now-made)
	}
	same := func(when string, s core.Services) {
		t.Helper()
		for i, now := range look(s) {
			if !reflect.DeepEqual(now, before[i]) {
				t.Errorf("%s, something about %s is another:\n%+v\n%+v", when, before[i].Machine.Name, now, before[i])
			}
		}
	}
	same("after the stop", s)

	// The next start of the console is still stopped.
	r.stop()
	must(r.wait(t))
	must(r.Close())
	r = runWithin(t, cfg, nil, patient)
	s = r.parts.services
	d.answers()
	if x, err := s.Scans.Stopped(ctx, p); err != nil || x == nil || x.Reason != "storage alarm" || x.By.Name != "anna" || !x.Since.Equal(stop.Since) || x.Unstored {
		t.Fatalf("after a restart: %+v, %v", x, err)
	}
	if !strings.Contains(r.log.String(), "everything is stopped") {
		t.Error("the log of the start does not say that everything is stopped")
	}
	if _, err := s.Scans.Start(ctx, p, core.NewScan{All: true}); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a scan after the restart: %v", err)
	}
	r.parts.engine.Wake()
	// The day on which the support of a system ends comes from the content, which a busy
	// computer can still be loading.
	eventually(t, "the content after the restart", func() bool { x, err := s.Content.Status(ctx, p); return err == nil && x.Active })
	time.Sleep(2 * time.Second)
	if _, now, _, _ := d.state(); now != made {
		t.Errorf("%d connections were made after the restart", now-made)
	}
	same("after the restart", s)

	// The end: nothing starts, and one call scans the rest.
	_, err = s.Scans.GoOn(ctx, p)
	must(err)
	time.Sleep(time.Second)
	if _, now, _, _ := d.state(); now != made {
		t.Errorf("%d connections were made when the stop was lifted", now-made)
	}
	rest, err := s.Scans.Start(ctx, p, core.NewScan{NotCheckedBy: scan.ID})
	must(err)
	if x := end(rest.ID); x.State != core.ScanCompleted || x.Machines != 8 {
		t.Errorf("the rest: %+v", x)
	}
}
