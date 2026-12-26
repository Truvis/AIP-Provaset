package discover

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
)

var (
	ctx      = context.Background()
	operator = as(core.RoleOperator)
)

func as(role core.Role) core.Principal {
	return core.Principal{Kind: core.KindUser, ID: string(role) + "-id", Name: "login-" + string(role), DisplayName: "Person " + string(role), UserID: string(role) + "-id", Roles: core.Roles{role}}
}

// All tests search parts of 127.0.0.0/8, which this machine answers for.
var testNet = netip.MustParsePrefix("127.77.0.0/16")

type bench struct {
	*Service
	store *store.Store
}

func newBench(t testing.TB, denied ...string) *bench {
	t.Helper()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "console.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	policy := core.NetworkPolicy{Allowed: []netip.Prefix{testNet}}
	for _, d := range denied {
		policy.Denied = append(policy.Denied, netip.MustParsePrefix(d))
	}
	s := New(Options{Store: db, Dialer: core.NewDialer(policy), Networks: []netip.Prefix{testNet, netip.MustParsePrefix("fd00:1::/64"), netip.MustParsePrefix("10.9.8.0/30")}})
	s.rate, s.timeout = 2000, time.Second
	s.reverse = func(context.Context, netip.Addr) string { return "" }
	s.forward = func(context.Context, string) []netip.Addr { return nil }
	return &bench{s, db}
}

func (b *bench) update(t testing.TB, f func(tx core.Tx) error) {
	t.Helper()
	if err := b.store.Update(ctx, f); err != nil {
		t.Fatal(err)
	}
}

// listen opens a port that counts its visitors.
func listen(t testing.TB, address string) (port int, seen func() int) {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			// Whoever sends something is not this program.
			c.SetReadDeadline(time.Now().Add(time.Second))
			if k, _ := c.Read(make([]byte, 1)); k > 0 {
				t.Error("the search sent something")
			}
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// work runs the worker until stop is called.
func (b *bench) work(t testing.TB) (stop func()) {
	t.Helper()
	if err := b.Worker().(core.Preparer).Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	life, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.Worker().Run(life) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(4 * time.Second):
				t.Error("the worker does not end")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func (b *bench) wait(t testing.TB, id string, until func(core.Discovery) bool) core.Discovery {
	t.Helper()
	for range 1000 {
		d, err := b.Get(ctx, operator, id)
		if err != nil {
			t.Fatal(err)
		}
		if until(d) {
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the run does not get there")
	return core.Discovery{}
}

func ended(d core.Discovery) bool { return d.State.Ended() }

func (b *bench) start(t testing.TB, network string, ports ...int) core.Discovery {
	t.Helper()
	d, err := b.Start(ctx, operator, core.NewDiscovery{Network: network, Ports: ports})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRolesOfEveryMethod(t *testing.T) {
	b := newBench(t)
	for name, do := range map[string]func(p core.Principal) error{
		"Networks": func(p core.Principal) error { _, err := b.Networks(ctx, p); return err },
		"List":     func(p core.Principal) error { _, err := b.List(ctx, p, core.Page{}); return err },
		"Get":      func(p core.Principal) error { _, err := b.Get(ctx, p, core.NewID()); return err },
		"Hosts":    func(p core.Principal) error { _, err := b.Hosts(ctx, p, core.NewID(), core.Page{}); return err },
		"Start":    func(p core.Principal) error { _, err := b.Start(ctx, p, core.NewDiscovery{}); return err },
		"Cancel":   func(p core.Principal) error { return b.Cancel(ctx, p, core.NewID()) },
	} {
		for _, role := range core.AllRoles() {
			p := as(role)
			if denied := errors.Is(do(p), core.ErrForbidden); denied == p.Roles.Has(core.RoleOperator) {
				t.Errorf("%s as %s: denied %v", name, role, denied)
			}
		}
	}
}

func TestOnlyNamedNetworks(t *testing.T) {
	b := newBench(t, "127.77.9.0/24")
	for text, want := range map[string]string{
		"":                      "Write a network",
		"example.com":           "Write a network",
		"127.77.0.0/16":         "too large. One search covers at most a /20",
		"127.77.0.0/19":         "too large",
		"127.78.0.0/24":         "is not inside",
		"127.0.0.0/8":           "is not inside",
		"0.0.0.0/0":             "is not inside",
		"10.0.0.0/24":           "is not inside",
		"10.9.8.0/24":           "is not inside", // begins like one that may be searched
		"::ffff:127.77.0.0/120": "as IPv4",
		"::ffff:127.77.0.1":     "as IPv4",
		"fe80::1%eth0":          "Write a network",
		"fd00:1::/64":           "too large",
		"fd00:1::/115":          "at most a /116",
		"fd00:2::/120":          "is not inside",
		"127.77.9.0/28":         "forbids every address",
	} {
		_, err := b.Start(ctx, operator, core.NewDiscovery{Network: text})
		if e := core.AsError(err); e == nil || e.Code != core.CodeInvalid || e.Field != "network" || !strings.Contains(e.Message, want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
	for _, ports := range [][]int{{0}, {-1}, {65536}, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}} {
		_, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.0.0/24", Ports: ports})
		if e := core.AsError(err); e == nil || e.Field != "ports" {
			t.Errorf("%v: %v", ports, err)
		}
	}
	for text, want := range map[string]int{"127.77.16.0/20": 4094, "127.77.0.0/20": 3838, "127.77.1.77/24": 254, "127.77.1.5": 1, "127.77.1.4/31": 2, "127.77.8.0/23": 255} { // half of the last one is forbidden
		d, err := b.Start(ctx, operator, core.NewDiscovery{Network: text, Ports: []int{22, 22, 2222}})
		if err != nil || d.Total != want || !slices.Equal(d.Ports, []int{22, 2222}) {
			t.Errorf("%s: %+v, %v, want %d addresses", text, d, err, want)
		}
	}
	d, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.1.77/24"})
	if err != nil || d.Network != "127.77.1.0/24" || !slices.Equal(d.Ports, []int{22}) || d.State != core.DiscoveryQueued {
		t.Errorf("%+v, %v", d, err)
	}
}

func TestSwitchedOff(t *testing.T) {
	b := newBench(t)
	b.networks = nil
	_, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.0.0/24"})
	if e := core.AsError(err); e == nil || e.Code != core.CodeNotImplemented || !strings.Contains(e.Message, "network.discovery_networks") {
		t.Errorf("got %v", err)
	}
	if list, err := b.Networks(ctx, operator); err != nil || list == nil || len(list) != 0 {
		t.Errorf("%v %v", list, err)
	}
}

func TestSearch(t *testing.T) {
	b := newBench(t, "127.77.1.9/32")
	port, first := listen(t, "127.77.1.3:0")
	_, forbidden := listen(t, fmt.Sprintf("127.77.1.9:%d", port))
	listen(t, fmt.Sprintf("127.77.1.4:%d", port))
	listen(t, fmt.Sprintf("127.77.1.5:%d", port))
	listen(t, fmt.Sprintf("127.77.1.6:%d", port))
	web, _ := listen(t, "127.77.1.6:0")
	b.reverse = func(_ context.Context, a netip.Addr) string {
		return map[string]string{"127.77.1.3": "new.example.internal", "127.77.1.5": "WEB-02.example.internal"}[a.String()]
	}
	b.forward = func(_ context.Context, host string) []netip.Addr {
		if host == "db.example.internal" {
			return []netip.Addr{netip.MustParseAddr("127.77.1.6")}
		}
		return nil
	}
	b.update(t, func(tx core.Tx) error {
		for name, target := range map[string]string{"by-address": "ssh://root@127.77.1.4:2222", "by-reverse-name": "ssh://root@web-02.example.internal:22", "by-name": "https://db.example.internal/", "elsewhere": "ssh://root@127.77.1.99:22"} {
			kind := core.AccessSSH
			if strings.HasPrefix(target, "https") {
				kind = core.AccessWeb
			}
			if err := tx.InsertMachine(ctx, core.Machine{ID: name, Name: name, Kind: kind, Target: target, Enabled: true, HostKey: core.HostKeyNone, Importance: core.ImportanceNormal, Internet: core.ReachUnknown, CreatedBy: operator.Actor(), CreatedAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	})
	b.work(t)
	d := b.wait(t, b.start(t, "127.77.1.0/28", port, web).ID, ended)
	if d.State != core.DiscoveryCompleted || d.Total != 13 || d.Done != 13 || d.Found != 4 || d.New != 1 || d.StartedAt.IsZero() || d.FinishedAt.IsZero() {
		t.Errorf("%+v", d)
	}
	hosts, err := b.Hosts(ctx, operator, d.ID, core.Page{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hosts.Items {
		machine := ""
		if h.Machine != nil {
			machine = h.Machine.Name
		}
		got[h.Address] = fmt.Sprintf("%s|%s|%d", h.Name, machine, len(h.OpenPorts))
	}
	want := map[string]string{"127.77.1.3": "new.example.internal||1", "127.77.1.4": "|by-address|1", "127.77.1.5": "WEB-02.example.internal|by-reverse-name|1", "127.77.1.6": "|by-name|2"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if forbidden() != 0 {
		t.Error("the search connected to a forbidden address")
	}
	if first() != 1 {
		t.Errorf("%d connections to one port", first())
	}
	var log []string
	if err := b.store.View(ctx, func(r core.Reader) error {
		l, err := r.AuditEntries(ctx, core.AuditFilter{ObjectID: d.ID}, core.Page{})
		for _, e := range l.Items {
			log = append(log, fmt.Sprint(e.Action, " ", e.By.Name, " ", e.Object.Name, " ", e.Details["state"], e.Details["addresses"]))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"discovery.end discovery 127.77.1.0/28 completed13", "discovery.start login-operator 127.77.1.0/28 13"}; !slices.Equal(log, want) {
		t.Errorf("audit log %q", log)
	}

	// The log of the search has a line for each address that answered.
	if err := b.store.View(ctx, func(r core.Reader) error {
		l, err := r.RunLogs(ctx, core.LogFilter{Kinds: []core.LogKind{core.LogDiscovery}}, core.Page{})
		if err != nil || len(l.Items) != 1 || l.Items[0].ObjectID != d.ID || l.Items[0].Name != "127.77.1.0/28" || l.Items[0].What != "4 of 13 addresses answered, 1 are not in the list of machines" {
			t.Fatalf("the log: %+v, %v", l.Items, err)
		}
		lines, err := r.RunLogLines(ctx, l.Items[0].ID, core.LogNormal)
		if err != nil || len(lines) != 4 || !strings.HasPrefix(lines[0].Addr, "127.77.1.") || len(lines[0].Reads) == 0 {
			t.Errorf("the lines: %+v, %v", lines, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Never more tries in a second than the rate says, and an estimate that is
// true.
// TestLeftOut: nothing connects to an address that somebody has left out, and every
// number says so.
func TestLeftOut(t *testing.T) {
	b := newBench(t)
	port, seen := listen(t, "127.77.8.3:0")
	listen(t, fmt.Sprintf("127.77.8.4:%d", port))
	b.work(t)
	first := b.wait(t, b.start(t, "127.77.8.0/28", port).ID, ended)
	if first.Found != 2 || first.Total != 14 || first.LeftOut != 0 || seen() != 1 {
		t.Fatalf("%+v, %d connections", first, seen())
	}
	for name, x := range map[string]struct {
		by   core.Principal
		id   string
		list []string
		code core.Code
	}{"a viewer": {as(core.RoleViewer), first.ID, []string{"127.77.8.3"}, core.CodeForbidden}, "nothing": {operator, first.ID, nil, core.CodeInvalid},
		"what was not found": {operator, first.ID, []string{"127.77.8.3", "127.77.8.9"}, core.CodeInvalid}, "no search": {operator, core.NewID(), []string{"127.77.8.3"}, core.CodeNotFound}} {
		if _, err := b.LeaveOut(ctx, x.by, x.id, x.list); core.AsError(err).Code != x.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if list, err := b.LeftOut(ctx, operator); err != nil || len(list) != 0 {
		t.Fatalf("%v %v", list, err)
	}
	for want := range 2 { // the second time changes nothing
		if n, err := b.LeaveOut(ctx, operator, first.ID, []string{"127.77.8.3"}); err != nil || n != 1-want {
			t.Errorf("%d addresses, %v", n, err)
		}
	}
	list, err := b.LeftOut(ctx, operator)
	if err != nil || len(list) != 1 || list[0].Address != "127.77.8.3" || list[0].By != operator.Actor() || list[0].At.IsZero() {
		t.Errorf("%+v %v", list, err)
	}
	hosts, err := b.Hosts(ctx, operator, first.ID, core.Page{})
	if err != nil || len(hosts.Items) != 2 || !hosts.Items[0].LeftOut || hosts.Items[1].LeftOut {
		t.Errorf("%+v %v", hosts.Items, err)
	}
	second := b.wait(t, b.start(t, "127.77.8.0/28", port).ID, ended)
	if second.Total != 13 || second.Done != 13 || second.Found != 1 || second.LeftOut != 1 || seen() != 1 {
		t.Errorf("%+v, %d connections", second, seen())
	}
	if _, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.8.3", Ports: []int{port}}); err == nil || !strings.Contains(err.Error(), "left out of the searches") {
		t.Errorf("a search with nothing to try: %v", err)
	}
	if err := b.TakeBack(ctx, as(core.RoleViewer), "127.77.8.3"); core.AsError(err).Code != core.CodeForbidden {
		t.Error(err)
	}
	if err := b.TakeBack(ctx, operator, "127.77.8.3"); err != nil {
		t.Error(err)
	}
	if err := b.TakeBack(ctx, operator, "127.77.8.3"); core.AsError(err).Code != core.CodeNotFound {
		t.Error(err)
	}
	if third := b.wait(t, b.start(t, "127.77.8.0/28", port).ID, ended); third.Found != 2 || third.LeftOut != 0 || seen() != 2 {
		t.Errorf("%+v, %d connections", third, seen())
	}
	if err := b.store.View(ctx, func(r core.Reader) error {
		l, err := r.AuditEntries(ctx, core.AuditFilter{}, core.Page{Limit: 100})
		n := map[core.Action]int{}
		for _, e := range l.Items {
			n[e.Action]++
		}
		if n["discovery.leave_out"] != 1 || n["discovery.take_back"] != 1 {
			t.Errorf("the audit log: %v", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTheRateHolds(t *testing.T) {
	b := newBench(t)
	port, seen := listen(t, "127.77.2.1:0")
	b.rate = 50
	var mu sync.Mutex
	var at []time.Time
	b.dialer = watched{b.dialer, func() { mu.Lock(); at = append(at, time.Now()); mu.Unlock() }}
	b.work(t)
	started := time.Now()
	d := b.wait(t, b.start(t, "127.77.2.0/26", port).ID, ended)
	if took := time.Since(started); took < 1100*time.Millisecond || took > 4*time.Second {
		t.Errorf("62 tries at 50 a second took %v", took)
	}
	if d.Done != 62 || d.Found != 1 || seen() != 1 || len(at) != 62 {
		t.Errorf("%+v, %d tries", d, len(at))
	}
	for i := 25; i < len(at); i++ {
		if at[i].Sub(at[i-25]) < 400*time.Millisecond {
			t.Fatalf("25 tries in %v", at[i].Sub(at[i-25]))
		}
	}
	if got := core.DiscoveryTime(254, 2); got != 25400*time.Millisecond {
		t.Errorf("a /24 with two ports takes %v", got)
	}
	if fresh := New(Options{}); fresh.rate != 20 {
		t.Errorf("the rate is %d", fresh.rate)
	}
}

type watched struct {
	core.Dialer
	seen func()
}

func (w watched) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	w.seen()
	return w.Dialer.DialContext(ctx, network, address)
}

func TestCancel(t *testing.T) {
	b := newBench(t)
	port, _ := listen(t, "127.77.3.1:0")
	b.rate = 100
	b.work(t)
	first := b.start(t, "127.77.3.0/24", port)
	second := b.start(t, "127.77.4.0/24", port)
	b.wait(t, first.ID, func(d core.Discovery) bool { return d.State == core.DiscoveryRunning && d.Done > 0 })
	if err := b.Cancel(ctx, operator, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.Cancel(ctx, operator, first.ID); err != nil {
		t.Fatal(err)
	}
	d := b.wait(t, first.ID, ended)
	if d.State != core.DiscoveryCancelled || d.Done == 0 || d.Done >= 254 || d.Found != 1 || d.FinishedAt.IsZero() {
		t.Errorf("%+v", d)
	}
	if hosts, _ := b.Hosts(ctx, operator, d.ID, core.Page{}); len(hosts.Items) != 1 {
		t.Error("what was found before the end is gone")
	}
	if d, _ := b.Get(ctx, operator, second.ID); d.State != core.DiscoveryCancelled || d.Done != 0 {
		t.Errorf("%+v", d)
	}
	if err := b.Cancel(ctx, operator, first.ID); core.AsError(err) == nil || core.AsError(err).Code != core.CodeConflict {
		t.Errorf("cancelled twice: %v", err)
	}
	// The next one still runs.
	if d := b.wait(t, b.start(t, "127.77.3.0/30", port).ID, ended); d.State != core.DiscoveryCompleted || d.Found != 1 {
		t.Errorf("%+v", d)
	}
}

func TestTheConsoleEnds(t *testing.T) {
	b := newBench(t)
	b.rate = 100
	stop := b.work(t)
	run := b.start(t, "127.77.5.0/24", 9)
	waiting := b.start(t, "127.77.6.0/24", 9)
	b.wait(t, run.ID, func(d core.Discovery) bool { return d.State == core.DiscoveryRunning })
	stop()
	if d, _ := b.Get(ctx, operator, run.ID); d.State != core.DiscoveryInterrupted {
		t.Errorf("%+v", d)
	}
	// The next start of the console does not go on with what waited.
	again := &bench{New(Options{Store: b.store, Dialer: b.dialer, Networks: b.networks}), b.store}
	again.work(t)
	if d, _ := again.Get(ctx, operator, waiting.ID); d.State != core.DiscoveryInterrupted || d.FinishedAt.IsZero() {
		t.Errorf("%+v", d)
	}
}

func TestTheQueueHasAnEnd(t *testing.T) {
	b := newBench(t)
	for range maxWaiting {
		b.start(t, "127.77.0.0/30", 9)
	}
	_, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.0.0/30"})
	if e := core.AsError(err); e == nil || e.Code != core.CodeConflict {
		t.Errorf("got %v", err)
	}
}

// The name of an address is text of a stranger.
func TestNamesAreCleaned(t *testing.T) {
	b := newBench(t)
	port, _ := listen(t, "127.77.7.1:0")
	b.reverse = func(ctx context.Context, a netip.Addr) string { return "a\u202eb\n<script>." }
	b.work(t)
	d := b.wait(t, b.start(t, "127.77.7.1", port).ID, ended)
	hosts, err := b.Hosts(ctx, operator, d.ID, core.Page{})
	if err != nil || len(hosts.Items) != 1 || hosts.Items[0].Name != "a[U+202E]b <script>" {
		t.Errorf("%+v %v", hosts, err)
	}
}

// TestPortOfMachineControls: port 2222 belongs to EtherNet/IP as much as to
// SSH, and a controller can fail when somebody knocks there. A search that
// names no port leaves it alone (web-09).
func TestPortOfMachineControls(t *testing.T) {
	b := newBench(t)
	var tried []int
	var mu sync.Mutex
	b.dialer = noted{b.dialer, func(address string) {
		mu.Lock()
		defer mu.Unlock()
		tried = append(tried, int(netip.MustParseAddrPort(address).Port()))
	}}
	b.work(t)
	d := b.wait(t, b.start(t, "127.77.8.0/29").ID, ended)
	if d.State != core.DiscoveryCompleted || d.Done != 6 {
		t.Fatalf("the search: %+v", d)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tried) != 6 || slices.ContainsFunc(tried, func(p int) bool { return p != 22 }) {
		t.Errorf("a search without ports tried %v", tried)
	}
	if !slices.Equal(d.Ports, []int{22}) {
		t.Errorf("the search says that it tries %v", d.Ports)
	}
	for _, p := range core.DiscoveryPorts() {
		if p.Port == 2222 && (p.Default || !strings.Contains(p.Name, "EtherNet/IP")) {
			t.Errorf("port 2222 is offered as %+v", p)
		}
	}
}

// noted tells of every address that is dialled.
type noted struct {
	core.Dialer
	dialled func(address string)
}

func (n noted) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n.dialled(address)
	return n.Dialer.DialContext(ctx, network, address)
}

// TestStopOfEverything: the search that runs ends without counting what was
// refused as silent, those that wait never start, and no new one is taken.
func TestStopOfEverything(t *testing.T) {
	b := newBench(t)
	dialer := b.dialer.(*core.CheckedDialer)
	b.gate, b.rate = dialer.Gate(), 100
	port, _ := listen(t, "127.77.9.1:0")
	b.work(t)
	run, waiting := b.start(t, "127.77.9.0/24", port), b.start(t, "127.77.10.0/24", port)
	b.wait(t, run.ID, func(d core.Discovery) bool { return d.State == core.DiscoveryRunning && d.Done > 0 })
	b.gate.Close(core.Stop{Since: time.Now(), By: operator.Actor(), Reason: "storage alarm"})
	if err := b.End(ctx, operator); err != nil {
		t.Fatal(err)
	}
	d := b.wait(t, run.ID, ended)
	if d.State != core.DiscoveryCancelled || d.Done == 0 || d.Done >= 254 || d.Found != 1 || d.FinishedAt.IsZero() {
		t.Errorf("the search that ran: %+v", d)
	}
	if d, _ := b.Get(ctx, operator, waiting.ID); d.State != core.DiscoveryCancelled || d.Done != 0 || d.FinishedAt.IsZero() {
		t.Errorf("the search that waited: %+v", d)
	}
	if _, err := b.Start(ctx, operator, core.NewDiscovery{Network: "127.77.9.0/30"}); !errors.Is(err, core.ErrStopped) {
		t.Errorf("a new search: %v", err)
	}
	if err := b.End(ctx, operator); err != nil {
		t.Errorf("nothing runs, and it cannot be ended: %v", err)
	}
	b.gate.Lift()
	time.Sleep(50 * time.Millisecond)
	if d, _ := b.Get(ctx, operator, waiting.ID); d.State != core.DiscoveryCancelled {
		t.Errorf("a search starts when the stop is lifted: %+v", d)
	}
	if d := b.wait(t, b.start(t, "127.77.9.0/30", port).ID, ended); d.State != core.DiscoveryCompleted || d.Found != 1 {
		t.Errorf("after the end: %+v", d)
	}
}

// TestStopBeforeTheSearchIsTold: the gate closes some seconds before End when
// the database is busy. An address that was refused meanwhile was not tried,
// and nothing says that it did not answer.
func TestStopBeforeTheSearchIsTold(t *testing.T) {
	b := newBench(t)
	b.gate, b.rate = b.dialer.(*core.CheckedDialer).Gate(), 100
	port, _ := listen(t, "127.77.11.1:0")
	b.work(t)
	run, waiting := b.start(t, "127.77.11.0/24", port), b.start(t, "127.77.12.0/24", port)
	b.wait(t, run.ID, func(d core.Discovery) bool { return d.State == core.DiscoveryRunning && d.Done > 0 })
	b.gate.Close(core.Stop{Since: time.Now(), By: operator.Actor(), Reason: "storage alarm"})
	if d := b.wait(t, run.ID, ended); d.State != core.DiscoveryCancelled || d.Done >= 254 {
		t.Errorf("the search that ran: %+v", d)
	}
	if d := b.wait(t, waiting.ID, ended); d.State != core.DiscoveryCancelled || d.Done != 0 {
		t.Errorf("the search that waited: %+v", d)
	}
}
