package sweep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"provaset/internal/outside/greet"
)

// device is one address of a network that exists in memory only.
type device struct {
	mute     bool           // ignores pings
	quiet    bool           // swallows what is not open, as a firewall does
	open     map[int]string // port to what it says by itself
	web      map[int]string // port to the answer to a request
	dies     int            // falls silent after so many connections
	forbid   int            // most open connections, more than that is a fault
	pause    time.Duration  // least time between two connections, less is a fault
	received map[int][]byte // what was sent to each port
	mu       sync.Mutex
	at       int // connections open
	seen     int
	last     time.Time
	faults   []string
}

type world struct {
	mu       sync.Mutex
	devices  map[netip.Addr]*device
	refused  []netip.Prefix
	fault    error // what every connection of this machine returns
	contacts []time.Time
	conns    sync.WaitGroup
}

func (w *world) Allowed(a netip.Addr) error {
	for _, p := range w.refused {
		if p.Contains(a) {
			return errors.New("forbidden")
		}
	}
	return nil
}

func (w *world) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	to := netip.MustParseAddrPort(address)
	w.mu.Lock()
	w.contacts = append(w.contacts, time.Now())
	d, fault := w.devices[to.Addr()], w.fault
	w.mu.Unlock()
	if err := w.Allowed(to.Addr()); err != nil {
		panic("a packet to a forbidden address")
	}
	if fault != nil {
		return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", fault)}
	}
	nobody := func() (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	if d == nil {
		return nobody()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen++; d.dies > 0 && d.seen > d.dies {
		d.mu.Unlock()
		defer d.mu.Lock()
		return nobody()
	}
	if d.pause > 0 && time.Since(d.last) < d.pause {
		d.faults = append(d.faults, fmt.Sprint("port ", to.Port(), " came ", time.Since(d.last), " after the one before"))
	}
	d.last = time.Now()
	port := int(to.Port())
	says, isOpen := d.open[port]
	if !isOpen {
		if d.quiet {
			d.mu.Unlock()
			defer d.mu.Lock()
			return nobody()
		}
		return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
	if d.at++; d.forbid > 0 && d.at > d.forbid {
		d.faults = append(d.faults, fmt.Sprint(d.at, " connections at a time"))
	}
	here, there := net.Pipe()
	w.conns.Go(func() {
		defer func() { d.mu.Lock(); d.at--; d.mu.Unlock() }()
		defer there.Close()
		if says != "" {
			io.WriteString(there, says)
		}
		buf := make([]byte, 4096)
		n, _ := there.Read(buf)
		d.mu.Lock()
		if d.received == nil {
			d.received = map[int][]byte{}
		}
		d.received[port] = append(d.received[port], buf[:n]...)
		answer := d.web[port]
		d.mu.Unlock()
		if n > 0 && answer != "" {
			io.WriteString(there, answer)
		}
	})
	return here, nil
}

// pings answers for the devices of a world.
type pings struct {
	w       *world
	replies chan netip.Addr
	mu      sync.Mutex
	sent    []netip.Addr
}

func (p *pings) Send(to netip.Addr) error {
	p.mu.Lock()
	p.sent = append(p.sent, to)
	p.mu.Unlock()
	p.w.mu.Lock()
	p.w.contacts = append(p.w.contacts, time.Now())
	d := p.w.devices[to]
	p.w.mu.Unlock()
	if d == nil || d.mute {
		return nil
	}
	d.mu.Lock()
	dead := d.dies > 0 && d.seen >= d.dies
	d.mu.Unlock()
	if !dead {
		go func() { p.replies <- to }()
	}
	return nil
}
func (p *pings) Replies() <-chan netip.Addr { return p.replies }
func (p *pings) Close() error               { return nil }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func network(s string) (out []netip.Addr) {
	n := netip.MustParsePrefix(s)
	for a := n.Addr(); n.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	return out
}

type outcome struct {
	Result
	err     error
	hosts   map[string]Host
	journal []Contact
}

// sweepOf does a run with time that goes twenty times as fast as usual.
func sweepOf(t *testing.T, ctx context.Context, w *world, plan Plan, change func(*Options)) outcome {
	t.Helper()
	out := outcome{hosts: map[string]Host{}}
	last := map[int]Contact{}
	settled := 0
	o := Options{Dialer: w, Ping: &pings{w: w, replies: make(chan netip.Addr)}, Timeout: 50 * time.Millisecond, Faster: 20,
		Found:    func(h Host) { out.hosts[h.Address.String()] = h },
		Journal:  func(c Contact) { last[c.N] = c },
		Progress: func(n int, _ Step) { settled = n },
	}
	if change != nil {
		change(&o)
	}
	out.Result, out.err = Run(ctx, plan, o)
	for n := range len(last) {
		c, ok := last[n+1]
		if !ok {
			t.Fatalf("the journal has no line %d", n+1)
		}
		out.journal = append(out.journal, c)
	}
	if settled != out.Settled || len(last) != out.Contacts {
		t.Errorf("progress %d, journal %d, result %+v", settled, len(last), out.Result)
	}
	w.conns.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	if sent := len(slices.DeleteFunc(slices.Clone(out.journal), func(c Contact) bool { return c.What != "ping" && c.What != "connect" })); sent != len(w.contacts) {
		t.Errorf("the journal has %d contacts, the network has seen %d", sent, len(w.contacts))
	}
	return out
}

func (o outcome) ports(address string) (out []int) {
	for _, c := range o.journal {
		if c.To == address && c.What == "connect" {
			out = append(out, c.Port)
		}
	}
	return out
}

const ssh = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n"

func judgeSSH(h Host) Kind {
	for _, a := range h.Answers {
		if strings.Contains(a.Fields["line"], "Debian") || strings.Contains(a.Fields["server"], "CUPS") {
			return Server
		}
	}
	return Unknown
}

func TestListsOnlySendsNothing(t *testing.T) {
	w := &world{}
	for _, p := range []Profile{ListsOnly, "", "fast"} {
		if _, err := Run(t.Context(), Plan{Addresses: network("10.0.0.0/30"), Profile: p}, Options{Dialer: w, Found: func(Host) {}}); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
	if len(w.contacts) > 0 {
		t.Error("something was sent")
	}
}

func TestEveryKindOfDevice(t *testing.T) {
	w := &world{devices: map[netip.Addr]*device{
		addr("10.0.0.1"): {open: map[int]string{22: ssh, 80: ""}, web: map[int]string{80: "HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\nContent-Length: 0\r\n\r\n"}, forbid: 1},
		addr("10.0.0.2"): {mute: true, open: map[int]string{443: ""}},
		addr("10.0.0.3"): {mute: true},                                                 // refuses everything
		addr("10.0.0.4"): {open: map[int]string{502: "", 22: ssh}},                     // a controller
		addr("10.0.0.5"): {open: map[int]string{9100: "", 80: "", 515: ""}, forbid: 1}, // a printer
		addr("10.0.0.6"): {open: map[int]string{631: "", 9100: "", 22: ssh}, web: map[int]string{631: "HTTP/1.1 200 OK\r\nServer: CUPS/2.4 IPP/2.1\r\nContent-Length: 0\r\n\r\n"}},
		addr("10.0.0.7"): {quiet: true, open: map[int]string{8443: ""}}, // behind a firewall
	}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/28"), Profile: Careful}, func(o *Options) { o.Judge = judgeSSH })
	if out.err != nil || out.Hosts != 7 || out.Settled != 16 || len(out.hosts) != 7 || out.Silent != 0 || out.Untried != 0 {
		t.Fatalf("got %+v, %v", out.Result, out.err)
	}
	for address, want := range map[string]struct {
		kind Kind
		from string
		open []int
		sign Sign
		end  Ending
	}{
		"10.0.0.1": {Server, "answers", []int{22, 80}, SignPing, ""},
		"10.0.0.2": {Unknown, "", []int{443}, SignPort, ""},
		"10.0.0.3": {Unknown, "", nil, SignRefused, ""},
		"10.0.0.4": {Industrial, "port 502", []int{502}, SignPing, EndIndustrial},
		"10.0.0.5": {Printer, "port 9100", []int{9100}, SignPing, ""},
		"10.0.0.6": {Server, "answers", []int{22, 631}, SignPing, ""},
		"10.0.0.7": {Unknown, "", []int{8443}, SignPing, ""},
	} {
		h := out.hosts[address]
		if h.Kind != want.kind || h.KindFrom != want.from || !slices.Equal(h.Open, want.open) || len(h.Signs) == 0 || !slices.Contains(h.Signs, want.sign) || h.Ending != want.end || h.SeenAt.IsZero() {
			t.Errorf("%s: %+v", address, h)
		}
	}
	// A ping and one connection, and then silence.
	if p := out.ports("10.0.0.4"); !slices.Equal(p, []int{502}) {
		t.Errorf("the controller got connections to %v", p)
	}
	last := slices.IndexFunc(out.journal, func(c Contact) bool { return c.To == "10.0.0.4" && c.Port == 502 })
	if slices.ContainsFunc(out.journal[last+1:], func(c Contact) bool { return c.To == "10.0.0.4" }) {
		t.Error("the controller was contacted again")
	}
	if p := out.ports("10.0.0.5"); !slices.Equal(p, []int{502, 102, 44818, 4840, 631, 9100}) {
		t.Errorf("the printer got connections to %v", p)
	}
	for a, d := range w.devices {
		if len(d.faults) > 0 {
			t.Errorf("%s: %v", a, d.faults)
		}
		for port, b := range d.received {
			if len(b) > 0 && !slices.Contains([]int{80, 443, 631, 8443}, port) {
				t.Errorf("%s port %d got %q", a, port, b)
			}
		}
	}
	if b := w.devices[addr("10.0.0.1")].received[80]; !strings.HasPrefix(string(b), "GET / HTTP/1.1\r\n") {
		t.Errorf("the web server got %q", b)
	}
	if a := out.hosts["10.0.0.1"].Answers; len(a) != 2 || a[0].Service != greet.SSH || a[1].Fields["server"] != "nginx/1.22.1" {
		t.Errorf("answers %+v", a)
	}
}

func TestOnlyAServerGetsTheLongList(t *testing.T) {
	w := &world{devices: map[netip.Addr]*device{
		addr("10.0.0.1"): {open: map[int]string{22: ssh, 80: "", 8080: "", 3306: ""}, forbid: ServerAtOnce},
		addr("10.0.0.2"): {open: map[int]string{22: "SSH-2.0-Thing\r\n", 8080: ""}, forbid: 1},
	}}
	plan := Plan{Addresses: network("10.0.0.0/30"), Profile: Normal}
	out := sweepOf(t, t.Context(), w, plan, func(o *Options) { o.Judge = judgeSSH })
	if out.err != nil || !slices.Equal(out.hosts["10.0.0.1"].Open, []int{22, 80, 3306, 8080}) || !slices.Equal(out.hosts["10.0.0.2"].Open, []int{22}) {
		t.Fatalf("got %+v %v", out.hosts, out.err)
	}
	server, other := out.ports("10.0.0.1"), out.ports("10.0.0.2")
	if len(server) < len(serverPorts) || len(other) != len(carefulPorts)-1 {
		t.Errorf("the server got %d connections, the other one %d", len(server), len(other))
	}
	for a, d := range w.devices {
		if len(d.faults) > 0 {
			t.Errorf("%s: %v", a, d.faults)
		}
	}
}

func TestThePauseOfADevice(t *testing.T) {
	// Real time, one device that must not get two connections in a second.
	w := &world{devices: map[netip.Addr]*device{addr("10.0.0.1"): {mute: true, pause: HostPause - 20*time.Millisecond, forbid: 1, open: map[int]string{80: ""}}}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.1/32"), Profile: Careful, Ports: []int{22, 80, 443}}, func(o *Options) { o.Faster, o.Ping = 0, nil })
	if d := w.devices[addr("10.0.0.1")]; out.err != nil || len(d.faults) > 0 || len(out.hosts) != 1 {
		t.Error(out.err, d.faults, out.hosts)
	}
}

func TestTheRateHoldsWithoutABurst(t *testing.T) {
	w := &world{}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/27"), Profile: Careful}, func(o *Options) { o.Faster = 0; o.Ping = nil; o.Timeout = 10 * time.Millisecond })
	if len(w.contacts) != 32*len(lifePorts) || out.err != nil {
		t.Fatal(len(w.contacts), out.err)
	}
	for i := CarefulRate; i < len(w.contacts); i++ {
		if d := w.contacts[i].Sub(w.contacts[i-CarefulRate]); d < 985*time.Millisecond {
			t.Fatalf("%d contacts in %s", CarefulRate+1, d)
		}
	}
}

func TestTheOrderIsRandom(t *testing.T) {
	order := func() (out []string) {
		w := &world{}
		for _, c := range sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/26"), Profile: Normal, Ports: []int{22}}, func(o *Options) { o.Ping = nil; o.Timeout = time.Millisecond }).journal {
			out = append(out, c.To)
		}
		return out
	}
	a, b := order(), order()
	sorted := slices.Clone(a)
	slices.SortFunc(sorted, func(x, y string) int { return addr(x).Compare(addr(y)) })
	if slices.Equal(a, b) || slices.Equal(a, sorted) || len(a) != 64 {
		t.Error("the addresses do not come in random order")
	}
}

func TestTheNeighbourTable(t *testing.T) {
	card, _ := net.ParseMAC("02:42:0a:00:00:02")
	w := &world{devices: map[netip.Addr]*device{
		addr("10.0.0.1"): {}, addr("10.0.0.2"): {mute: true, quiet: true},
	}}
	table := map[netip.Addr]Neighbour{addr("10.0.0.0"): {Gone: true}, addr("10.0.0.2"): {Card: card, There: true}, addr("10.0.0.3"): {Gone: true}, addr("10.9.9.9"): {Card: card, There: true}}
	for _, ping := range []bool{true, false} {
		w.contacts = nil
		out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/30"), Profile: Careful}, func(o *Options) {
			o.Segments = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
			o.Neighbours = func() (map[netip.Addr]Neighbour, error) { return table, nil }
			if !ping {
				o.Ping = nil
			}
		})
		h := out.hosts["10.0.0.2"]
		if out.err != nil || out.Hosts != 2 || out.Settled != 4 || h.Card.String() != card.String() || !slices.Equal(h.Signs, []Sign{SignCard}) {
			t.Fatalf("ping %v: %+v %v %+v", ping, out.Result, out.err, h)
		}
		// Nobody can tell whether a device that never says a word fell silent.
		if h.Ending != EndErrors {
			t.Errorf("ending %q", h.Ending)
		}
		want := 0
		if !ping {
			want = 1 // the connection that made the kernel ask
		}
		if n := len(out.ports("10.0.0.3")); n != want {
			t.Errorf("ping %v: the free address got %d connections", ping, n)
		}
	}
}

// An entry of a machine that was switched off a minute ago is no machine, and
// one for which the kernel is still asking is no free address.
func TestOldNeighboursAreNoDevices(t *testing.T) {
	card, _ := net.ParseMAC("02:42:0a:00:00:02")
	w := &world{devices: map[netip.Addr]*device{addr("10.0.0.1"): {mute: true}}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/30"), Profile: Careful}, func(o *Options) {
		o.Segments = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
		o.Neighbours = func() (map[netip.Addr]Neighbour, error) {
			return map[netip.Addr]Neighbour{addr("10.0.0.1"): {}, addr("10.0.0.2"): {Card: card}}, nil
		}
	})
	if out.err != nil || out.Hosts != 1 || out.Settled != 4 || !slices.Equal(out.hosts["10.0.0.1"].Signs, []Sign{SignRefused}) {
		t.Errorf("%+v %v %+v", out.Result, out.err, out.hosts)
	}
}

func TestADeviceThatFallsSilent(t *testing.T) {
	w := &world{devices: map[netip.Addr]*device{}}
	for i := 1; i <= 12; i++ {
		w.devices[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &device{open: map[int]string{22: ssh}}
	}
	plan := Plan{Addresses: network("10.0.0.0/28"), Profile: Careful}
	w.devices[addr("10.0.0.1")].dies = 4
	out := sweepOf(t, t.Context(), w, plan, nil)
	if out.err != nil || out.Silent != 1 || out.hosts["10.0.0.1"].Ending != EndSilent || out.Settled != 16 {
		t.Fatalf("one of twelve: %+v %v %+v", out.Result, out.err, out.hosts["10.0.0.1"])
	}
	// Three misses and the question whether it is still there, and no more.
	if n := len(out.ports("10.0.0.1")); n != 4+MaxErrors {
		t.Errorf("%d connections to a device that is silent", n)
	}
	w = &world{devices: map[netip.Addr]*device{}}
	for i := 1; i <= 12; i++ {
		w.devices[netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})] = &device{open: map[int]string{22: ssh}}
	}
	w.devices[addr("10.0.0.1")].dies, w.devices[addr("10.0.0.2")].dies = 1, 1
	out = sweepOf(t, t.Context(), w, plan, nil)
	if !errors.Is(out.err, ErrSilent) || out.Silent < 2 || len(out.hosts) != 12 {
		t.Errorf("two of twelve: %+v %v", out.Result, out.err)
	}
}

func TestThreeErrorsInARow(t *testing.T) {
	// It takes every connection and breaks the question off.
	w := &world{devices: map[netip.Addr]*device{addr("10.0.0.1"): {open: map[int]string{22: ssh, 80: "", 3000: "", 8080: "", 8000: "", 9090: ""}}}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.1/32"), Profile: Normal}, func(o *Options) { o.Judge = judgeSSH })
	questions := 0
	for _, c := range out.journal {
		if c.What == string(greet.Web) {
			questions++
		}
	}
	if out.hosts["10.0.0.1"].Ending != EndErrors || questions < MaxErrors || questions > MaxErrors+ServerAtOnce {
		t.Errorf("%+v after %d questions", out.hosts["10.0.0.1"], questions)
	}
}

// One switch ends everything in five seconds, in every step.
func TestTheSwitch(t *testing.T) {
	devices := map[netip.Addr]*device{}
	for _, a := range network("10.0.0.0/25") {
		devices[a] = &device{open: map[int]string{22: "", 23: "", 443: ""}} // never says a word
	}
	for _, after := range []time.Duration{20 * time.Millisecond, 400 * time.Millisecond, 1500 * time.Millisecond} {
		w := &world{devices: devices}
		ctx, cancel := context.WithCancel(t.Context())
		var stopped time.Time
		time.AfterFunc(after, func() { stopped = time.Now(); cancel() })
		out := sweepOf(t, ctx, w, Plan{Addresses: network("10.0.0.0/24"), Profile: Normal, NoFirewall: true}, func(o *Options) { o.Timeout = 10 * time.Second })
		if d := time.Since(stopped); d > time.Second || !errors.Is(out.err, context.Canceled) {
			t.Errorf("%s after the switch: %v", d, out.err)
		}
		if after > time.Second && (len(out.hosts) == 0 || out.Settled == 256) {
			t.Errorf("after %s: %+v", after, out.Result)
		}
		for a, h := range out.hosts {
			if h.Ending == "" {
				t.Errorf("%s is not marked as stopped", a)
				break
			}
		}
	}
}

// When this machine is out of connections, "nobody is there" would be a lie.
func TestAFaultOfThisMachineEndsTheRun(t *testing.T) {
	w := &world{fault: syscall.EMFILE}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/28"), Profile: Careful}, func(o *Options) { o.Ping = nil })
	var le *localError
	if !errors.As(out.err, &le) || !errors.Is(out.err, syscall.EMFILE) || out.Settled == 16 {
		t.Errorf("%+v %v", out.Result, out.err)
	}
	for _, fault := range []syscall.Errno{syscall.EACCES, syscall.ENETUNREACH} { // forbidden, and no way there
		w = &world{fault: fault}
		out = sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/30"), Profile: Careful}, func(o *Options) { o.Ping = nil })
		if out.err != nil || out.Untried != 4 || out.Hosts != 0 {
			t.Errorf("%v: %+v %v", fault, out.Result, out.err)
		}
	}
}

func TestForbiddenAddressesGetNothing(t *testing.T) {
	w := &world{devices: map[netip.Addr]*device{addr("10.0.0.1"): {}, addr("10.0.0.6"): {}}, refused: []netip.Prefix{netip.MustParsePrefix("10.0.0.4/30")}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/29"), Profile: Careful}, nil)
	if out.err != nil || out.Settled != 4 || len(out.hosts) != 1 || slices.ContainsFunc(out.journal, func(c Contact) bool { return w.refused[0].Contains(addr(c.To)) }) {
		t.Errorf("%+v %v", out.Result, out.err)
	}
}

func TestChosenPorts(t *testing.T) {
	w := &world{devices: map[netip.Addr]*device{
		addr("10.0.0.1"): {open: map[int]string{2222: ssh, 22: ssh}},
		addr("10.0.0.2"): {mute: true, quiet: true, open: map[int]string{7777: "hello\n"}},
	}}
	out := sweepOf(t, t.Context(), w, Plan{Addresses: network("10.0.0.0/30"), Profile: Careful, Ports: []int{7777, 2222, 44818, 9000}}, nil)
	if out.err != nil || !slices.Equal(out.hosts["10.0.0.1"].Open, []int{2222}) || !slices.Equal(out.hosts["10.0.0.2"].Open, []int{7777}) {
		t.Fatalf("%+v %v", out.hosts, out.err)
	}
	if p := out.ports("10.0.0.1"); !slices.Equal(p, []int{44818, 2222, 7777, 9000}) {
		t.Errorf("order %v", p)
	}
	if a := out.hosts["10.0.0.2"].Answers; len(a) != 1 || a[0].Fields["line"] != "hello" {
		t.Errorf("%+v", a)
	}
}

func TestTheLists(t *testing.T) {
	if n := len(carefulPorts) - 1; n > 15 { // port 135 only comes after 445
		t.Errorf("%d careful ports", n)
	}
	if n := len(carefulPorts) + len(serverPorts); n < 55 || n > 70 {
		t.Errorf("%d ports in all", n)
	}
	all := slices.Concat(carefulPorts, serverPorts)
	slices.Sort(all)
	if len(slices.Compact(slices.Clone(all))) != len(all) {
		t.Error("a port stands twice")
	}
	if slices.Contains(all, 2222) || slices.Contains(all, 515) {
		t.Error("2222 and 515 are no ports to try without being asked")
	}
	for _, p := range serverPorts {
		if slices.Contains(IndustrialPorts(), p) || slices.Contains(PrinterPorts(), p) {
			t.Errorf("port %d", p)
		}
	}
	for _, p := range slices.Concat(IndustrialPorts(), PrinterPorts()) {
		if !slices.Contains(quietPorts, p) {
			t.Errorf("port %d is listened to", p)
		}
	}
	for _, x := range []struct {
		plan  Plan
		n     int
		local bool
		most  time.Duration
	}{{Plan{Profile: Careful}, 254, true, time.Minute}, {Plan{Profile: Careful}, 254, false, 2 * time.Minute}, {Plan{Profile: Normal, NoFirewall: true}, 4094, false, 5 * time.Minute}} {
		if d := Estimate(x.plan, x.n, x.local); d > x.most || d < 10*time.Second {
			t.Errorf("%+v, %d addresses: %s", x.plan, x.n, d)
		}
	}
}
