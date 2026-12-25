package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/outside/greet"
	"provaset/internal/outside/recognise"
	"provaset/internal/outside/sweep"
)

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	z, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestHours(t *testing.T) {
	berlin := zone(t, "Europe/Berlin")
	night := &Hours{From: 19 * time.Hour, To: 6 * time.Hour, Zone: berlin}
	weekend := &Hours{From: 22 * time.Hour, To: 4 * time.Hour, Days: []time.Weekday{time.Saturday}, Zone: berlin}
	day := &Hours{From: 8 * time.Hour, To: 17*time.Hour + 30*time.Minute, Zone: time.UTC}
	always := &Hours{Zone: time.UTC, Days: []time.Weekday{time.Sunday}}
	for _, x := range []struct {
		h      *Hours
		at     string
		open   bool
		change string
	}{
		{night, "2026-12-25T18:30:00Z", true, "2026-12-26T05:00:00Z"},
		{night, "2026-12-25T17:59:59Z", false, "2026-12-25T18:00:00Z"},
		{night, "2026-12-26T04:59:59Z", true, "2026-12-26T05:00:00Z"},
		{night, "2026-12-26T05:00:00Z", false, "2026-12-26T18:00:00Z"},
		// The clock goes forward in this night.
		{night, "2027-03-28T00:30:00Z", true, "2027-03-28T04:00:00Z"},
		{weekend, "2026-12-27T02:00:00Z", true, "2026-12-27T03:00:00Z"}, // Sunday morning belongs to Saturday
		{weekend, "2026-12-27T22:00:00Z", false, "2027-01-02T21:00:00Z"},
		{day, "2026-12-25T17:30:00Z", false, "2026-12-26T08:00:00Z"},
		{always, "2026-12-27T23:59:00Z", true, "2026-12-28T00:00:00Z"},
	} {
		at, _ := time.Parse(time.RFC3339, x.at)
		open, change := x.h.Open(at)
		if open != x.open || change.UTC().Format(time.RFC3339) != x.change {
			t.Errorf("%s at %s: %v until %s", x.h, x.at, open, change.UTC())
		}
	}
	if s := weekend.String(); s != "22:00 to 04:00 Europe/Berlin, on Sat" {
		t.Error(s)
	}
}

// office with a corner for printers and a plant that is never touched.
func places(t *testing.T) *bench {
	b := newBench(t)
	b.networks = []Network{
		{Name: "office", Prefix: netip.MustParsePrefix("127.77.0.0/16"), Profile: sweep.Normal, NoFirewall: true},
		{Name: "printers", Prefix: netip.MustParsePrefix("127.77.8.0/24"), Profile: sweep.Careful},
		{Name: "plant", Prefix: netip.MustParsePrefix("127.77.9.0/24"), Profile: sweep.ListsOnly},
	}
	b.dialer = core.NewDialer(core.NetworkPolicy{Allowed: []netip.Prefix{testNet}, ListsOnly: ListsOnly(b.networks)})
	return b
}

// In the own segment it is known which addresses are those of all.
func TestHalfOfTheOwnSegment(t *testing.T) {
	b := places(t)
	b.segments = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("127.77.8.0/24")} }
	for network, want := range map[string]int{"127.77.8.0/25": 127, "127.77.8.64/26": 64, "127.77.8.128/25": 127, "127.77.8.0/24": 254, "127.77.8.255/32": 0} {
		_, part, err := b.parse(core.NewDiscovery{Network: network})
		if err != nil {
			t.Fatal(err)
		}
		if total, leftOut := b.count(b.owner(part.Addr()), part); total != want || leftOut != 0 {
			t.Errorf("%s: %d addresses, %d left out, want %d", network, total, leftOut, want)
		}
	}
}

func TestAnAddressBelongsToOneNetwork(t *testing.T) {
	b := places(t)
	for _, x := range []struct {
		in             core.NewDiscovery
		name           string
		total, leftOut int
		problem        string
	}{
		{core.NewDiscovery{Network: "127.77.1.0/24"}, "office", 254, 0, ""},
		{core.NewDiscovery{Network: "127.77.8.0/22"}, "office", 511, 511, ""},
		{core.NewDiscovery{Network: "127.77.8.7"}, "printers", 1, 0, ""},
		{core.NewDiscovery{Name: "Printers"}, "printers", 254, 0, ""},
		{core.NewDiscovery{Name: "printers", Network: "127.77.8.0/28"}, "printers", 14, 2, ""},
		{core.NewDiscovery{Name: "printers", Network: "127.77.1.0/28"}, "", 0, 0, "belongs to office and not to printers"},
		{core.NewDiscovery{Name: "office"}, "", 0, 0, "too large"},
		{core.NewDiscovery{Name: "attic"}, "", 0, 0, "no network with this name"},
		{core.NewDiscovery{Name: "plant"}, "", 0, 0, "lists only"},
		{core.NewDiscovery{Network: "127.77.9.5"}, "", 0, 0, "Nothing is ever sent there"},
	} {
		d, err := b.Start(ctx, operator, x.in)
		if x.problem != "" {
			if e := core.AsError(err); e == nil || e.Code != core.CodeInvalid || !strings.Contains(e.Message, x.problem) {
				t.Errorf("%+v: %v", x.in, err)
			}
		} else if err != nil || d.Name != x.name || d.Total != x.total || d.LeftOut != x.leftOut {
			t.Errorf("%+v: %+v %v", x.in, d, err)
		}
		b.mu.Lock()
		b.waiting = nil
		b.mu.Unlock()
	}
	names, _ := b.Networks(ctx, operator)
	all, err := b.NamedNetworks(ctx, operator)
	if err != nil || !slices.Equal(names, []string{"127.77.0.0/16", "127.77.8.0/24"}) || len(all) != 3 {
		t.Fatalf("%v %+v %v", names, all, err)
	}
	if o, pl := all[0], all[2]; !o.TooLarge || !o.Open || o.Addresses != 4094-512 || o.Seconds == 0 || pl.Profile != core.CareListsOnly || pl.Open || pl.Addresses != 0 {
		t.Errorf("%+v\n%+v", o, pl)
	}
}

// The mark "lists only" is a wall for everything in the console and not only
// for searches.
func TestListsOnlyIsAWall(t *testing.T) {
	b := places(t)
	port, seen := listen(t, "127.77.9.5:0")
	a := netip.MustParseAddr("127.77.9.5")
	if err := b.dialer.Allowed(a); err == nil || !strings.Contains(err.Error(), "lists only") {
		t.Error(err)
	}
	if c, err := b.dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String()); err == nil {
		c.Close()
		t.Error("a connection was opened")
	}
	b.work(t)
	// Half of these addresses do not belong to the office.
	d := b.wait(t, b.start(t, "127.77.8.0/22", port).ID, ended)
	if d.State != core.DiscoveryCompleted || d.Found != 0 || d.Done != 511 || seen() != 0 {
		t.Errorf("%+v, %d connections", d, seen())
	}
	var record bytes.Buffer
	if err := b.Record(ctx, operator, d.ID, &record); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(record.String(), "127.77.9.") || strings.Contains(record.String(), "127.77.8.") || strings.Count(record.String(), "\n") != d.Contacts || d.Contacts != 511 {
		t.Errorf("%d contacts, the record has %d lines", d.Contacts, strings.Count(record.String(), "\n"))
	}
}

func TestARunWaitsForItsHours(t *testing.T) {
	b := newBench(t)
	now := time.Now().UTC()
	begin := now.Add(2 * time.Hour).Truncate(time.Minute)
	from := time.Duration(begin.Hour())*time.Hour + time.Duration(begin.Minute())*time.Minute
	b.networks = append(b.networks, Network{Name: "night", Prefix: netip.MustParsePrefix("127.77.3.0/24"), Profile: sweep.Careful,
		Hours: &Hours{From: from, To: (from + time.Hour) % (24 * time.Hour), Zone: time.UTC}})
	b.work(t)
	late := b.start(t, "127.77.3.0/30", 9)
	if !late.StartsAt.Equal(begin) {
		t.Errorf("starts at %s, want %s", late.StartsAt, begin)
	}
	// Another one goes first.
	if d := b.wait(t, b.start(t, "127.77.4.0/30", 9).ID, ended); d.State != core.DiscoveryCompleted {
		t.Errorf("%+v", d)
	}
	if d, _ := b.Get(ctx, operator, late.ID); d.State != core.DiscoveryQueued || d.Contacts != 0 {
		t.Errorf("%+v", d)
	}
	if err := b.Cancel(ctx, operator, late.ID); err != nil {
		t.Error(err)
	}
}

func TestWhyARunStopped(t *testing.T) {
	b := newBench(t)
	b.work(t)
	for _, x := range []struct {
		err  error
		stop core.DiscoveryStop
		want string
	}{
		{sweep.ErrSilent, core.StopSilent, "3 devices that answered before"},
		{errHours, core.StopHours, "hours"},
		{errors.New("too many open files"), core.StopFault, ""},
	} {
		b.mu.Lock()
		b.Service.run = func(ctx context.Context, plan sweep.Plan, o sweep.Options) (sweep.Result, error) {
			o.Found(sweep.Host{Address: plan.Addresses[0], Signs: []sweep.Sign{sweep.SignPing}, Ending: sweep.EndSilent, SeenAt: time.Now()})
			return sweep.Result{Hosts: 20, Settled: 1, Silent: 3}, x.err
		}
		b.mu.Unlock()
		d := b.wait(t, b.start(t, "127.77.4.0/30").ID, ended)
		if d.State != core.DiscoveryFailed || d.Stop != x.stop || !strings.Contains(d.Error, x.want) || d.Error == "" || d.Silent != 3 || d.Found != 1 {
			t.Errorf("%v: %+v", x.err, d)
		}
	}
}

func rule(t *testing.T) *recognise.Rules {
	t.Helper()
	p, err := recognise.ParseProduct([]byte(`{"schema_version":"1.0","id":"thing","name":"Thing","maker":"Example","review":{"state":"unreviewed"},"rules":[{"id":"thing","service":"ssh",
		"match":{"line":"^SSH-2\\.0-Thing_(?P<version>[0-9.]+)$"},"program":{"version":"${version}"},"device":{"kind":"storage","maker":"Example","product":"Thing","version":"${version}","grade":"said"},"recordings":["thing-1"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return recognise.NewRules([]recognise.Product{*p})
}

func TestAFoundDevice(t *testing.T) {
	b := newBench(t)
	b.rules = func() *recognise.Rules { return rule(t) }
	b.work(t)
	b.mu.Lock()
	b.Service.run = func(_ context.Context, plan sweep.Plan, o sweep.Options) (sweep.Result, error) {
		ssh := func(line string) []sweep.PortAnswer {
			return []sweep.PortAnswer{{Port: 22, Answer: greet.Answer{Service: greet.SSH, Fields: map[string]string{"line": line}}}}
		}
		known := sweep.Host{Address: plan.Addresses[0], Signs: []sweep.Sign{sweep.SignPing, sweep.SignPort}, Open: []int{22}, Answers: ssh("SSH-2.0-Thing_4.2"), Card: net.HardwareAddr{2, 0, 0, 0, 0, 1}, SeenAt: time.Now()}
		if o.Judge(known) != sweep.Storage {
			t.Error("the search does not get the rules")
		}
		o.Found(known)
		o.Found(sweep.Host{Address: plan.Addresses[1], Signs: []sweep.Sign{sweep.SignPort}, Open: []int{22}, Answers: ssh("SSH-2.0-Other"), SeenAt: time.Now()})
		o.Journal(sweep.Contact{N: 1, At: time.Now(), To: plan.Addresses[0].String(), What: "ping", Bytes: 8})
		o.Journal(sweep.Contact{N: 2, At: time.Now(), To: plan.Addresses[0].String(), Port: 22, What: "connect"})
		o.Journal(sweep.Contact{N: 2, At: time.Now(), To: plan.Addresses[0].String(), Port: 22, What: "connect", Result: "open"})
		return sweep.Result{Hosts: 2, Settled: 2, Contacts: 2}, nil
	}
	b.mu.Unlock()
	d := b.wait(t, b.start(t, "127.77.4.0/30").ID, ended)
	if d.State != core.DiscoveryCompleted || d.Found != 2 || d.Recognised != 1 || d.Contacts != 2 || d.Rules != 1 || d.Ping {
		t.Errorf("%+v", d)
	}
	l, err := b.Hosts(ctx, operator, d.ID, core.Page{})
	if err != nil || len(l.Items) != 2 {
		t.Fatal(l, err)
	}
	h, other := l.Items[0], l.Items[1]
	if !h.Known || h.Kind.Text != "storage" || h.Product.Text != "Thing" || h.Version.Text != "4.2" || h.Version.Source != "the SSH greeting on port 22" || h.Card != "02:00:00:00:00:01" || h.CardNote != "random" || len(h.Programs) != 1 {
		t.Errorf("%+v", h)
	}
	if other.Known || other.Product.Text != "" || len(other.Answers) != 1 || other.Answers[0].Fields["line"] != "SSH-2.0-Other" {
		t.Errorf("found, not known: %+v", other)
	}
	var record bytes.Buffer
	if err := b.Record(ctx, operator, d.ID, &record); err != nil {
		t.Fatal(err)
	}
	var lines []sweep.Contact
	for text := range strings.Lines(record.String()) {
		var c sweep.Contact
		if err := json.Unmarshal([]byte(text), &c); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, c)
	}
	if len(lines) != 2 || lines[0].Result != "no answer" || lines[1].Result != "open" || lines[1].Port != 22 {
		t.Errorf("%+v", lines)
	}
}

func TestOldRecordsGo(t *testing.T) {
	b := newBench(t)
	b.keep = time.Hour
	old := core.Discovery{ID: core.NewID(), Network: "127.77.0.0/30", State: core.DiscoveryCompleted, RequestedBy: operator.Actor(), CreatedAt: time.Now(), FinishedAt: time.Now().Add(-2 * time.Hour)}
	b.update(t, func(tx core.Tx) error {
		return errors.Join(tx.InsertDiscovery(ctx, old), tx.AddDiscoveryRecord(ctx, core.DiscoveryRecord{DiscoveryID: old.ID, Lines: 1, Packed: []byte{1}}))
	})
	b.work(t)
	d := b.wait(t, b.start(t, "127.77.0.0/30", 9).ID, ended)
	var out bytes.Buffer
	if err := b.Record(ctx, operator, old.ID, &out); err != nil || out.Len() > 0 {
		t.Error("the old record is still there", err)
	}
	if err := b.Record(ctx, operator, d.ID, &out); err != nil || out.Len() == 0 {
		t.Error("the new record is not there", err)
	}
}

func TestCards(t *testing.T) {
	for card, want := range map[string]string{"00:00:5e:00:01:07": "shared", "02:42:ac:11:00:02": "random", "3c:d9:2b:00:00:01": ""} {
		c, _ := net.ParseMAC(card)
		if got := cardNote(c); got != want {
			t.Errorf("%s: %q", card, got)
		}
	}
	if cardNote(nil) != "" {
		t.Error("no card has a note")
	}
}
