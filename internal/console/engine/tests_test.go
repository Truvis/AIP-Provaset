package engine

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/policy"
	"provaset/internal/scan"
)

// TestRealTestsOfAScan: a scan of the console gets the rules that hold, the tags of the
// machine, and the way over its own dialer, and what the tests found stays with the finding.
func TestRealTestsOfAScan(t *testing.T) {
	gate := newGate()
	dialer := core.NewDialer(core.NetworkPolicy{}) // allows nothing
	b := newBench(t, withGate(gate), func(_ *bench, o *Options) { o.Dialer = dialer })
	b.start()
	b.update(func(tx core.Tx) error {
		return tx.SetSetting(bg, core.Setting{Key: "scan.test_rules", Value: []byte(`[{"at":"tag:fragile","set":{"tests.ask":false},"reason":"falls over"}]`), UpdatedAt: b.time()})
	})
	m := b.machine("a", "fragile")
	var seen scan.Options
	b.host(m, func(ctx context.Context, set *content.Set, o scan.Options) answer {
		seen = o
		x := result("CVE-1", model.VerdictExposed)
		x.Tried = []model.TriedDoor{{Test: "kernel-bpf", Door: "bpf-for-accounts", Result: model.TryOpen, Text: "The door is open."}}
		return finds(x)(ctx, set, o)
	})
	b.scan(m)
	if d := seen.Rules.Decide(policy.TestsAsk, seen.Subject(m.Target), b.time()); d.On || !strings.Contains(d.Why, "falls over") {
		t.Errorf("the rule for the tag does not hold: %+v", d)
	}
	if seen.NoTests || seen.OnTried == nil {
		t.Error("the tests of the scan are switched off, or nobody writes them down")
	}
	for _, network := range []string{"tcp", "udp"} {
		if c, err := seen.Dial(bg, network, "192.0.2.1:53"); err == nil {
			c.Close()
			t.Errorf("a real test reaches an address that the console may not reach, with %s", network)
		}
	}
	f := b.findings(m)["CVE-1"]
	kept := ask(b, func(r core.Reader) (*model.Finding, error) { return r.FindingResult(bg, f.ID) })
	if kept == nil || len(kept.Tried) != 1 || kept.Tried[0].Result != model.TryOpen {
		t.Errorf("what was tried is lost: %+v", kept)
	}
}

// TestStopClosesUDP: a stop closes the socket of a question to a name server too.
func TestStopClosesUDP(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	no(t, err)
	defer server.Close()
	d := core.NewDialer(core.NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	c, err := d.DialContext(bg, "udp", server.LocalAddr().String())
	no(t, err)
	d.Gate().Close(core.Stop{Reason: "x"})
	d.Gate().CloseOpen()
	if _, err := c.Write([]byte("x")); err == nil {
		t.Error("the socket still takes packets after a stop")
	}
	if _, err := d.DialContext(bg, "udp", server.LocalAddr().String()); err == nil {
		t.Error("a new one was opened after a stop")
	}
}
