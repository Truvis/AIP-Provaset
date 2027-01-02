package policy

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

const head = "version: provaset-control/1\n"

func rules(t *testing.T, text string) *Rules {
	t.Helper()
	r, err := Parse([]byte(head+text), true)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDefaults(t *testing.T) {
	var none *Rules
	if !none.Decide(TestsAsk, Subject{}, now).On || none.Decide(TestsTouch, Subject{}, now).On {
		t.Error("asks is on and touches is off until somebody says something else")
	}
	if none.Decide("tests.exploit", Subject{}, now).On {
		t.Error("a function that does not exist is on")
	}
}

func TestDecide(t *testing.T) {
	r := rules(t, `
tags:
  fragile: ["ssh://scan@10.1.0.9"]
policies:
  - {at: "network:10.1.0.0/16", set: {tests.ask: false}, reason: "old switches"}
  - {at: "kind:server", set: {tests.ask: true}}
  - {at: "tag:fragile", set: {tests.ask: false}, reason: "falls over"}
  - {at: "tag:lab", set: {tests.ask: true, tests.touch: true}, reason: "our own"}
  - {at: "device:ssh://scan@10.1.0.7", set: {tests.touch: true}, reason: "a try", until: 2027-01-02T00:00:00Z}
  - {at: "device:ssh://scan@10.1.0.7", set: {tests.touch: false}, reason: "no"}
  - {at: "device:ssh://scan@10.1.0.8", set: {tests.touch: true}, reason: "over", until: 2026-12-31T00:00:00Z}
`)
	in := netip.MustParseAddr("10.1.0.5")
	for _, c := range []struct {
		name       string
		s          Subject
		ask, touch bool
	}{
		{"another network", Subject{Target: "a", Address: netip.MustParseAddr("10.2.0.5")}, true, false},
		{"the network", Subject{Target: "a", Address: in}, false, false},
		{"the same as IPv4 in IPv6", Subject{Target: "a", Address: netip.MustParseAddr("::ffff:10.1.0.5")}, false, false},
		{"an address that nobody knows", Subject{Target: "a"}, false, false},
		{"the kind is narrower", Subject{Target: "a", Address: in, Kind: "server"}, true, false},
		{"a tag is narrower still", Subject{Target: "a", Address: in, Kind: "server", Tags: []string{"Fragile"}}, false, false},
		{"a tag by its list", Subject{Target: "ssh://scan@10.1.0.9", Kind: "server"}, false, false},
		{"of two tags the safer one", Subject{Target: "a", Tags: []string{"lab", "fragile"}}, false, true},
		{"a tag switches touches on", Subject{Target: "a", Tags: []string{"lab"}}, true, true},
		{"a rule with an end replaces the one without", Subject{Target: "ssh://scan@10.1.0.7", Kind: "server"}, true, true},
		{"a rule that is over", Subject{Target: "ssh://scan@10.1.0.8", Kind: "server"}, true, false},
	} {
		if got := r.Decide(TestsAsk, c.s, now); got.On != c.ask {
			t.Errorf("%s: ask %+v", c.name, got)
		}
		if got := r.Decide(TestsTouch, c.s, now); got.On != c.touch {
			t.Errorf("%s: touch %+v", c.name, got)
		}
	}
	if got := r.Decide(TestsAsk, Subject{Address: in}, now).Why; !strings.Contains(got, "old switches") {
		t.Errorf("nobody can tell who decided: %q", got)
	}
}

// TestSparedMachineIsFound: a rule that spares a machine holds however its name was written,
// and a rule that ends at one tag takes nothing from the rule of another one.
func TestSparedMachineIsFound(t *testing.T) {
	r := rules(t, `
tags:
  Fragile: ["ssh://scan@Old.example"]
policies:
  - {at: "device:ssh://scan@10.1.0.7", set: {tests.ask: false}, reason: "falls over"}
  - {at: "device:https://shop.example/", set: {tests.ask: false}, reason: "falls over"}
  - {at: "device:ssh://scan@10.1.0.8", set: {tests.touch: true}, reason: "our own"}
  - {at: "tag:fragile", set: {tests.ask: false}, reason: "old"}
  - {at: "tag:spared", set: {tests.touch: false}, reason: "never"}
  - {at: "tag:lab", set: {tests.touch: true}, reason: "this week", until: 2027-01-02T00:00:00Z}
  - {at: "tag:lab", set: {tests.touch: false}, reason: "else not"}
  - {at: "network:10.2.0.0/16", set: {tests.touch: false}, reason: "never"}
  - {at: "network:10.2.3.0/24", set: {tests.touch: true}, reason: "this week", until: 2027-01-02T00:00:00Z}
`)
	address := netip.MustParseAddr("192.0.2.1")
	for _, target := range []string{"ssh://scan@10.1.0.7", "ssh://scan@10.1.0.7:22", "ssh://other@10.1.0.7:22", "https://shop.example", "https://Shop.Example:443", "ssh://scan@old.example:22"} {
		if r.Decide(TestsAsk, Subject{Target: target, Address: address}, now).On {
			t.Errorf("%s is asked", target)
		}
	}
	for _, target := range []string{"ssh://scan@10.1.0.7:2222", "ssh://scan@10.1.0.70", "http://shop.example", "local:", "docker:web"} {
		if !r.Decide(TestsAsk, Subject{Target: target, Address: address}, now).On {
			t.Errorf("%s is spared by the rule of another machine", target)
		}
	}
	for _, c := range []struct {
		name string
		s    Subject
		on   bool
	}{
		{"the machine", Subject{Target: "ssh://scan@10.1.0.8:22"}, true},
		{"the machine with another account", Subject{Target: "ssh://root@10.1.0.8:22"}, false},
		{"this week", Subject{Tags: []string{"lab"}}, true},
		{"a tag that says never, beside one that says this week", Subject{Tags: []string{"lab", "spared"}}, false},
		{"a network that says never, around one that says this week", Subject{Address: netip.MustParseAddr("10.2.3.4")}, false},
	} {
		if !c.s.Address.IsValid() {
			c.s.Address = address
		}
		if got := r.Decide(TestsTouch, c.s, now); got.On != c.on {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// A kind that nobody knows is no reason to go on.
	k := rules(t, `policies: [{at: "kind:printer", set: {tests.ask: false}, reason: x}]`)
	if k.Decide(TestsAsk, Subject{Address: address}, now).On || !k.Decide(TestsAsk, Subject{Address: address, Kind: "server"}, now).On {
		t.Error("a rule for a kind holds for nothing when nobody knows the kind")
	}
	if _, err := Parse([]byte(head+`policies: [{at: "kind:printer", set: {tests.ask: false}, reason: x}]`), false); err == nil {
		t.Error("the command line takes a rule for a kind, which it does not know")
	}
}

func TestRefused(t *testing.T) {
	for name, text := range map[string]string{
		"touches for everybody":          `policies: [{at: organisation, set: {tests.touch: true}, reason: x}]`,
		"touches for a kind":             `policies: [{at: "kind:server", set: {tests.touch: true}, reason: x}]`,
		"off without a reason":           `policies: [{at: organisation, set: {tests.ask: false}}]`,
		"touches without a reason":       `policies: [{at: "tag:x", set: {tests.touch: true}}]`,
		"a function that is not there":   `policies: [{at: organisation, set: {tests.exploit: true}, reason: x}]`,
		"a place that is not there":      `policies: [{at: "internet:all", set: {tests.ask: true}}]`,
		"a network that is none":         `policies: [{at: "network:10.1.2.3/16", set: {tests.ask: true}}]`,
		"a device without a name":        `policies: [{at: device, set: {tests.ask: true}}]`,
		"an organisation with a name":    `policies: [{at: "organisation:x", set: {tests.ask: true}}]`,
		"an unknown word":                `policies: [{at: organisation, set: {tests.ask: true}, lock: true}]`,
		"nothing set":                    `policies: [{at: organisation, set: {}}]`,
		"two documents":                  "policies: []\n---\npolicies: []",
		"a value that is no switch":      `policies: [{at: organisation, set: {tests.ask: 5}}]`,
		"a reason with a line end in it": `policies: [{at: "tag:x", set: {tests.touch: true}, reason: "a\nb"}]`,
	} {
		if _, err := Parse([]byte(head+text), true); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := Parse([]byte("version: provaset-control/2\npolicies: []"), true); err == nil {
		t.Error("another version was taken")
	}
	tag := head + `policies: [{at: "tag:x", set: {tests.ask: false}, reason: y}]`
	if _, err := Parse([]byte(tag), false); err == nil {
		t.Error("the command line knows no tags, and a rule about one would hold for nothing in silence")
	}
}

// TestNothingWiderLoosens: on random rules, the narrowest place with an answer decides, and
// among several answers there one "off" is enough.
func TestNothingWiderLoosens(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	rnd := rand.New(rand.NewPCG(seed, 1))
	at := []string{"organisation", "network:10.0.0.0/8", "kind:server", "tag:a", "tag:b", "device:x"}
	rank := map[string]int{"organisation": 0, "network:10.0.0.0/8": 1, "kind:server": 2, "tag:a": 3, "tag:b": 3, "device:x": 4}
	s := Subject{Target: "x", Address: netip.MustParseAddr("10.0.0.1"), Kind: "server", Tags: []string{"a", "b"}}
	for range 3000 {
		r := &Rules{Version: Format}
		best, want := -1, true
		for range rnd.IntN(6) {
			x := Rule{At: at[rnd.IntN(len(at))], Set: map[Function]bool{TestsAsk: rnd.IntN(2) == 0}, Reason: "r"}
			r.Policies = append(r.Policies, x)
			switch n := rank[x.At]; {
			case n > best:
				best, want = n, x.Set[TestsAsk]
			case n == best:
				want = want && x.Set[TestsAsk]
			}
		}
		if got := r.Decide(TestsAsk, s, now); got.On != want {
			t.Fatalf("seed %d: %+v gives %+v", seed, r.Policies, got)
		}
	}
}
