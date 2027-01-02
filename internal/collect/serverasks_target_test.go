package collect

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// TestServerSettingsOnTarget asks a real machine for all that conditions can ask about the
// settings of its servers, and prints each answer. It is for the lab (lab/servers):
//
//	PROVASET_SERVERS_TARGET=docker:<container> PROVASET_SERVERS=dnsmasq go test ./internal/collect -run TestServerSettingsOnTarget -v
func TestServerSettingsOnTarget(t *testing.T) {
	target := os.Getenv("PROVASET_SERVERS_TARGET")
	if target == "" {
		t.Skip("PROVASET_SERVERS_TARGET names no target")
	}
	tr, err := Open(target, OpenOptions{SSHInsecureHostKey: true, SSHKeyFile: os.Getenv("PROVASET_SERVERS_KEY"), Warn: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c := &counted{Transport: tr}
	asked := tr
	if tr.Kind() != model.TransportLocal { // what it costs is counted over a line alone
		c = countOf(t, tr)
		asked = c
	}
	facts, err := Collect(t.Context(), asked, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.list, c.bytes = nil, 0
	servers := applies.Servers()
	if only := os.Getenv("PROVASET_SERVERS"); only != "" {
		servers = strings.Fields(only)
	}
	var asks []applies.Ask
	for _, s := range servers {
		for _, k := range applies.ServerKeys(s) {
			asks = append(asks, applies.Ask{Fact: applies.FactInstances, Name: s, Key: k})
		}
	}
	begin := time.Now()
	got := Readings(t.Context(), asked, facts, &model.RunningFact{Complete: true}, nil, asks)
	out, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d commands, %d bytes, %s", len(c.list), c.bytes, time.Since(begin).Round(time.Millisecond))
	if os.Getenv("PROVASET_SERVERS_COMMANDS") != "" {
		own := &collector{t: tr, live: true, facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg}}
		for _, name := range servers {
			list, gaps := own.discover(t.Context()).instancesOf(askedServers[name])
			t.Logf("  %s: gaps %q", name, gaps)
			for _, sp := range list {
				t.Logf("    %s %s idle=%v procs=%d args=%q why=%q env=%q conf=%q", sp.kind, sp.name, own.found.idle(sp), len(sp.procs), sp.args, sp.argsWhy, sp.envWhy, sp.confWhy)
			}
		}
		for _, l := range c.list {
			t.Log("  $ ", l[:min(200, len(l))])
		}
	}
	t.Logf("ANSWERS %s", out)
}
