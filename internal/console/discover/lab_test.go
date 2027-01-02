//go:build lab

package discover

// This test runs in a container of the lab, as the console does: another user
// than root, no capability, a file system that cannot be written. The script
// lab/outside/run.py starts it, listens on the wire beside it, and compares
// both. It searches the network that the script names, with the real store, the
// real dialer and the rules of content/fingerprints.

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/outside/recognise"
	"provaset/internal/outside/sweep"
)

func TestLab(t *testing.T) {
	network, out := os.Getenv("LAB_NET"), os.Getenv("LAB_OUT")
	if network == "" {
		t.Skip("LAB_NET names no network")
	}
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "console.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	products, err := recognise.ReadProducts(os.Getenv("LAB_RULES"))
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix(network)
	profile := sweep.Profile(os.Getenv("LAB_PROFILE"))
	networks := []Network{{Name: "lab", Prefix: prefix, Profile: profile}}
	if quiet := os.Getenv("LAB_LISTS_ONLY"); quiet != "" {
		networks = append(networks, Network{Name: "plant", Prefix: netip.MustParsePrefix(quiet), Profile: sweep.ListsOnly})
	}
	s := New(Options{Store: db, Networks: networks, Rules: func() *recognise.Rules { return recognise.NewRules(products) },
		Dialer: core.NewDialer(core.NetworkPolicy{Allowed: []netip.Prefix{prefix}, ListsOnly: ListsOnly(networks)})})
	if os.Getenv("LAB_ROUTED") == "yes" {
		// The script cannot put a router between two networks of Docker. The
		// search then does what it does behind one: it looks at no card.
		s.segments = func() []netip.Prefix { return nil }
	}
	life, end := context.WithCancel(ctx)
	defer end()
	done := make(chan error, 1)
	go func() { done <- s.Worker().Run(life) }()
	d, err := s.Start(ctx, operator, core.NewDiscovery{Name: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	var stopped time.Time
	if text := os.Getenv("LAB_STOP_AFTER"); text != "" {
		n, _ := strconv.Atoi(text)
		time.Sleep(time.Duration(n) * time.Second)
		stopped = time.Now()
		if err := s.Cancel(ctx, operator, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	for !d.State.Ended() {
		time.Sleep(50 * time.Millisecond)
		if d, err = s.Get(ctx, operator, d.ID); err != nil {
			t.Fatal(err)
		}
	}
	var hosts []core.DiscoveredHost
	page := core.Page{Limit: core.MaxPageSize}
	for {
		l, err := s.Hosts(ctx, operator, d.ID, page)
		if err != nil {
			t.Fatal(err)
		}
		if hosts = append(hosts, l.Items...); l.Next == "" {
			break
		}
		page.Cursor = l.Next
	}
	write := func(name string, f func(w io.Writer) error) {
		file, err := os.Create(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := f(file); err != nil {
			t.Fatal(err)
		}
	}
	write("record.jsonl", func(w io.Writer) error { return s.Record(ctx, operator, d.ID, w) })
	write("result.json", func(w io.Writer) error {
		return json.NewEncoder(w).Encode(map[string]any{"discovery": d, "hosts": hosts, "stopped": stopped, "uid": os.Getuid(), "ended": time.Now()})
	})
	end()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
