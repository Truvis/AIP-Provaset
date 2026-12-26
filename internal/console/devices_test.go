package console

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/discover"
	"provaset/internal/content"
	"provaset/internal/outside/recognise"
)

// The whole way: rules of the repository, signed as a release does it, fetched
// by a console, and a device that says what it is.
func TestAConsoleNamesADevice(t *testing.T) {
	dir, cfg := environment(t)
	public, private, err := content.GenerateKeyPair("test-1")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data any) {
		t.Helper()
		b, ok := data.([]byte)
		if !ok {
			b, _ = json.Marshal(data)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("trust/test-1.json", public)
	signSample(t, dir, private, 1)
	products, err := recognise.ReadProducts(filepath.Join("..", "..", "content", "fingerprints"))
	if err != nil || len(products) == 0 {
		t.Fatal(products, err)
	}
	index, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := json.Marshal(recognise.Set{SchemaVersion: recognise.SchemaVersion, Holds: recognise.Holds, IndexSHA256: fmt.Sprintf("%x", sha256.Sum256(index)), Products: products})
	sig, err := content.SignIndex(rules, private)
	if err != nil {
		t.Fatal(err)
	}
	write(content.FingerprintsFile, rules)
	write(content.FingerprintsSignatureFile, sig)

	l, err := net.Listen("tcp", "127.92.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
				if b, _ := io.ReadAll(io.LimitReader(c, 10)); len(b) > 0 {
					t.Errorf("the search sent %q", b)
				}
			}()
		}
	}()
	here := netip.MustParsePrefix("127.92.0.8/30")
	cfg.Network.Allowed = append(cfg.Network.Allowed, here)
	cfg.Network.Discovery = discover.Careful(here)
	r := run(t, cfg, nil)
	ctx, find := context.Background(), r.parts.services.Discoveries
	operator := core.Principal{Kind: core.KindUser, ID: "a", UserID: "a", Name: "operator", Roles: core.Roles{core.RoleOperator}}
	eventually(t, "the content", func() bool {
		s, err := r.parts.services.Content.Status(ctx, operator)
		return err == nil && s.Active && !s.LastAttemptAt.IsZero()
	})
	d, err := find.Start(ctx, operator, core.NewDiscovery{Network: here.String(), Ports: []int{l.Addr().(*net.TCPAddr).Port}})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the search", func() bool { d, err = find.Get(ctx, operator, d.ID); return err != nil || d.State.Ended() })
	hosts, err := find.Hosts(ctx, operator, d.ID, core.Page{})
	if err != nil || d.State != core.DiscoveryCompleted || d.Rules != len(products) || d.Recognised != 1 || len(hosts.Items) != 1 {
		t.Fatalf("%+v %+v %v\n%s", d, hosts, err, r.log)
	}
	h := hosts.Items[0]
	if !h.Known || h.Product.Text != "Debian" || h.Version.Text != "12" || h.Kind.Text != "server" || len(h.Programs) != 1 || h.Programs[0].PackageVersion != "9.2p1-2+deb12u3" {
		t.Errorf("%+v", h)
	}
	r.stop()
	if err := r.wait(t); err != nil && err != context.Canceled {
		t.Error(err)
	}
}
