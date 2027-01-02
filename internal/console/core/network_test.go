package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// private are the networks that "console init" suggests.
var private = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")

func TestNetworkPolicy(t *testing.T) {
	everything := prefixes("0.0.0.0/0", "::/0")
	for _, tc := range []struct {
		name            string
		allowed, denied []netip.Prefix
		addr            string
		ok              bool
		says            string
	}{
		{"inside", private, nil, "10.1.2.3", true, ""},
		{"first and last address", private, nil, "172.31.255.255", true, ""},
		{"one behind the last", private, nil, "172.32.0.0", false, "allowed_networks"},
		{"public", private, nil, "203.0.113.40", false, "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7"},
		{"nothing is allowed", nil, nil, "10.1.2.3", false, "(empty)"},
		{"IPv6 inside", private, nil, "fd12::5", true, ""},
		{"IPv6 public", private, nil, "2001:db8::1", false, "outside"},
		{"denied wins", private, prefixes("10.1.0.0/16"), "10.1.2.3", false, "denied_networks has 10.1.0.0/16"},
		{"denied wins over a more precise entry", prefixes("10.1.2.3/32"), prefixes("10.0.0.0/8"), "10.1.2.3", false, "denied_networks"},

		// The special ranges stay closed for a wide entry.
		{"loopback", everything, nil, "127.0.0.1", false, "loopback"},
		{"loopback, other number", everything, nil, "127.200.0.1", false, "loopback"},
		{"loopback IPv6", everything, nil, "::1", false, "loopback"},
		{"metadata", everything, nil, "169.254.169.254", false, "metadata"},
		{"metadata of AWS over IPv6", private, nil, "fd00:ec2::254", false, "metadata"},
		{"metadata of Google over IPv6", private, nil, "fd20:ce::254", false, "metadata"},
		{"metadata of Alibaba", prefixes("100.64.0.0/10"), nil, "100.100.100.200", false, "metadata"},
		{"metadata of Azure", everything, nil, "168.63.129.16", false, "metadata"},
		{"next to the metadata of AWS", private, nil, "fd00:ec2::255", true, ""},
		{"link-local IPv6", everything, nil, "fe80::1", false, "link-local"},
		{"link-local IPv6 with a zone", everything, nil, "fe80::1%eth0", false, "link-local"},
		{"multicast", everything, nil, "224.0.0.251", false, "multicast"},
		{"multicast IPv6", everything, nil, "ff02::1", false, "multicast"},
		{"broadcast", everything, nil, "255.255.255.255", false, "broadcast"},
		{"unspecified", everything, nil, "0.0.0.0", false, "unspecified"},
		{"unspecified, other number", everything, nil, "0.1.2.3", false, "unspecified"},
		{"unspecified IPv6", everything, nil, "::", false, "unspecified"},

		// An entry inside the range opens the part that it names.
		{"loopback opened", prefixes("127.0.0.1/32"), nil, "127.0.0.1", true, ""},
		{"loopback opened for one address", prefixes("127.0.0.1/32"), nil, "127.0.0.2", false, "loopback"},
		{"loopback opened as a whole", prefixes("127.0.0.0/8"), nil, "127.0.0.2", true, ""},
		{"loopback opened and denied", prefixes("127.0.0.0/8"), prefixes("127.0.0.2/32"), "127.0.0.2", false, "denied"},
		{"a range that only overlaps", prefixes("126.0.0.0/7"), nil, "127.0.0.1", false, "loopback"},
		{"metadata of AWS opened", prefixes("fd00:ec2::254/128"), nil, "fd00:ec2::254", true, ""},

		// Other ways to write the same address.
		{"mapped", private, nil, "::ffff:10.1.2.3", true, ""},
		{"mapped loopback", everything, nil, "::ffff:127.0.0.1", false, "loopback"},
		{"mapped metadata", everything, nil, "::ffff:169.254.169.254", false, "metadata"},
		{"mapped, hexadecimal", everything, nil, "::ffff:a9fe:a9fe", false, "metadata"},
		{"mapped public", private, nil, "::ffff:203.0.113.40", false, "outside"},
		{"mapped and denied", everything, prefixes("10.0.0.0/8"), "::ffff:10.1.2.3", false, "denied"},
		{"NAT64 to loopback", everything, nil, "64:ff9b::7f00:1", false, "leads to 127.0.0.1"},
		{"NAT64 to metadata", everything, nil, "64:ff9b::a9fe:a9fe", false, "leads to 169.254.169.254"},
		{"NAT64 with a local prefix", everything, nil, "64:ff9b:1::a9fe:a9fe", false, "leads to 169.254.169.254"},
		{"NAT64 to an allowed one", append(prefixes("64:ff9b::/96"), private...), nil, "64:ff9b::a01:203", true, ""},
		{"NAT64 that is not allowed itself", private, nil, "64:ff9b::a01:203", false, "outside"},
		{"NAT64 to a denied one", everything, prefixes("10.0.0.0/8"), "64:ff9b::a01:203", false, "denied"},
		{"6to4 to loopback", everything, nil, "2002:7f00:1::1", false, "leads to 127.0.0.1"},
		{"6to4 to metadata", everything, nil, "2002:a9fe:a9fe::1", false, "leads to 169.254.169.254"},
		{"IPv4-compatible loopback", everything, nil, "::7f00:1", false, "leads to 127.0.0.1"},
		{"IPv4-translated metadata", everything, nil, "::ffff:0:a9fe:a9fe", false, "leads to 169.254.169.254"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := NetworkPolicy{Allowed: tc.allowed, Denied: tc.denied}.Check(netip.MustParseAddr(tc.addr))
			if tc.ok {
				if err != nil {
					t.Fatalf("%s is refused: %v", tc.addr, err)
				}
				return
			}
			if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%s: got %v, want a refusal that says %q", tc.addr, err, tc.says)
			}
		})
	}
	if err := (NetworkPolicy{Allowed: everything}).Check(netip.Addr{}); !errors.Is(err, ErrForbidden) {
		t.Errorf("the zero address: %v", err)
	}
	notices := NetworkPolicy{Allowed: prefixes("10.0.0.0/8"), Setting: "network.notification_networks"}
	if err := notices.Check(netip.MustParseAddr("11.0.0.1")); err == nil || !strings.Contains(err.Error(), "network.notification_networks (10.0.0.0/8)") || !strings.Contains(err.Error(), "start-console.sh --mail-networks") {
		t.Errorf("the message names another setting: %v", err)
	}
}

// fakeNet answers lookups from a list, one after the other, and records what
// is dialled.
type fakeNet struct {
	answers [][]string
	lookups int
	dialled []string
	broken  map[string]bool
}

func (f *fakeNet) dialer(p NetworkPolicy) *CheckedDialer {
	d := NewDialer(p)
	d.lookup = func(context.Context, string) ([]netip.Addr, error) {
		n := min(f.lookups, len(f.answers)-1)
		f.lookups++
		if n < 0 {
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}
		var out []netip.Addr
		for _, a := range f.answers[n] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	d.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		f.dialled = append(f.dialled, address)
		if f.broken[address] {
			return nil, errors.New("connection refused")
		}
		c, other := net.Pipe()
		other.Close()
		return c, nil
	}
	return d
}

func TestDialer(t *testing.T) {
	policy := NetworkPolicy{Allowed: private}
	for _, tc := range []struct {
		name    string
		answers [][]string
		broken  map[string]bool
		network string
		address string
		dialled string
		code    Code
	}{
		{name: "a number", address: "10.0.0.5:22", dialled: "10.0.0.5:22"},
		{name: "a refused number", address: "203.0.113.4:22", code: CodeForbidden},
		{name: "a mapped number", address: "[::ffff:10.0.0.5]:22", dialled: "10.0.0.5:22"},
		{name: "a mapped loopback", address: "[::ffff:127.0.0.1]:22", code: CodeForbidden},
		{name: "a name", answers: [][]string{{"10.0.0.5"}}, address: "web-01:22", dialled: "10.0.0.5:22"},
		{name: "a name that leads to the metadata service", answers: [][]string{{"169.254.169.254"}}, address: "web-01:80", code: CodeForbidden},
		// The name leads elsewhere when it is asked for a second time.
		{name: "a name that changes", answers: [][]string{{"10.0.0.5"}, {"169.254.169.254"}}, address: "web-01:80", dialled: "10.0.0.5:80"},
		{name: "a refused address before an allowed one", answers: [][]string{{"127.0.0.1", "10.0.0.5"}}, address: "web-01:80", dialled: "10.0.0.5:80"},
		{name: "a mapped answer", answers: [][]string{{"::ffff:169.254.169.254", "::ffff:10.0.0.6"}}, address: "web-01:80", dialled: "10.0.0.6:80"},
		{name: "the second address answers", answers: [][]string{{"10.0.0.5", "10.0.0.6"}}, broken: map[string]bool{"10.0.0.5:22": true}, address: "web-01:22", dialled: "10.0.0.5:22 10.0.0.6:22"},
		{name: "no name", address: "nowhere:22", code: CodeUnavailable},
		{name: "IPv4 is asked for", answers: [][]string{{"fd00::5", "10.0.0.5"}}, network: "tcp4", address: "web-01:22", dialled: "10.0.0.5:22"},
		{name: "IPv6 is asked for", answers: [][]string{{"10.0.0.5", "fd00::5"}}, network: "tcp6", address: "web-01:22", dialled: "[fd00::5]:22"},
		{name: "UDP, for a question to a name server", network: "udp", address: "10.0.0.5:53", dialled: "10.0.0.5:53"},
		{name: "UDP to an address that is not allowed", network: "udp", address: "192.0.2.1:53", code: CodeForbidden},
		{name: "a socket file", network: "unix", address: "/var/run/docker.sock", code: CodeForbidden},
		{name: "no port", address: "10.0.0.5", code: CodeInvalid},
		{name: "port 0", address: "10.0.0.5:0", code: CodeInvalid},
		{name: "a named port", address: "10.0.0.5:ssh", code: CodeInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeNet{answers: tc.answers, broken: tc.broken}
			if tc.network == "" {
				tc.network = "tcp"
			}
			conn, err := f.dialer(policy).DialContext(context.Background(), tc.network, tc.address)
			if tc.code != "" {
				if err == nil || AsError(err).Code != tc.code || len(f.dialled) > 0 {
					t.Fatalf("got %v and dialled %v, want an error %s before any connection", err, f.dialled, tc.code)
				}
				return
			}
			if err != nil || conn == nil {
				t.Fatal(err)
			}
			if got := strings.Join(f.dialled, " "); got != tc.dialled {
				t.Errorf("dialled %q, want %q", got, tc.dialled)
			}
			if f.lookups > 1 {
				t.Errorf("the name was looked up %d times", f.lookups)
			}
		})
	}
}

// TestDialerChecksTheSocket: when everything before it fails, the last check
// is on the number that the system connects to.
func TestDialerChecksTheSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := NewDialer(NetworkPolicy{Allowed: prefixes("127.0.0.1/32")})
	conn, err := open.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	closed := NewDialer(NetworkPolicy{Allowed: private})
	if conn, err := closed.dial(context.Background(), "tcp", ln.Addr().String()); err == nil {
		conn.Close()
		t.Error("the socket connected to a refused address")
	} else if !errors.Is(err, ErrForbidden) {
		t.Errorf("got %v", err)
	}
}

// TestDialerSharesTheTime: a first address that does not answer must leave
// time for the second one.
func TestDialerSharesTheTime(t *testing.T) {
	f := &fakeNet{answers: [][]string{{"10.0.0.5", "10.0.0.6"}}}
	d := f.dialer(NetworkPolicy{Allowed: private})
	d.dial = func(ctx context.Context, _, address string) (net.Conn, error) {
		if address == "10.0.0.5:22" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c, other := net.Pipe()
		other.Close()
		return c, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", "web-01:22"); err != nil {
		t.Errorf("the second address was not reached: %v", err)
	}
}
