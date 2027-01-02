package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// NetworkPolicy says which addresses the console may connect to (CONSOLE.md
// section 5, "Where the console may connect"). It is a pure rule: Check looks
// at one address and at nothing else. NewDialer uses it for connections.
type NetworkPolicy struct {
	// Allowed and Denied are the lists of the configuration. Denied wins.
	Allowed, Denied []netip.Prefix
	// ListsOnly are networks to which nothing is ever sent: factories,
	// buildings, hospitals (docs/PLATFORMS.md section 3.7). It wins like Denied.
	ListsOnly []netip.Prefix
	// Setting is the name of the list of allowed networks in the
	// configuration, for messages. "" means "network.allowed_networks".
	Setting string
	// FromEnv: the lists come from variables of the environment (compose.yaml),
	// so a message names those.
	FromEnv bool
}

// envNames are the variables of compose.yaml for the lists of networks.
var envNames = map[string]string{
	"network.allowed_networks":      "PROVASET_NETWORKS",
	"network.denied_networks":       "PROVASET_NETWORKS_EXCEPT",
	"network.notification_networks": "PROVASET_MAIL_NETWORKS",
	"network.discovery_networks":    "PROVASET_FIND_IN",
}

// named is how a message names a list.
func (p NetworkPolicy) named(setting string) string {
	if name := envNames[setting]; p.FromEnv && name != "" {
		return name
	}
	return setting
}

// specialRanges are never opened by a wide entry such as 0.0.0.0/0. The entry
// has to lie inside the range, so somebody has named it on purpose.
var specialRanges = []struct {
	network netip.Prefix
	what    string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "an unspecified address"},
	{netip.MustParsePrefix("127.0.0.0/8"), "the console itself (loopback)"},
	{netip.MustParsePrefix("169.254.0.0/16"), "a link-local address, where cloud metadata services live"},
	{netip.MustParsePrefix("224.0.0.0/4"), "a multicast address"},
	{netip.MustParsePrefix("255.255.255.255/32"), "the broadcast address"},
	{netip.MustParsePrefix("::/128"), "an unspecified address"},
	{netip.MustParsePrefix("::1/128"), "the console itself (loopback)"},
	{netip.MustParsePrefix("fe80::/10"), "a link-local address"},
	{netip.MustParsePrefix("ff00::/8"), "a multicast address"},
	// Metadata services of clouds that lie in private or shared address
	// space. The networks that "provaset console init" suggests contain the
	// first two of them.
	{netip.MustParsePrefix("fd00:ec2::254/128"), "a cloud metadata service"},
	{netip.MustParsePrefix("fd20:ce::254/128"), "a cloud metadata service"},
	{netip.MustParsePrefix("100.100.100.200/32"), "a cloud metadata service"},
	{netip.MustParsePrefix("168.63.129.16/32"), "a cloud metadata service"},
}

// carriers are IPv6 ranges whose addresses carry an IPv4 address that a
// gateway or the system itself may connect to. at is where its four bytes
// start.
var carriers = []struct {
	network netip.Prefix
	at      int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12},    // NAT64 (RFC 6052)
	{netip.MustParsePrefix("64:ff9b:1::/48"), 12},  // NAT64 with a local prefix (RFC 8215)
	{netip.MustParsePrefix("2002::/16"), 2},        // 6to4 (RFC 3056)
	{netip.MustParsePrefix("::ffff:0:0:0/96"), 12}, // IPv4-translated (RFC 2765)
	{netip.MustParsePrefix("::/96"), 12},           // IPv4-compatible (RFC 4291), without :: and ::1
}

// carried returns the IPv4 address inside an IPv6 address.
func carried(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() || addr.IsUnspecified() || addr.IsLoopback() {
		return netip.Addr{}, false
	}
	b := addr.As16()
	for _, c := range carriers {
		if c.network.Contains(addr) {
			return netip.AddrFrom4([4]byte(b[c.at : c.at+4])), true
		}
	}
	return netip.Addr{}, false
}

// Check returns nil when the console may connect to the address. Otherwise
// the error has the code forbidden and names the rule. An IPv4-mapped IPv6
// address counts as the IPv4 address, and the zone does not count.
func (p NetworkPolicy) Check(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return &Error{Code: CodeForbidden, Message: "This is no IP address."}
	}
	if inner, ok := carried(addr); ok {
		if err := p.check(inner); err != nil {
			e := AsError(err)
			return &Error{Code: CodeForbidden, Message: addr.String() + " leads to " + inner.String() + ". " + e.Message}
		}
	}
	return p.check(addr)
}

func (p NetworkPolicy) check(addr netip.Addr) error {
	refuse := func(why string) error {
		return &Error{Code: CodeForbidden, Message: "This console may not connect to " + addr.String() + ": " + why}
	}
	for _, d := range p.Denied {
		if d.Contains(addr) {
			return refuse(p.named("network.denied_networks") + " has " + d.String() + ".")
		}
	}
	for _, l := range p.ListsOnly {
		if l.Contains(addr) {
			return refuse("network.discovery_networks marks " + l.String() + " as \"lists only\", and nothing is ever sent there.")
		}
	}
	for _, s := range specialRanges {
		if !s.network.Contains(addr) {
			continue
		}
		opened := slices.ContainsFunc(p.Allowed, func(a netip.Prefix) bool {
			return a.Contains(addr) && a.Bits() >= s.network.Bits()
		})
		if !opened {
			return refuse("it is " + s.what + ". Only an entry of " + p.named(p.setting()) + " inside " + s.network.String() + " opens it.")
		}
		return nil
	}
	if slices.ContainsFunc(p.Allowed, func(a netip.Prefix) bool { return a.Contains(addr) }) {
		return nil
	}
	return refuse("it is outside of " + p.named(p.setting()) + " (" + p.networks() + "). Whoever runs the server can add one: " + p.remedy() + ".")
}

func (p NetworkPolicy) setting() string {
	if p.Setting == "" {
		return "network.allowed_networks"
	}
	return p.Setting
}

// remedy is the command, or the variable, that changes the list. It takes the whole list and not
// only what is new.
func (p NetworkPolicy) remedy() string {
	if p.FromEnv {
		return "the variable " + p.named(p.setting()) + " with the whole list, and then a new deploy"
	}
	option := "--networks"
	switch p.setting() {
	case "network.notification_networks":
		option = "--mail-networks"
	case "network.discovery_networks":
		option = "--find-in"
	}
	return "scripts/start-console.sh " + option + ", with the whole list"
}

// networks lists the allowed networks for a message.
func (p NetworkPolicy) networks() string {
	const most = 6
	var names []string
	for i, a := range p.Allowed {
		if i == most {
			names = append(names, strconv.Itoa(len(p.Allowed)-most)+" more")
			break
		}
		names = append(names, a.String())
	}
	if len(names) == 0 {
		return "empty"
	}
	return strings.Join(names, ", ")
}

// CheckedDialer is the Dialer of the console. It resolves a name once, drops
// every address that the policy refuses, and dials one of those that are
// left by its number. A name that changes its address between the check and
// the connection therefore changes nothing. The socket is checked once more
// right before it connects.
//
// It is also the gate for everything that contacts machines: while a Stop holds
// it opens nothing. The Dialer for mail and webhooks is another object, whose
// gate nobody closes.
type CheckedDialer struct {
	UnimplementedDialer
	policy NetworkPolicy
	gate   Gate
	// lookup and dial are replaced in tests.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewDialer makes a Dialer for a policy.
func NewDialer(policy NetworkPolicy) *CheckedDialer {
	d := &CheckedDialer{policy: policy}
	d.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	d.dial = (&net.Dialer{
		KeepAlive: 30 * time.Second,
		// The last check, on the number that the system is about to connect to.
		Control: func(_, address string, _ syscall.RawConn) error {
			to, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			return policy.Check(to.Addr())
		},
	}).DialContext
	return d
}

// Gate closes and opens this dialer.
func (d *CheckedDialer) Gate() *Gate { return &d.gate }

// Allowed checks one address without connecting.
func (d *CheckedDialer) Allowed(addr netip.Addr) error { return d.policy.Check(addr) }

// Addresses resolves a host, a name or an IP address, and returns the
// addresses that the console may connect to. When all are refused the error
// has the code forbidden and names the rule, and when the name does not
// resolve it has the code unavailable.
func (d *CheckedDialer) Addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if err := d.policy.Check(addr); err != nil {
			return nil, err
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	found, err := d.lookup(ctx, host)
	if err != nil || len(found) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &Error{Code: CodeUnavailable, Message: "The name " + Visible(host, 253) + " has no address.", Err: err}
	}
	var allowed []netip.Addr
	var refused error
	for _, addr := range found {
		addr = addr.Unmap()
		if err := d.policy.Check(addr); err != nil {
			if refused == nil {
				refused = err
			}
		} else if !slices.Contains(allowed, addr) {
			allowed = append(allowed, addr)
		}
	}
	if len(allowed) == 0 {
		return nil, &Error{Code: CodeForbidden, Message: Visible(host, 253) + " leads to an address that is not allowed. " + AsError(refused).Message}
	}
	return allowed, nil
}

// DialContext connects to "host:port". It has the form that
// http.Transport.DialContext needs. While everything is stopped it returns the
// error of the stop, also when that came after the first packet.
func (d *CheckedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, done := d.gate.Hold(ctx)
	defer done()
	if err := StoppedBy(ctx); err != nil {
		return nil, err
	}
	conn, err := d.connect(ctx, network, address)
	if stopped := StoppedBy(ctx); err != nil && stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, err
	}
	return d.gate.keep(conn)
}

func (d *CheckedDialer) connect(ctx context.Context, network, address string) (net.Conn, error) {
	// UDP is for the real tests that ask a name server. The same rules hold: the address is
	// checked before the first packet, and a stop closes the socket.
	if network != "tcp" && network != "tcp4" && network != "tcp6" && network != "udp" {
		return nil, &Error{Code: CodeForbidden, Message: "The console makes TCP and UDP connections only."}
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, Invalidf("address", "%s is no address with a port.", Visible(address, 253))
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, Invalidf("port", "The port is a number from 1 to 65535.")
	}
	addrs, err := d.Addresses(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs = slices.DeleteFunc(addrs, func(a netip.Addr) bool { return network == "tcp4" && !a.Is4() || network == "tcp6" && !a.Is6() })
	if len(addrs) == 0 {
		return nil, &Error{Code: CodeUnavailable, Message: Visible(host, 253) + " has no address of this kind."}
	}
	var problems []error
	for i, addr := range addrs {
		conn, err := d.dialOne(ctx, network, net.JoinHostPort(addr.String(), port), len(addrs)-i)
		if err == nil {
			return conn, nil
		}
		problems = append(problems, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(problems...)
}

// dialOne gives an address its share of the time that is left, so that a
// first address that does not answer leaves time for the next one.
func (d *CheckedDialer) dialOne(ctx context.Context, network, address string, left int) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok && left > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(left))
		defer cancel()
	}
	return d.dial(ctx, network, address)
}
