package collect

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// ssArgv lists listening TCP and UDP sockets, numeric, without a header.
// -p adds the owning process where the account may see it. It is the only
// addition to the command named in SPEC section 4, and it is what fills
// Listener.Process.
var (
	ssArgv         = []string{"ss", "-H", "-lntup"}
	ssArgvNoHeader = []string{"ss", "-lntup"} // iproute2 before 4.12 has no -H
)

// Kernel socket tables, used when ss is not installed.
var procNetFiles = []struct {
	path  string
	proto string
	state string // the socket state that means "listening" in this table
}{
	{"/proc/net/tcp", "tcp", "0A"},
	{"/proc/net/tcp6", "tcp", "0A"},
	{"/proc/net/udp", "udp", "07"},
	{"/proc/net/udp6", "udp", "07"},
}

// maxListeners bounds the list. A target with more is reported as unknown.
const maxListeners = 20000

// collectListeners fills facts.Listeners on a live target. Offline it is
// unknown: listening sockets are runtime state.
func (c *collector) collectListeners(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactListeners); err != nil {
		return err
	}
	if !c.live {
		c.unknown(model.UnknownListeners, reasonOfflineRuntime)
		return nil
	}
	listeners, err := c.listenersFromSS(ctx)
	if err != nil {
		var procErr error
		listeners, procErr = c.listenersFromProc(ctx)
		if procErr != nil {
			c.unknown(model.UnknownListeners, "ss: "+why(err)+"; /proc/net: "+why(procErr))
			return nil
		}
	}
	if len(listeners) > maxListeners {
		c.unknown(model.UnknownListeners, fmt.Sprintf("more than %d listening sockets", maxListeners))
		return nil
	}
	c.facts.Listeners = normalizeListeners(listeners)
	return nil
}

func (c *collector) listenersFromSS(ctx context.Context) ([]model.Listener, error) {
	res, err := c.run(ctx, ssArgv...)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		res, err = c.run(ctx, ssArgvNoHeader...)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("ss exited with code %d: %s", res.ExitCode, firstLine(res.Stderr))
		}
	}
	return parseSS(res.Stdout)
}

var ssProcessRE = regexp.MustCompile(`users:\(\("([^"]{1,64})"`)

// parseSS reads "ss -lntup" output. Each line is
//
//	Netid State Recv-Q Send-Q Local-Address:Port Peer-Address:Port [Process]
//
// A header line is skipped. Any other line that does not have this shape is
// an error, because skipping it could hide a listener.
func parseSS(out []byte) ([]model.Listener, error) {
	listeners := []model.Listener{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "Netid" {
			continue
		}
		if len(fields) < 5 {
			return nil, fmt.Errorf("ss output has a line with %d fields", len(fields))
		}
		proto := fields[0]
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("ss output names the socket type %q", printable(proto, 16))
		}
		addr, port, err := splitSSAddress(fields[4])
		if err != nil {
			return nil, err
		}
		l := model.Listener{Proto: proto, Address: addr, Port: port}
		if m := ssProcessRE.FindStringSubmatch(line); m != nil {
			l.Process = printable(m[1], 64)
		}
		listeners = append(listeners, l)
	}
	return listeners, nil
}

// splitSSAddress splits the local address column: "0.0.0.0:22", "[::]:22",
// "*:9090", "127.0.0.53%lo:53", "[fe80::1]%eth0:546".
//
// The interface suffix is dropped. "*" is how ss prints a socket bound to
// every IPv4 and IPv6 address. It is reported as "::", the address such a
// socket is bound to.
func splitSSAddress(s string) (string, int, error) {
	i := strings.LastIndexByte(s, ':')
	if i <= 0 || i == len(s)-1 {
		return "", 0, fmt.Errorf("ss output has the local address %q", printable(s, 64))
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("ss output has the local port %q", printable(s[i+1:], 16))
	}
	addr := s[:i]
	if j := strings.IndexByte(addr, '%'); j >= 0 {
		addr = addr[:j]
	}
	addr = strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]")
	if addr == "*" {
		addr = "::"
	}
	if addr == "" || len(addr) > 128 || net.ParseIP(addr) == nil {
		return "", 0, fmt.Errorf("ss output has the local address %q", printable(s, 64))
	}
	return addr, port, nil
}

// listenersFromProc reads the kernel's socket tables. It is the fallback for
// targets without ss, such as small containers. It has no process names.
func (c *collector) listenersFromProc(ctx context.Context) ([]model.Listener, error) {
	listeners := []model.Listener{}
	read := 0
	for _, f := range procNetFiles {
		data, err := c.t.ReadFile(ctx, f.path, DefaultMaxOutputBytes)
		if err != nil {
			if isNotExist(err) {
				continue // IPv6 disabled, or no such protocol
			}
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		read++
		ls, err := parseProcNet(data, f.proto, f.state)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.path, err)
		}
		listeners = append(listeners, ls...)
	}
	if read == 0 {
		return nil, errors.New("no socket table is readable")
	}
	return listeners, nil
}

// parseProcNet reads /proc/net/tcp, tcp6, udp or udp6. After a header line,
// each line is
//
//	sl local_address rem_address st ...
//
// local_address is the address in hexadecimal, a colon and the port in
// hexadecimal. The address is printed as 32-bit words in the byte order of
// the machine, which is assumed to be little-endian (x86, arm64). The
// wildcard addresses read the same in either order.
func parseProcNet(data []byte, proto, listenState string) ([]model.Listener, error) {
	var out []model.Listener
	lines := strings.Split(string(data), "\n")
	for n, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || n == 0 && fields[0] == "sl" {
			continue
		}
		if len(fields) < 4 {
			return nil, errors.New("a line has fewer than 4 fields")
		}
		if fields[3] != listenState {
			continue
		}
		addrHex, portHex, ok := strings.Cut(fields[1], ":")
		port, perr := strconv.ParseUint(portHex, 16, 16)
		raw, herr := hex.DecodeString(addrHex)
		if !ok || perr != nil || herr != nil || (len(raw) != 4 && len(raw) != 16) {
			return nil, errors.New("a local address is malformed")
		}
		for i := 0; i+4 <= len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		out = append(out, model.Listener{Proto: proto, Address: net.IP(raw).String(), Port: int(port)})
	}
	return out, nil
}

// normalizeListeners sorts the list and removes exact duplicates, so the
// same target always yields the same document.
func normalizeListeners(in []model.Listener) []model.Listener {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		switch {
		case a.Proto != b.Proto:
			return a.Proto < b.Proto
		case a.Port != b.Port:
			return a.Port < b.Port
		case a.Address != b.Address:
			return a.Address < b.Address
		}
		return a.Process < b.Process
	})
	out := make([]model.Listener, 0, len(in))
	for i, l := range in {
		if i > 0 && l == in[i-1] {
			continue
		}
		out = append(out, l)
	}
	return out
}
