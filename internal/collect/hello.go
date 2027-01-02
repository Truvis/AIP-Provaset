package collect

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
)

// What a real test about an SSH server needs to know is in the beginning of every login: the
// first line of the server, and the list of the methods that it offers, which is its first
// packet and not encrypted (RFC 4253 sections 4.2 and 7.1). So the scan keeps the two from
// its own login, and nobody has to connect a second time.

// maxHello is the longest first packet that is kept. The RFC asks every side to take 35,000
// bytes.
const maxHello = 64 << 10

type helloTap struct {
	line string
	buf  []byte
	on   bool
	kept atomic.Pointer[serverHello]
}

type serverHello struct {
	line   string
	packet []byte
}

func (h *helloTap) begin(line string, rest []byte) {
	h.line, h.on = line, true
	h.more(rest)
}

// more takes what arrives until the packet is whole.
func (h *helloTap) more(p []byte) {
	if !h.on {
		return
	}
	h.buf = append(h.buf, p...)
	if len(h.buf) < 4 {
		return
	}
	switch n := int64(binary.BigEndian.Uint32(h.buf)) + 4; {
	case n > maxHello:
		h.on, h.buf = false, nil
	case int64(len(h.buf)) >= n:
		h.kept.Store(&serverHello{h.line, h.buf[:n:n]})
		h.on, h.buf = false, nil
	}
}

// Login is what a transport knows about the way to its machine.
type Login interface {
	// ServerHello returns the first line of the server and its first packet, as they came.
	// The packet is nil when it was not understood.
	ServerHello() (line string, packet []byte)
	// Address is where the scan has connected to.
	Address() netip.Addr
	// SameAddress reports whether the machine itself names the address and the port that the
	// scan has connected to. Where it does not, somebody translates addresses on the way, and
	// another port of this address can belong to another machine.
	// An error says that it could not be asked, which is no other address.
	SameAddress(ctx context.Context) (address netip.Addr, same bool, err error)
}

func (s *sshTransport) ServerHello() (string, []byte) {
	if h := s.hello.kept.Load(); h != nil {
		return h.line, h.packet
	}
	return "", nil
}

func (s *sshTransport) Address() netip.Addr {
	to, err := netip.ParseAddrPort(s.line.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return to.Addr().Unmap()
}

// SameAddress reads SSH_CONNECTION, which sshd sets for each command: the address and port
// of the client, and those of the server.
func (s *sshTransport) SameAddress(ctx context.Context) (netip.Addr, bool, error) {
	to, err := netip.ParseAddrPort(s.line.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false, nil
	}
	res, err := s.Run(ctx, []string{"printenv", "SSH_CONNECTION"}, DefaultCommandTimeout)
	if err != nil {
		return to.Addr().Unmap(), false, err
	}
	return to.Addr().Unmap(), res.ExitCode == 0 && sameServer(string(res.Stdout), to), nil
}

func sameServer(text string, to netip.AddrPort) bool {
	f := strings.Fields(text)
	if len(f) != 4 {
		return false
	}
	address, _, _ := strings.Cut(f[2], "%") // the interface of a link-local address
	said, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	return said.Unmap() == to.Addr().WithZone("").Unmap() && f[3] == strconv.Itoa(int(to.Port()))
}

var _ Login = (*sshTransport)(nil)
