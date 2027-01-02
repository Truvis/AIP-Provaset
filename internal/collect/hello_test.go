package collect

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestServerHello: the list of methods of the server is there after a login, with no second
// connection, also when it arrives in small pieces.
func TestServerHello(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(key.Public())
	host := newSigner(t)
	srv := &testSSHServer{hostKeys: []ssh.Signer{host}, authorized: pub}
	tr, err := Open(hookTarget, OpenOptions{SSHSigner: key, SSHHostKey: trust(host.PublicKey()), Dial: srv.dialer(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	line, packet := tr.(Login).ServerHello()
	if line == "" || len(packet) < 30 || packet[5] != 20 || !bytes.Contains(packet, []byte("curve25519-sha256")) {
		t.Errorf("line %q, packet %q", line, packet)
	}
}

func TestHelloTap(t *testing.T) {
	packet := append([]byte{0, 0, 0, 9}, "123456789"...)
	for size := 1; size <= len(packet)+3; size++ {
		var h helloTap
		h.more([]byte("before the line"))
		h.begin("SSH-2.0-x", nil)
		for all := append(bytes.Clone(packet), "the next packet"...); len(all) > 0; {
			n := min(size, len(all))
			h.more(all[:n])
			all = all[n:]
		}
		if got := h.kept.Load(); got == nil || !bytes.Equal(got.packet, packet) {
			t.Errorf("in pieces of %d: %+v", size, got)
		}
	}
	var h helloTap
	h.begin("SSH-2.0-x", []byte{0xff, 0xff, 0xff, 0xff})
	h.more(make([]byte, 1000))
	if h.kept.Load() != nil || h.buf != nil {
		t.Error("a packet of 4 GB is waited for")
	}
}

// TestSameServer: a machine behind a translated address or port is told apart, because other
// ports of that address can belong to somebody else.
func TestSameServer(t *testing.T) {
	for _, c := range []struct {
		said, to string
		same     bool
	}{
		{"10.0.0.9 51234 10.0.0.5 22\n", "10.0.0.5:22", true},
		{"10.0.0.9 51234 172.17.0.2 22\n", "10.0.0.5:22", false},
		{"10.0.0.9 51234 10.0.0.5 22\n", "10.0.0.5:2222", false},
		{"fe80::1%eth0 51234 fe80::5%eth0 22", "[fe80::5%eth0]:22", true},
		{"2001:db8::1 51234 2001:db8::5 22", "[2001:db8::5]:22", true},
		{"::ffff:10.0.0.9 51234 ::ffff:10.0.0.5 22", "10.0.0.5:22", true},
		{"", "10.0.0.5:22", false},
		{"10.0.0.9 51234 name 22", "10.0.0.5:22", false},
		{"10.0.0.9 51234 10.0.0.5 22 more", "10.0.0.5:22", false},
	} {
		if got := sameServer(c.said, netip.MustParseAddrPort(c.to)); got != c.same {
			t.Errorf("%q and %s: %v", c.said, c.to, got)
		}
	}
}
