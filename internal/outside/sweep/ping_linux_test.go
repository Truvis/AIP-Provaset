package sweep

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

// A device that got a ping knows the data in it. With the same data for all, it
// could answer in the name of every other address.
func TestThePingOfEachAddressIsItsOwn(t *testing.T) {
	p, q := &pingSocket{secret: [32]byte{1}}, &pingSocket{secret: [32]byte{2}}
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	if p.word(a) != p.word(a) || p.word(a) == p.word(b) || p.word(a) == q.word(a) {
		t.Error("the data of a ping do not tell addresses or runs apart")
	}
}

func TestAPingComesBack(t *testing.T) {
	p, err := OpenPing()
	if errors.Is(err, os.ErrPermission) {
		t.Skip("this machine does not allow pings")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	a := netip.MustParseAddr("127.0.0.1")
	if err := p.Send(a); err != nil {
		t.Fatal(err)
	}
	select {
	case from := <-p.Replies():
		if from != a {
			t.Errorf("an answer of %s", from)
		}
	case <-time.After(5 * time.Second):
		t.Error("no answer")
	}
}
