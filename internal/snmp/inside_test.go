package snmp

import (
	"bytes"
	"encoding/hex"
	"math"
	"slices"
	"testing"
)

// The published examples of RFC 3414 appendix A.3.2 for the localized key with SHA-1.
func TestLocalizedKey(t *testing.T) {
	kind, _ := authByName("sha1")
	engine := append(make([]byte, 11), 2)
	if got := hex.EncodeToString(localize(kind.hash, []byte("maplesyrup"), engine)); got != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Errorf("got %s", got)
	}
}

func TestNumbersAndNames(t *testing.T) {
	for _, n := range []int64{0, 1, 127, 128, 255, 256, 65507, 1<<31 - 1, -1, -128, -129, math.MaxInt64, math.MinInt64} {
		r := newReader(appendInt(nil, n))
		if got := r.integer(); got != n || r.bad || !r.empty() {
			t.Errorf("%d became %d", n, got)
		}
	}
	for _, s := range []string{"1.3.6.1.4.1.12356.101.4.1.1.0", "0.0", "2.999.4294967295", "1.39"} {
		r := newReader(appendOID(nil, MustOID(s)))
		got, ok := parseOID(r.want(tagOID).bytes())
		if !ok || got.String() != s {
			t.Errorf("%s became %s", s, got)
		}
	}
	for _, s := range []string{"", "1", "3.1", "1.40", "1.3.x", "1.3.4294967296", "1..3"} {
		if o, err := ParseOID(s); err == nil {
			t.Errorf("%q was read as %s", s, o)
		}
	}
	for _, raw := range [][]byte{{}, {0x80}, {0x2b, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, bytes.Repeat([]byte{1}, 200)} {
		if o, ok := parseOID(raw); ok {
			t.Errorf("%x was read as %s", raw, o)
		}
	}
	for _, raw := range [][]byte{{0x30}, {0x30, 0x80, 0, 0}, {0x30, 0x05, 1}, {0x30, 0x85, 1, 1, 1, 1, 1}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}} {
		if r := newReader(raw); !r.want(tagSequence).bad || !r.bad {
			t.Errorf("%x was read", raw)
		}
	}
}

// Whatever arrives, reading it ends without a panic, and nothing is an answer that has no
// right checksum.
func FuzzRead(f *testing.F) {
	k, err := newKeys("sha1", "", []byte("a secret for a test"), []byte("another secret"), []byte("engine"))
	if err != nil {
		f.Fatal(err)
	}
	c := &Client{engine: []byte("engine"), user: "u", keys: k, boots: 1}
	question, err := c.secured(77, pduGet, 0, 0, []OID{MustOID("1.3.6.1.2.1.1.1.0")})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(question)
	f.Add(c.plain(77))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, packet []byte) {
		if m := c.read(slices.Clone(packet), 77); m != nil && m.pdu != pduReport {
			t.Errorf("an answer out of %x", packet)
		}
	})
}
