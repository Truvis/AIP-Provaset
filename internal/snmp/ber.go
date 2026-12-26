package snmp

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// The part of BER that SNMP uses (RFC 3417 section 8): definite lengths and tags of one
// byte. Every length is checked against what is there before a byte is read.

const (
	tagInteger  = 0x02
	tagString   = 0x04
	tagNull     = 0x05
	tagOID      = 0x06
	tagSequence = 0x30
	tagAddress  = 0x40 // IpAddress, RFC 2578 section 7.1.5
	tagCounter  = 0x41
	tagGauge    = 0x42
	tagTicks    = 0x43
	tagOpaque   = 0x44
	tagCount64  = 0x46
	tagNoObject = 0x80 // RFC 3416 section 3: noSuchObject, noSuchInstance, endOfMibView
	tagNoInst   = 0x81
	tagEnd      = 0x82

	// The PDUs that this package knows. There is no other: a SetRequest has the tag 0xA3,
	// and no line of this package can write it (TestOnlyReadingPDUs).
	pduGet     = 0xA0
	pduAnswer  = 0xA2
	pduGetBulk = 0xA5
	pduReport  = 0xA8
)

var errForm = errors.New("the answer is no SNMP message")

// OID is the name of an object.
type OID []uint32

// maxArcs is the longest name (RFC 2578 section 3.5).
const maxArcs = 128

// ParseOID reads "1.3.6.1.2.1.1.1.0".
func ParseOID(s string) (OID, error) {
	var out OID
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || len(out) == maxArcs {
			return nil, fmt.Errorf("%q is no name of an object", s)
		}
		out = append(out, uint32(n))
	}
	if len(out) < 2 || out[0] > 2 || out[0] < 2 && out[1] > 39 {
		return nil, fmt.Errorf("%q is no name of an object", s)
	}
	return out, nil
}

// MustOID is ParseOID for the constants of a table.
func MustOID(s string) OID {
	o, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

func (o OID) String() string {
	var b strings.Builder
	for i, n := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(n), 10))
	}
	return b.String()
}

// Under reports whether o stands below root, or is it.
func (o OID) Under(root OID) bool { return len(o) >= len(root) && slices.Equal(o[:len(root)], root) }

// Kind says what a value is.
type Kind int

// Kinds of values. Missing is the answer that there is no such object: a fact, and not an
// error. Other is a type that nobody asks for here.
const (
	Missing Kind = iota
	Text         // OCTET STRING, any bytes
	Number
	Name // OBJECT IDENTIFIER
	Other
)

// Var is one object with its value.
type Var struct {
	Name  OID
	Kind  Kind
	Text  []byte
	Num   int64
	OID   OID
	ended bool // endOfMibView: the walk is at its end
}

// --- writing -----------------------------------------------------------------------------

func appendTLV(b []byte, tag byte, value []byte) []byte {
	b = append(b, tag)
	n := len(value)
	switch {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= math.MaxUint8:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n)) // no message of ours is longer than 64 KB
	}
	return append(b, value...)
}

func appendInt(b []byte, n int64) []byte {
	raw := []byte{byte(n)}
	for v := n >> 8; !(v == 0 && raw[0]&0x80 == 0 || v == -1 && raw[0]&0x80 != 0); v >>= 8 {
		raw = append([]byte{byte(v)}, raw...)
	}
	return appendTLV(b, tagInteger, raw)
}

func appendOID(b []byte, o OID) []byte {
	raw := appendArc(nil, uint64(o[0])*40+uint64(o[1]))
	for _, n := range o[2:] {
		raw = appendArc(raw, uint64(n))
	}
	return appendTLV(b, tagOID, raw)
}

func appendArc(b []byte, n uint64) []byte {
	var raw [10]byte
	i := len(raw) - 1
	raw[i] = byte(n & 0x7f)
	for n >>= 7; n > 0; n >>= 7 {
		i--
		raw[i] = byte(n&0x7f) | 0x80
	}
	return append(b, raw[i:]...)
}

func sequence(tag byte, parts ...[]byte) []byte { return appendTLV(nil, tag, slices.Concat(parts...)) }

// --- reading -----------------------------------------------------------------------------

// reader goes over a part of a message. at is the place in the whole message, because the
// checksum is made over the message with one field set to zero.
type reader struct {
	all     []byte
	at, end int
	bad     bool
}

func newReader(b []byte) *reader { return &reader{all: b, end: len(b)} }

func (r *reader) fail() { r.bad, r.at = true, r.end }

func (r *reader) empty() bool { return r.at >= r.end }

// next reads one value and returns its tag and a reader over its content.
func (r *reader) next() (tag byte, content *reader) {
	content = &reader{all: r.all, bad: true}
	if r.bad || r.end-r.at < 2 {
		r.fail()
		return 0, content
	}
	tag = r.all[r.at]
	n, head := int(r.all[r.at+1]), 2
	if n >= 0x80 {
		digits := n & 0x7f
		// 0x80 is a length that is not known yet, which SNMP does not allow.
		if digits == 0 || digits > 4 || r.end-r.at < 2+digits {
			r.fail()
			return 0, content
		}
		n = 0
		for _, c := range r.all[r.at+2 : r.at+2+digits] {
			n = n<<8 | int(c)
		}
		head += digits
	}
	if n < 0 || n > r.end-r.at-head {
		r.fail()
		return 0, content
	}
	content.at, content.end, content.bad = r.at+head, r.at+head+n, false
	r.at = content.end
	return tag, content
}

// want reads one value that must have a tag.
func (r *reader) want(tag byte) *reader {
	got, content := r.next()
	if got != tag {
		r.fail()
		content.fail()
	}
	return content
}

func (r *reader) bytes() []byte {
	if r.bad {
		return nil
	}
	return r.all[r.at:r.end]
}

func (r *reader) integer() int64 {
	c := r.want(tagInteger)
	n, ok := number(c.bytes())
	if !ok {
		r.fail()
	}
	return n
}

func number(raw []byte) (int64, bool) {
	if len(raw) == 0 || len(raw) > 8 {
		return 0, false
	}
	n := int64(int8(raw[0]))
	for _, c := range raw[1:] {
		n = n<<8 | int64(c)
	}
	return n, true
}

func parseOID(raw []byte) (OID, bool) {
	var out OID
	var n uint64
	inside := false
	for _, c := range raw {
		if n = n<<7 | uint64(c&0x7f); n > math.MaxUint32+80 {
			return nil, false
		}
		if inside = c&0x80 != 0; inside {
			continue
		}
		if len(out) == 0 {
			first := min(n/40, 2)
			out = append(out, uint32(first), uint32(n-first*40))
		} else if out = append(out, uint32(n)); n > math.MaxUint32 || len(out) > maxArcs {
			return nil, false
		}
		n = 0
	}
	return out, len(out) > 0 && !inside
}

// variables reads the list of objects of a PDU.
func variables(r *reader) ([]Var, error) {
	list := r.want(tagSequence)
	var out []Var
	for !list.empty() {
		one := list.want(tagSequence)
		name, ok := parseOID(one.want(tagOID).bytes())
		tag, value := one.next()
		if !ok || one.bad || !one.empty() || len(out) == maxVars {
			return nil, errForm
		}
		v := Var{Name: name}
		switch tag {
		case tagNoObject, tagNoInst, tagNull:
		case tagEnd:
			v.ended = true
		case tagString:
			v.Kind, v.Text = Text, slices.Clone(value.bytes())
		case tagInteger:
			if v.Num, ok = number(value.bytes()); !ok {
				return nil, errForm
			}
			v.Kind = Number
		case tagOID:
			if v.OID, ok = parseOID(value.bytes()); !ok {
				return nil, errForm
			}
			v.Kind = Name
		case tagAddress, tagCounter, tagGauge, tagTicks, tagOpaque, tagCount64:
			v.Kind = Other
		default:
			return nil, errForm
		}
		out = append(out, v)
	}
	if list.bad {
		return nil, errForm
	}
	return out, nil
}
