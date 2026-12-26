// Package snmptest plays a device that speaks SNMPv3, an honest one or one that lies. It is
// for tests and for the lab, and the scanner does not contain it. It shares no code with
// package snmp, so that a mistake there cannot hide behind the same mistake here. That
// both understand a real program is shown with snmpd of Net-SNMP (lab/devices).
package snmptest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"hash"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Agent is one device.
type Agent struct {
	Engine                    []byte
	User                      string
	Auth                      string // sha256, sha224, sha384, sha512 or sha1
	AuthSecret, PrivacySecret string
	// Objects are its objects by their name: string, int or OID.
	Objects map[string]any

	// How it lies.
	Endless   string                                     // every GETBULK below this name gets rows without an end
	Circle    string                                     // the same, and they go in a circle
	Delay     time.Duration                              // before each answer
	Silent    bool                                       // no answer at all after the first one
	AskTime   bool                                       // it shows no clock at first, as some old devices do
	OldTime   bool                                       // its answers are from an hour ago
	Unsealed  bool                                       // its answers have no checksum and no encryption
	OtherSum  bool                                       // its answers have a wrong checksum
	OtherID   []byte                                     // its answers name another engine
	Strays    int                                        // packets of nonsense before each answer
	Mangle    func(plain []byte) []byte                  // changes each packet before it is sent
	Status    int                                        // error-status of each answer
	Intercept func(pdu byte, names []string) (skip bool) // sees each question

	lies     sync.RWMutex
	mu       sync.Mutex
	conn     net.PacketConn
	asked    []Question
	refused  int
	boot     time.Time
	names    []asn1.ObjectIdentifier
	authKey  []byte
	privKey  []byte
	newHash  func() hash.Hash
	sumBytes int
}

// OID is a value that is the name of an object.
type OID string

// Question is what the agent was asked.
type Question struct {
	PDU   byte
	Names []string
	// Login is false for the question for the engine id.
	Login bool
}

// Start listens on an address, "127.0.0.1:0" for a free port of this machine.
func (a *Agent) Start(address string) (net.Addr, error) {
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	a.conn, a.boot = conn, time.Now().Add(-100*time.Hour)
	switch a.Auth {
	case "", "sha256":
		a.newHash, a.sumBytes = sha256.New, 24
	case "sha224":
		a.newHash, a.sumBytes = sha256.New224, 16
	case "sha384":
		a.newHash, a.sumBytes = sha512.New384, 32
	case "sha512":
		a.newHash, a.sumBytes = sha512.New, 48
	case "sha1":
		a.newHash, a.sumBytes = sha1.New, 12
	}
	if a.AuthSecret != "" {
		a.authKey, a.privKey = a.key(a.AuthSecret), a.key(a.PrivacySecret)[:16]
	}
	for name := range a.Objects {
		a.names = append(a.names, oid(name))
	}
	slices.SortFunc(a.names, func(x, y asn1.ObjectIdentifier) int { return slices.Compare(x, y) })
	go a.serve()
	return conn.LocalAddr(), nil
}

// Change lets it begin to lie, or stop, while it runs.
func (a *Agent) Change(f func(*Agent)) {
	a.lies.Lock()
	defer a.lies.Unlock()
	f(a)
}

// Close ends it.
func (a *Agent) Close() { a.conn.Close() }

// Asked returns every question that was understood, and how many logins it refused.
func (a *Agent) Asked() (questions []Question, refused int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.asked), a.refused
}

func (a *Agent) key(password string) []byte {
	h := a.newHash()
	h.Write([]byte(strings.Repeat(password, 1<<20/len(password)+1)[:1<<20]))
	ku := h.Sum(nil)
	h = a.newHash()
	h.Write(slices.Concat(ku, a.Engine, ku))
	return h.Sum(nil)
}

func oid(s string) (out asn1.ObjectIdentifier) {
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// The messages, as package encoding/asn1 reads them.
type envelope struct {
	Version  int
	Header   headerData
	Security []byte
	Data     asn1.RawValue
}
type headerData struct {
	ID, Max int
	Flags   []byte
	Model   int
}
type security struct {
	Engine      []byte
	Boots, Time int
	User        []byte
	Sum, Salt   []byte
}
type scopedPDU struct {
	Engine, Name []byte
	PDU          asn1.RawValue
}
type varbind struct {
	Name  asn1.ObjectIdentifier
	Value asn1.RawValue
}

func (a *Agent) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		a.lies.RLock()
		out := a.answer(bytes.Clone(buf[:n]))
		delay, strays := a.Delay, a.Strays
		if out != nil && a.Mangle != nil {
			out = a.Mangle(out)
		}
		a.lies.RUnlock()
		if out != nil {
			go func() {
				time.Sleep(delay)
				for range strays {
					a.conn.WriteTo([]byte("\x30\x03\x02\x01\x03 nonsense \x1b[2J"), from)
				}
				a.conn.WriteTo(out, from)
			}()
		}
	}
}

func (a *Agent) answer(packet []byte) []byte {
	var m envelope
	var s security
	if _, err := asn1.Unmarshal(packet, &m); err != nil || m.Version != 3 {
		return nil
	}
	if _, err := asn1.Unmarshal(m.Security, &s); err != nil {
		return nil
	}
	clock := int(time.Since(a.boot) / time.Second)
	if len(s.Engine) == 0 {
		a.note(Question{PDU: 0xA0})
		shown := security{Engine: a.Engine, Boots: 7, Time: clock}
		if a.AskTime {
			shown.Boots, shown.Time = 0, 0
		}
		return a.report(m.Header.ID, shown, 4, false)
	}
	if a.Silent {
		return nil
	}
	refuse := func(why int) []byte {
		a.mu.Lock()
		a.refused++
		a.mu.Unlock()
		return a.report(m.Header.ID, security{Engine: a.Engine, Boots: 7, Time: clock}, why, false)
	}
	switch {
	case !bytes.Equal(s.Engine, a.Engine):
		return refuse(4)
	case string(s.User) != a.User:
		return refuse(3)
	case len(m.Header.Flags) != 1 || m.Header.Flags[0]&3 != 3:
		return refuse(1)
	case len(s.Sum) != a.sumBytes:
		return refuse(5)
	}
	// The place of the checksum is the last one with these bytes before the data.
	zeroed := bytes.Clone(packet)
	at := bytes.LastIndex(zeroed[:len(zeroed)-len(m.Data.FullBytes)], s.Sum)
	clear(zeroed[at : at+len(s.Sum)])
	if !hmac.Equal(a.sum(zeroed), s.Sum) {
		return refuse(5)
	}
	if s.Boots != 7 || s.Time < clock-150 || s.Time > clock+150 {
		return a.report(m.Header.ID, security{Engine: a.Engine, Boots: 7, Time: clock}, 2, true)
	}
	var scoped scopedPDU
	if _, err := asn1.Unmarshal(a.crypt(s, m.Data.Bytes, true), &scoped); err != nil {
		return refuse(6)
	}
	var id, second, third int
	var list []varbind
	rest := scoped.PDU.Bytes
	for _, to := range []any{&id, &second, &third, &list} {
		var err error
		if rest, err = asn1.Unmarshal(rest, to); err != nil {
			return nil
		}
	}
	q := Question{PDU: scoped.PDU.FullBytes[0], Login: true}
	for _, v := range list {
		q.Names = append(q.Names, v.Name.String())
	}
	a.note(q)
	if a.Intercept != nil && a.Intercept(q.PDU, q.Names) {
		return nil
	}
	var out []varbind
	switch q.PDU {
	case 0xA0:
		for _, v := range list {
			out = append(out, varbind{v.Name, a.value(v.Name)})
		}
	case 0xA5:
		out = a.table(list[0].Name, third)
	default:
		return nil // it is only asked, and never told
	}
	return a.sealed(m.Header.ID, id, clock, out)
}

func (a *Agent) note(q Question) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, q)
}

func (a *Agent) value(name asn1.ObjectIdentifier) asn1.RawValue {
	v, ok := a.Objects[name.String()]
	if !ok {
		return asn1.RawValue{FullBytes: []byte{0x80, 0}} // noSuchObject
	}
	return encode(v)
}

func encode(v any) asn1.RawValue {
	var raw []byte
	switch v := v.(type) {
	case string:
		raw, _ = asn1.Marshal([]byte(v))
	case OID:
		raw, _ = asn1.Marshal(oid(string(v)))
	case int:
		raw, _ = asn1.Marshal(v)
	}
	return asn1.RawValue{FullBytes: raw}
}

func (a *Agent) table(after asn1.ObjectIdentifier, most int) (out []varbind) {
	for _, lie := range []string{a.Endless, a.Circle} {
		if lie == "" || !strings.HasPrefix(after.String()+".", lie+".") {
			continue
		}
		start := 0
		if len(after) > len(oid(lie)) && lie == a.Endless {
			start = after[len(after)-1]
		}
		for i := range most {
			out = append(out, varbind{append(oid(lie), start+i+1), encode("row")})
		}
		return out
	}
	for _, name := range a.names {
		if slices.Compare(name, after) > 0 && len(out) < most {
			out = append(out, varbind{name, a.value(name)})
		}
	}
	if len(out) < most {
		out = append(out, varbind{after, asn1.RawValue{FullBytes: []byte{0x82, 0}}}) // endOfMibView
	}
	return out
}

func pdu(tag byte, parts ...any) asn1.RawValue {
	var body []byte
	for _, p := range parts {
		raw, err := asn1.Marshal(p)
		if err != nil {
			panic(err)
		}
		body = append(body, raw...)
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: int(tag & 0x1f), IsCompound: true, Bytes: body}
}

func (a *Agent) report(id int, s security, why int, checked bool) []byte {
	list := []varbind{{append(oid("1.3.6.1.6.3.15.1.1"), why, 0), asn1.RawValue{FullBytes: []byte{0x41, 1, 9}}}}
	return a.message(id, s, pdu(0xA8, 0, 0, 0, list), checked, false)
}

func (a *Agent) sealed(id, request, clock int, list []varbind) []byte {
	s := security{Engine: a.Engine, Boots: 7, Time: clock}
	if a.OldTime {
		s.Time -= 3600
	}
	if a.OtherID != nil {
		s.Engine = a.OtherID
	}
	return a.message(id, s, pdu(0xA2, request, a.Status, 0, list), !a.Unsealed, !a.Unsealed)
}

// message builds a packet with a checksum when checked is set, and encrypted when private.
func (a *Agent) message(id int, s security, p asn1.RawValue, checked, private bool) []byte {
	raw, err := asn1.Marshal(scopedPDU{Engine: s.Engine, Name: []byte{}, PDU: p})
	if err != nil {
		panic(err)
	}
	data, flags := asn1.RawValue{FullBytes: raw}, byte(0)
	s.User, s.Sum, s.Salt = []byte{}, []byte{}, []byte{}
	if checked {
		s.User, s.Sum, flags = []byte(a.User), make([]byte, a.sumBytes), 1
	}
	if private {
		s.Salt, flags = binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano())), 3
		data.FullBytes, _ = asn1.Marshal(a.crypt(s, raw, false))
	}
	params, _ := asn1.Marshal(s)
	build := func() []byte {
		out, err := asn1.Marshal(envelope{Version: 3, Header: headerData{ID: id, Max: 65507, Flags: []byte{flags}, Model: 3}, Security: params, Data: data})
		if err != nil {
			panic(err)
		}
		return out
	}
	if checked {
		s.Sum = a.sum(build())
		if a.OtherSum && private {
			s.Sum[0] ^= 1
		}
		params, _ = asn1.Marshal(s)
	}
	return build()
}

func (a *Agent) sum(packet []byte) []byte {
	h := hmac.New(a.newHash, a.authKey)
	h.Write(packet)
	return h.Sum(nil)[:a.sumBytes]
}

func (a *Agent) crypt(s security, text []byte, decrypt bool) []byte {
	block, err := aes.NewCipher(a.privKey)
	if err != nil {
		panic(err)
	}
	start := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(s.Boots)), uint32(s.Time))
	start = append(start, s.Salt...)
	out := make([]byte, len(text))
	if len(start) != aes.BlockSize {
		return out
	}
	if decrypt {
		cipher.NewCFBDecrypter(block, start).XORKeyStream(out, text) //nolint:staticcheck // the mode of RFC 3826
	} else {
		cipher.NewCFBEncrypter(block, start).XORKeyStream(out, text) //nolint:staticcheck
	}
	return out
}
