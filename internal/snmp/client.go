// Package snmp asks a device a few questions over SNMPv3, with a checksum and with
// encryption (docs/PLATFORMS.md stage 14).
//
// It is an own small client and not a library, so that three promises can be checked by
// reading it:
//
//   - It can only read. GetRequest and GetBulkRequest are the only two messages that it can
//     write. There is no code for a SetRequest.
//   - It speaks no version 1 and no version 2c, and there is no user without a checksum or
//     without encryption. The words of the older versions, "public" and the like, do not
//     exist here.
//   - No secret is used before the engine id of the device was compared with the one that a
//     person approved, and none ever stands in an error.
//
// What a device sends is hostile: each answer has a limit in size, all answers together
// have one, a table that has no end is left, and the time runs out for a device that
// answers slowly.
package snmp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"
)

// Limits.
const (
	answerTime  = 5 * time.Second // for one answer
	tries       = 3               // of a question that is no login, when a packet was lost
	maxPacket   = 65507           // the longest UDP packet
	maxVars     = 256             // objects in one answer
	maxStray    = 64              // packets that do not belong to the question
	maxRequests = 150             // questions to one device
	maxTotal    = 4 << 20         // bytes from one device
	bulk        = 10              // rows of a table in one question. Small devices bear that
	window      = 150             // seconds, RFC 3414 section 2.2.3
)

// Errors. None has a text of the device in it.
var (
	// ErrSilent: nothing came back, or nothing that is SNMPv3.
	ErrSilent = errors.New("the device does not answer over SNMPv3")
	// ErrEngine: the device shows no usable engine id.
	ErrEngine = errors.New("the device shows no usable engine id")
	// ErrRefused: the device did not accept the user or one of the two secrets.
	ErrRefused = errors.New("the device refused the SNMPv3 user")
	// ErrLimit: the device says more than anybody needs.
	ErrLimit = errors.New("the device sends more than the limit allows")
)

// User is one SNMPv3 user. Both secrets are needed, at least 8 characters each.
type User struct {
	Name                      string
	Auth, Privacy             string // see AuthNames and PrivacyNames, "" is the default
	AuthSecret, PrivacySecret []byte
}

// Client is the conversation with one device over one socket.
type Client struct {
	conn     net.Conn
	engine   []byte
	boots    uint32
	time     uint32 // of the device, when it was seen
	seen     time.Time
	user     string
	keys     *keys
	salt     uint64
	proven   bool // the device has answered with a right checksum
	requests int
	total    int
	buffer   []byte
}

// Discover asks a device for its engine id (RFC 3414 section 4). The question holds no
// user and no secret, and everybody may ask it.
func Discover(ctx context.Context, conn net.Conn) (*Client, error) {
	c := &Client{conn: conn, buffer: make([]byte, maxPacket)}
	id := random31()
	var err error
	for range tries {
		var got *message
		if got, err = c.exchange(ctx, c.plain(id), id, answerTime/2); err != nil {
			if errors.Is(err, ErrSilent) && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		if got.pdu != pduReport || len(got.engine) < 5 || len(got.engine) > 32 {
			return nil, ErrEngine
		}
		c.engine, c.boots, c.time, c.seen = got.engine, got.boots, got.time, time.Now()
		return c, nil
	}
	return nil, err
}

// Engine is the engine id that the device showed.
func (c *Client) Engine() []byte { return slices.Clone(c.engine) }

// EngineText writes an engine id as a person compares it.
func EngineText(id []byte) string { return hex.EncodeToString(id) }

// Login takes a user for the questions that follow. The caller has compared the engine id
// first. Nothing is sent here: the first question shows whether the device accepts it.
func (c *Client) Login(u User) error {
	if u.Name == "" || len(u.Name) > 32 {
		return errors.New("the name of an SNMPv3 user has 1 to 32 characters") // RFC 3414 section 5, usmUserName
	}
	k, err := newKeys(u.Auth, u.Privacy, u.AuthSecret, u.PrivacySecret, c.engine)
	if err != nil {
		return err
	}
	var salt [8]byte
	rand.Read(salt[:])
	c.keys, c.user, c.salt = k, u.Name, binary.BigEndian.Uint64(salt[:])
	return nil
}

// Get asks for objects by their name. The answer has one Var for each, in the same order.
// One that the device does not have, or does not show to this user, is Missing.
func (c *Client) Get(ctx context.Context, names ...OID) ([]Var, error) {
	got, err := c.request(ctx, pduGet, 0, 0, names)
	if err != nil {
		return nil, err
	}
	if len(got) != len(names) {
		return nil, errForm
	}
	for i := range got {
		if !slices.Equal(got[i].Name, names[i]) {
			return nil, errForm
		}
	}
	return got, nil
}

// Walk reads the objects below root in their order, at most most of them. each returns
// false to stop. A table that goes on past the limit gives ErrLimit, and one that goes
// back or in a circle is no table.
func (c *Client) Walk(ctx context.Context, root OID, most int, each func(Var) bool) error {
	at := root
	for n := 0; ; {
		got, err := c.request(ctx, pduGetBulk, 0, bulk, []OID{at})
		if err != nil {
			return err
		}
		if len(got) == 0 {
			return errForm
		}
		for _, v := range got {
			if v.ended || !v.Name.Under(root) {
				return nil
			}
			if slices.Compare(v.Name, at) <= 0 {
				return errors.New("the device sends a table that goes in a circle")
			}
			if n++; n > most {
				return fmt.Errorf("%w: a table has more than %d entries", ErrLimit, most)
			}
			if at = v.Name; !each(v) {
				return nil
			}
		}
	}
}

// request sends one question with the login and returns the objects of the answer.
//
// The device's clock belongs to the login: a device whose clock differs from what it said
// first answers with a report that has a right checksum, and the question is sent once
// more with the right time. That is no second attempt, because the login was accepted.
func (c *Client) request(ctx context.Context, pdu byte, nonRepeaters, repetitions int, names []OID) ([]Var, error) {
	if c.keys == nil {
		return nil, errors.New("no user is set")
	}
	for resynced := false; ; resynced = true {
		got, err := c.ask(ctx, pdu, nonRepeaters, repetitions, names)
		if err != nil {
			return nil, err
		}
		switch {
		case got.pdu == pduAnswer && got.secure && got.status == 0:
			c.proven = true
			return got.vars, nil
		case got.pdu == pduAnswer && got.secure:
			return nil, fmt.Errorf("the device answers the question with the error %s", statusName(got.status))
		case got.pdu != pduReport:
			return nil, errForm
		}
		switch reason := reportReason(got.vars); {
		case reason == notInTime && got.checked && !resynced:
			c.boots, c.time, c.seen = got.boots, got.time, time.Now()
		case reason == notInTime:
			return nil, errors.New("the device does not accept its own time, so no question can be asked")
		case reason == "":
			return nil, errForm
		default:
			return nil, fmt.Errorf("%w: %s", ErrRefused, reason)
		}
	}
}

// ask sends one message, and again when a packet was lost. Until the device has accepted
// the login once, it is sent a single time: one attempt per scan.
func (c *Client) ask(ctx context.Context, pdu byte, nonRepeaters, repetitions int, names []OID) (got *message, err error) {
	attempts := 1
	wait := 2 * answerTime
	if c.proven {
		attempts, wait = tries, answerTime
	}
	for range attempts {
		id := random31()
		var packet []byte
		if packet, err = c.secured(id, pdu, nonRepeaters, repetitions, names); err != nil {
			return nil, err
		}
		if got, err = c.exchange(ctx, packet, id, wait); err == nil || !errors.Is(err, ErrSilent) || ctx.Err() != nil {
			return got, err
		}
	}
	return nil, err
}

// exchange sends a packet and waits for the one that belongs to it. Everything else that
// arrives is left alone, up to a number: somebody could send without an end.
func (c *Client) exchange(ctx context.Context, packet []byte, id int64, wait time.Duration) (*message, error) {
	if c.requests++; c.requests > maxRequests {
		return nil, fmt.Errorf("%w: more than %d questions would be needed", ErrLimit, maxRequests)
	}
	end := time.Now().Add(wait)
	if t, ok := ctx.Deadline(); ok && t.Before(end) {
		end = t
	}
	if err := c.conn.SetDeadline(end); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.conn.Write(packet); err != nil {
		return nil, c.broken(ctx, err)
	}
	for range maxStray {
		n, err := c.conn.Read(c.buffer)
		if err != nil {
			return nil, c.broken(ctx, err)
		}
		if c.total += n; c.total > maxTotal {
			return nil, fmt.Errorf("%w: %d bytes", ErrLimit, maxTotal)
		}
		if got := c.read(bytes.Clone(c.buffer[:n]), id); got != nil {
			return got, nil
		}
	}
	return nil, fmt.Errorf("%w: %d packets that belong to no question", ErrLimit, maxStray)
}

func (c *Client) broken(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("%w: no answer in time", ErrSilent)
	}
	return fmt.Errorf("%w: %w", ErrSilent, err) // "connection refused" of the system
}

// --- messages ----------------------------------------------------------------------------

const (
	flagAuth       = 1
	flagPrivacy    = 2
	flagReportable = 4
	version3       = 3
	usm            = 3 // msgSecurityModel, RFC 3411 section 5
)

func header(id int64, flags byte) []byte {
	return sequence(tagSequence, appendInt(nil, id), appendInt(nil, maxPacket), appendTLV(nil, tagString, []byte{flags}), appendInt(nil, usm))
}

func pduBytes(tag byte, id int64, second, third int, names []OID) []byte {
	var list []byte
	for _, name := range names {
		list = append(list, sequence(tagSequence, appendOID(nil, name), appendTLV(nil, tagNull, nil))...)
	}
	return sequence(tag, appendInt(nil, id), appendInt(nil, int64(second)), appendInt(nil, int64(third)), appendTLV(nil, tagSequence, list))
}

// plain is the question for the engine id: no user, no engine, no object.
func (c *Client) plain(id int64) []byte {
	params := sequence(tagSequence, appendTLV(nil, tagString, nil), appendInt(nil, 0), appendInt(nil, 0), appendTLV(nil, tagString, nil), appendTLV(nil, tagString, nil), appendTLV(nil, tagString, nil))
	scoped := sequence(tagSequence, appendTLV(nil, tagString, nil), appendTLV(nil, tagString, nil), pduBytes(pduGet, id, 0, 0, nil))
	return sequence(tagSequence, appendInt(nil, version3), header(id, flagReportable), appendTLV(nil, tagString, params), scoped)
}

// clock is the time of the device now.
func (c *Client) clock() uint32 { return c.time + uint32(time.Since(c.seen)/time.Second) }

// secured is a question with a checksum and with encryption.
func (c *Client) secured(id int64, pdu byte, nonRepeaters, repetitions int, names []OID) ([]byte, error) {
	if pdu != pduGet && pdu != pduGetBulk {
		return nil, errors.New("this client only reads")
	}
	c.salt++
	salt := binary.BigEndian.AppendUint64(nil, c.salt)
	now := c.clock()
	scoped := sequence(tagSequence, appendTLV(nil, tagString, c.engine), appendTLV(nil, tagString, nil), pduBytes(pdu, id, nonRepeaters, repetitions, names))
	data := appendTLV(nil, tagString, c.keys.cfb(iv(c.boots, now, salt), scoped, false))
	privacy := appendTLV(nil, tagString, salt)
	params := sequence(tagSequence, appendTLV(nil, tagString, c.engine), appendInt(nil, int64(c.boots)), appendInt(nil, int64(now)),
		appendTLV(nil, tagString, []byte(c.user)), appendTLV(nil, tagString, make([]byte, c.keys.auth.size)), privacy)
	packet := sequence(tagSequence, appendInt(nil, version3), header(id, flagAuth|flagPrivacy|flagReportable), appendTLV(nil, tagString, params), data)
	if len(packet) > 1400 {
		return nil, errors.New("the question is too long for one packet")
	}
	at := len(packet) - len(data) - len(privacy) - c.keys.auth.size
	copy(packet[at:], c.keys.sum(packet))
	return packet, nil
}

// message is what was read from one packet.
type message struct {
	engine      []byte
	boots, time uint32
	checked     bool // the checksum is right
	secure      bool // it was encrypted as well
	pdu         byte
	status      int64
	vars        []Var
}

// read takes a packet apart. It returns nil for one that does not belong to the question:
// another number, another engine, another user, a wrong checksum, a time that is over.
// Such a packet can come from anybody, so it is no answer and no error.
func (c *Client) read(packet []byte, id int64) *message {
	whole := newReader(packet)
	m := whole.want(tagSequence)
	if m.integer() != version3 || m.bad || !whole.empty() {
		return nil
	}
	h := m.want(tagSequence)
	msgID := h.integer()
	h.integer() // the longest message that the device takes
	flags := h.want(tagString).bytes()
	model := h.integer()
	if h.bad || !h.empty() || len(flags) != 1 || model != usm || msgID != id {
		return nil
	}
	params := m.want(tagString)
	p := params.want(tagSequence)
	got := &message{engine: slices.Clone(p.want(tagString).bytes())}
	boots, now := p.integer(), p.integer()
	user := p.want(tagString).bytes()
	sum := p.want(tagString)
	salt := p.want(tagString).bytes()
	if p.bad || !p.empty() || !params.empty() || boots < 0 || boots > 1<<31-1 || now < 0 || now > 1<<31-1 {
		return nil
	}
	got.boots, got.time = uint32(boots), uint32(now)
	if flags[0]&flagAuth != 0 {
		if c.keys == nil || !bytes.Equal(got.engine, c.engine) || string(user) != c.user || sum.end-sum.at != c.keys.auth.size {
			return nil
		}
		have := slices.Clone(sum.bytes())
		clear(packet[sum.at:sum.end])
		if !hmac.Equal(have, c.keys.sum(packet)) {
			return nil
		}
		got.checked = true
	}
	var scoped *reader
	if flags[0]&flagPrivacy != 0 {
		data := m.want(tagString)
		if !got.checked || m.bad || len(salt) != 8 || len(data.bytes()) == 0 {
			return nil
		}
		text := newReader(c.keys.cfb(iv(got.boots, got.time, salt), data.bytes(), true))
		// Behind the encrypted text there may be filling (RFC 3414 section 8.1.1.2).
		scoped, got.secure = text.want(tagSequence), true
	} else {
		scoped = m.want(tagSequence)
	}
	if !m.empty() {
		return nil
	}
	contextEngine := scoped.want(tagString).bytes()
	scoped.want(tagString) // contextName
	tag, pdu := scoped.next()
	got.pdu = tag
	pdu.integer() // the number of the question inside. msgID was compared, and a report may have 0 here
	got.status = pdu.integer()
	pdu.integer()
	vars, err := variables(pdu)
	if err != nil || scoped.bad || pdu.bad || !pdu.empty() {
		return nil
	}
	got.vars = vars
	switch {
	case tag == pduAnswer:
		// An answer without a checksum or without encryption is one that somebody else made.
		if !got.secure || !bytes.Equal(contextEngine, c.engine) || c.old(got) {
			return nil
		}
	case tag != pduReport:
		return nil
	}
	return got
}

// old reports whether an answer is outside of the time window (RFC 3414 section 3.2,
// step 7b): somebody could send a message again that he saw earlier.
func (c *Client) old(m *message) bool {
	return m.boots < c.boots || m.boots == c.boots && int64(m.time) < int64(c.clock())-window
}

// --- reports and errors --------------------------------------------------------------------

const notInTime = "the time of the message is not right"

// usmStats of RFC 3414 section 5: the counters that a report names as its reason.
var usmStats = MustOID("1.3.6.1.6.3.15.1.1")

func reportReason(vars []Var) string {
	if len(vars) != 1 || !vars[0].Name.Under(usmStats) || len(vars[0].Name) < len(usmStats)+1 {
		return ""
	}
	switch vars[0].Name[len(usmStats)] {
	case 1:
		return "it does not offer this checksum together with this encryption for the user"
	case 2:
		return notInTime
	case 3:
		return "it does not know the user"
	case 4:
		return "it has another engine id now"
	case 5:
		return "the first secret or its kind of checksum is not right"
	case 6:
		return "the second secret or its kind of encryption is not right"
	}
	return ""
}

func statusName(n int64) string {
	// RFC 3416 section 3, error-status. Those about writing cannot happen.
	names := map[int64]string{1: "tooBig", 2: "noSuchName", 3: "badValue", 5: "genErr", 6: "noAccess", 13: "resourceUnavailable", 16: "authorizationError"}
	if name, ok := names[n]; ok {
		return name
	}
	return fmt.Sprintf("number %d", n)
}

func random31() int64 {
	var b [4]byte
	rand.Read(b[:])
	return int64(binary.BigEndian.Uint32(b[:]) & (1<<31 - 1))
}
