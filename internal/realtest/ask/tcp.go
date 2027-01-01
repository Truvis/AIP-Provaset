package ask

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/realtest"
)

// redisPing sends PING in the form of every client. A server that wants a login or that
// takes commands from its own machine only says so in one line.
func redisPing(c net.Conn) realtest.Answer {
	if _, err := io.WriteString(c, "*1\r\n$4\r\nPING\r\n"); err != nil {
		return failed(err)
	}
	line, err := readLine(bufio.NewReaderSize(c, 1024))
	if err != nil && line == "" {
		return failed(err)
	}
	reply := ""
	switch {
	case line == "+PONG":
		reply = "pong"
	case strings.HasPrefix(line, "-NOAUTH "), line == "-ERR operation not permitted":
		reply = "login-needed"
	case strings.HasPrefix(line, "-DENIED ") && strings.Contains(line, "protected mode"):
		reply = "protected-mode"
	default:
		return unclear("the server does not answer like Redis")
	}
	return answered(map[string][]string{"reply": {reply}})
}

// readLine reads one line without its end, at most as long as the buffer.
func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	return strings.TrimRight(string(line), "\r\n"), err
}

// smtpEhlo greets a mail server and reads what it can do. It sends no sender and no
// recipient.
func smtpEhlo(c net.Conn) realtest.Answer {
	r := bufio.NewReaderSize(c, 4096)
	if _, ok, err := smtpReply(r, "220"); !ok {
		return smtpFailed(err)
	}
	if _, err := io.WriteString(c, "EHLO provaset.invalid\r\n"); err != nil {
		return failed(err)
	}
	lines, ok, err := smtpReply(r, "250")
	if !ok {
		return smtpFailed(err)
	}
	f := map[string][]string{"extensions": {}, "auth": {"none"}}
	for _, l := range lines[1:] { // the first line is the name of the server
		words := strings.Fields(strings.ToUpper(l))
		if len(words) == 0 || !extensionRE.MatchString(words[0]) {
			continue
		}
		f["extensions"] = append(f["extensions"], words[0])
		if words[0] == "AUTH" {
			f["auth"] = slices.DeleteFunc(words[1:], func(w string) bool { return !extensionRE.MatchString(w) })
		}
	}
	if len(f["extensions"]) == 0 {
		f["extensions"] = []string{"none"}
	}
	if _, err := io.WriteString(c, "QUIT\r\n"); err == nil {
		_, _, _ = smtpReply(r, "221")
	}
	return answered(f)
}

var extensionRE = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._-]{0,40}$`)

func smtpFailed(err error) realtest.Answer {
	if err != nil {
		return failed(err)
	}
	return unclear("the server does not answer like a mail server that is ready")
}

// smtpReply reads the lines of one answer and reports whether it has the code.
func smtpReply(r *bufio.Reader, code string) (lines []string, ok bool, err error) {
	for range 100 {
		line, err := readLine(r)
		if err != nil {
			return nil, false, err
		}
		if len(line) < 3 || line[:3] != code || len(line) > 3 && line[3] != ' ' && line[3] != '-' {
			return nil, false, nil
		}
		lines = append(lines, line[min(4, len(line)):])
		if len(line) == 3 || line[3] == ' ' {
			return lines, true, nil
		}
	}
	return nil, false, nil
}

// The numbers of the wire protocol of MongoDB:
// https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/
const (
	opMsg        = 2013
	opCompressed = 2012
	zlibMongo    = 2
)

// mongoHello sends the first message of every driver, which needs no login: who are you, and
// which of these ways to pack messages do you take? packed sends the same message inside of
// one that is packed with zlib, with the length that it has.
func mongoHello(c net.Conn, packed bool) realtest.Answer {
	// {isMaster: 1, helloOk: true, compression: ["snappy", "zstd", "zlib"], $db: "admin"}.
	// Servers since 3.6 know this form, and the new word "hello" only those since 4.4.2.
	var list []byte
	for i, name := range []string{"snappy", "zstd", "zlib"} {
		list = append(list, bsonText(string(rune('0'+i)), name)...)
	}
	doc := slices.Concat([]byte("\x10isMaster\x00\x01\x00\x00\x00"), []byte("\x08helloOk\x00\x01"), []byte("\x04compression\x00"), bsonDoc(list), bsonText("$db", "admin"))
	body := slices.Concat([]byte{0, 0, 0, 0, 0}, bsonDoc(doc)) // no flags, one section of the kind 0
	op := uint32(opMsg)
	if packed {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		_, _ = w.Write(body)
		_ = w.Close()
		head := binary.LittleEndian.AppendUint32(nil, opMsg)
		head = binary.LittleEndian.AppendUint32(head, uint32(len(body))) // the true length
		body, op = slices.Concat(head, []byte{zlibMongo}, z.Bytes()), opCompressed
	}
	var id [4]byte
	_, _ = rand.Read(id[:])
	msg := binary.LittleEndian.AppendUint32(nil, uint32(16+len(body)))
	msg = append(msg, id[:]...)
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = append(binary.LittleEndian.AppendUint32(msg, op), body...)
	if _, err := c.Write(msg); err != nil {
		return failed(err)
	}

	head := make([]byte, 16)
	if _, err := io.ReadFull(c, head); err != nil {
		return failed(err)
	}
	length, code := binary.LittleEndian.Uint32(head), binary.LittleEndian.Uint32(head[12:])
	if length < 21 || length > MaxRead-16 || !bytes.Equal(head[8:12], id[:]) {
		return unclear("the server does not answer like MongoDB")
	}
	rest := make([]byte, length-16)
	if _, err := io.ReadFull(c, rest); err != nil {
		return failed(err)
	}
	came := "none"
	if code == opCompressed && len(rest) > 9 && rest[8] == zlibMongo && binary.LittleEndian.Uint32(rest) == opMsg {
		size := binary.LittleEndian.Uint32(rest[4:])
		z, err := zlib.NewReader(bytes.NewReader(rest[9:]))
		if err != nil || size > MaxRead {
			return unclear("the packed answer cannot be read")
		}
		open, err := io.ReadAll(io.LimitReader(z, int64(size)+1))
		if err != nil || len(open) != int(size) {
			return unclear("the packed answer cannot be read")
		}
		rest, code, came = open, opMsg, "zlib"
	}
	if code != opMsg || len(rest) < 5+5 || rest[4] != 0 {
		return unclear("the server does not answer like MongoDB")
	}
	names, wire, ok := readMongoHello(rest[5:])
	if !ok {
		return unclear("the answer of MongoDB has another form")
	}
	f := map[string][]string{"compressors": names, "wire_version": wire}
	if packed {
		f["packed"] = []string{came}
	}
	return answered(f)
}

func bsonText(name, value string) []byte {
	b := append([]byte{2}, name...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(value)+1))
	return append(append(b, value...), 0)
}

func bsonDoc(elements []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(elements)+5))
	return append(append(b, elements...), 0)
}

// readMongoHello takes the ways to pack and the version of the protocol out of the answer.
// ok is false when the answer is no good one, because then a missing list says nothing.
func readMongoHello(doc []byte) (names, wire []string, ok bool) {
	good := false
	names = []string{"none"}
	whole := bsonEach(doc, func(kind byte, name string, value []byte) {
		switch {
		case name == "compression" && kind == 4:
			names = nil
			bsonEach(value, func(kind byte, _ string, v []byte) {
				if kind != 2 || len(v) < 5 {
					return
				}
				if w := string(v[4 : len(v)-1]); w == "snappy" || w == "zstd" || w == "zlib" {
					names = append(names, w)
				}
			})
		case name == "maxWireVersion" && kind == 16:
			wire = []string{itoa(binary.LittleEndian.Uint32(value))}
		case name == "ok" && kind == 1:
			good = binary.LittleEndian.Uint64(value) == 0x3ff0000000000000 // 1.0
		}
	})
	return names, wire, whole && good && len(wire) == 1 && len(names) > 0
}

func itoa(n uint32) string {
	if n > 10000 {
		return "other"
	}
	var b []byte
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		if n /= 10; n == 0 {
			return string(b)
		}
	}
}

// bsonEach calls f for the elements of one document and reports whether all of it was read.
// It goes into nothing by itself and keeps inside of the bytes that it has.
func bsonEach(doc []byte, f func(kind byte, name string, value []byte)) bool {
	if len(doc) < 5 {
		return false
	}
	n := binary.LittleEndian.Uint32(doc)
	if n < 5 || int64(n) > int64(len(doc)) || doc[n-1] != 0 {
		return false
	}
	b := doc[4 : n-1]
	for len(b) > 0 {
		kind := b[0]
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return false
		}
		name := string(b[1 : 1+end])
		b = b[end+2:]
		size := int64(0)
		switch kind {
		case 1, 9, 17, 18: // number, time, time stamp, whole number of 8 bytes
			size = 8
		case 2: // text
			if len(b) < 4 {
				return false
			}
			size = 4 + int64(binary.LittleEndian.Uint32(b))
			if size < 5 {
				return false
			}
		case 3, 4: // document, list
			if len(b) < 4 {
				return false
			}
			size = int64(binary.LittleEndian.Uint32(b))
		case 5: // bytes
			if len(b) < 4 {
				return false
			}
			size = 5 + int64(binary.LittleEndian.Uint32(b))
		case 7: // id of an object
			size = 12
		case 8: // yes or no
			size = 1
		case 10: // nothing
		case 16: // whole number of 4 bytes
			size = 4
		case 19:
			size = 16
		default:
			return false
		}
		if size > int64(len(b)) {
			return false
		}
		f(kind, name, b[:size])
		b = b[size:]
	}
	return true
}
