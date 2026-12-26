package safetest

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// The two questions to MongoDB are commands without a login, in the message format
// that every driver uses (OP_MSG). They are written out once and never change.

// legacyHello is the first command of every driver: isMaster with helloOk, which all
// versions understand. The names of the ways to compress are an offer. The server
// answers with those that it has switched on too.
var legacyHello = opMsg(1, document(
	number("isMaster", 1), yes("helloOk"), texts("compression", "snappy", "zstd", "zlib"), word("$db", "admin")))

// buildInfo is what the shell asks after it has connected.
var buildInfo = opMsg(2, document(number("buildInfo", 1), word("$db", "admin")))

func askMongoHello(w *wire) (Answer, error) {
	reply, err := mongo(w, legacyHello)
	if err != nil {
		return nil, noAnswer(err)
	}
	if reply["ok"] != 1.0 {
		return Answer{}, nil // it answered, and says nothing that can be used
	}
	list := []string{}
	if names, ok := reply["compression"].([]string); ok {
		for _, name := range names {
			list = append(list, clean(name, maxName))
		}
	}
	return Answer{"compression": {List: list}}, nil
}

func askMongoVersion(w *wire) (Answer, error) {
	reply, err := mongo(w, buildInfo)
	if err != nil {
		return nil, noAnswer(err)
	}
	out := Answer{}
	if version, ok := reply["version"].(string); ok && reply["ok"] == 1.0 {
		out.version(version)
	}
	return out, nil
}

// mongo sends one message and reads the first level of its answer.
func mongo(w *wire, message []byte) (map[string]any, error) {
	if _, err := w.Write(message); err != nil {
		return nil, err
	}
	head := make([]byte, 21) // length, two ids, code, flags, kind of the section
	if _, err := io.ReadFull(w, head); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(head)
	if binary.LittleEndian.Uint32(head[12:]) != 2013 || head[20] != 0 || length < 26 || length > 48<<10 {
		return nil, fmt.Errorf("this is no answer of MongoDB")
	}
	body := make([]byte, length-21)
	if _, err := io.ReadFull(w, body); err != nil {
		return nil, err
	}
	return readDocument(body)
}

// --- the few parts of BSON that are needed -------------------------------------------

func opMsg(id uint32, doc []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uint32(16+4+1+len(doc)))
	out = binary.LittleEndian.AppendUint32(out, id)
	out = binary.LittleEndian.AppendUint32(out, 0)
	out = binary.LittleEndian.AppendUint32(out, 2013) // OP_MSG
	out = append(out, 0, 0, 0, 0, 0)                  // no flags, one document
	return append(out, doc...)
}

func document(fields ...[]byte) []byte {
	var body []byte
	for _, f := range fields {
		body = append(body, f...)
	}
	out := binary.LittleEndian.AppendUint32(nil, uint32(4+len(body)+1))
	return append(append(out, body...), 0)
}

func field(kind byte, name string, value []byte) []byte {
	return append(append(append([]byte{kind}, name...), 0), value...)
}

func number(name string, n int32) []byte {
	return field(0x10, name, binary.LittleEndian.AppendUint32(nil, uint32(n)))
}

func yes(name string) []byte { return field(0x08, name, []byte{1}) }

func word(name, value string) []byte {
	return field(0x02, name, append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(value)+1)), value...), 0))
}

func texts(name string, values ...string) []byte {
	var items [][]byte
	for i, v := range values {
		items = append(items, word(fmt.Sprint(i), v))
	}
	return field(0x04, name, document(items...))
}

// readDocument reads texts, numbers, switches and lists of texts of the first level.
// Everything else is stepped over. Every length is compared with what is there.
func readDocument(raw []byte) (map[string]any, error) {
	bad := fmt.Errorf("the answer of the database cannot be read")
	if len(raw) < 5 || int64(binary.LittleEndian.Uint32(raw)) != int64(len(raw)) {
		return nil, bad
	}
	out, rest := map[string]any{}, raw[4:len(raw)-1]
	for count := 0; len(rest) > 0; count++ {
		if count == 500 {
			return nil, bad
		}
		kind := rest[0]
		end := 1
		for end < len(rest) && rest[end] != 0 {
			end++
		}
		if end >= len(rest) {
			return nil, bad
		}
		name := string(rest[1:end])
		rest = rest[end+1:]
		size := -1
		switch kind {
		case 0x01, 0x09, 0x11, 0x12: // double, date, timestamp, long
			size = 8
		case 0x10: // number
			size = 4
		case 0x08: // switch
			size = 1
		case 0x07: // id
			size = 12
		case 0x13: // decimal
			size = 16
		case 0x0A, 0xFF, 0x7F: // nothing
			size = 0
		case 0x02, 0x0D, 0x0E: // text
			if len(rest) >= 4 {
				size = 4 + int(min(binary.LittleEndian.Uint32(rest), 1<<20))
			}
		case 0x03, 0x04: // document, list
			if len(rest) >= 4 {
				size = int(min(binary.LittleEndian.Uint32(rest), 1<<20))
			}
		case 0x05: // bytes
			if len(rest) >= 4 {
				size = 5 + int(min(binary.LittleEndian.Uint32(rest), 1<<20))
			}
		}
		if size < 0 || size > len(rest) || (kind == 0x02 && size < 5) || (kind == 0x04 && size < 5) {
			return nil, bad
		}
		value := rest[:size]
		rest = rest[size:]
		switch kind {
		case 0x01:
			out[name] = math.Float64frombits(binary.LittleEndian.Uint64(value))
		case 0x10:
			out[name] = float64(int32(binary.LittleEndian.Uint32(value)))
		case 0x08:
			out[name] = value[0] == 1
		case 0x02:
			out[name] = string(value[4 : len(value)-1])
		case 0x04:
			inner, err := readList(value)
			if err != nil {
				return nil, err
			}
			out[name] = inner
		}
	}
	return out, nil
}

func readList(raw []byte) ([]string, error) {
	bad := fmt.Errorf("a list in the answer of the database cannot be read")
	if int64(binary.LittleEndian.Uint32(raw)) != int64(len(raw)) {
		return nil, bad
	}
	out, rest := []string{}, raw[4:len(raw)-1]
	for len(rest) > 0 && len(out) < maxListed {
		kind, end := rest[0], 1
		for end < len(rest) && rest[end] != 0 {
			end++
		}
		if kind != 0x02 {
			return out, nil // a list of something else
		}
		if len(rest)-end-1 < 5 {
			return nil, bad
		}
		rest = rest[end+1:]
		size := int64(binary.LittleEndian.Uint32(rest))
		if size < 1 || 4+size > int64(len(rest)) {
			return nil, bad
		}
		out = append(out, string(rest[4:4+size-1]))
		rest = rest[4+size:]
	}
	return out, nil
}
