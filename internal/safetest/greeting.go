package safetest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// mailServers are the programs whose greeting tells their version, as their own
// servers write it.
var mailServers = []struct {
	name string
	re   *regexp.Regexp
}{
	{"exim", regexp.MustCompile(`\bESMTP Exim ([0-9][0-9A-Za-z._-]{0,30})`)},
	{"sendmail", regexp.MustCompile(`\bESMTP Sendmail ([0-9][0-9A-Za-z._-]{0,30})`)},
}

// askSMTP reads the greeting of a mail server and ends the session with QUIT. The
// name of the machine that stands in the greeting is not kept.
func askSMTP(w *wire) (Answer, error) {
	var text []string
	for {
		line, err := textLine(w, 1000)
		if err != nil {
			return nil, noAnswer(err)
		}
		if len(line) < 4 || !strings.HasPrefix(line, "220") {
			return nil, noAnswer(fmt.Errorf("the server does not greet"))
		}
		text = append(text, line[4:])
		if line[3] == ' ' {
			break
		}
		if len(text) == 20 {
			return nil, noAnswer(fmt.Errorf("the greeting does not end"))
		}
	}
	if _, err := w.Write([]byte("QUIT\r\n")); err == nil {
		_, _ = textLine(w, 1000) // 221. A client waits for it, so the server is not surprised
	}
	out := Answer{}
	for _, m := range mailServers {
		if found := m.re.FindStringSubmatch(strings.Join(text, " ")); found != nil {
			out["software"] = Value{Text: m.name}
			out.version(found[1])
			break
		}
	}
	return out, nil
}

func textLine(r io.Reader, most int) (string, error) {
	var line []byte
	one := make([]byte, 1)
	for len(line) < most {
		if _, err := io.ReadFull(r, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, one[0])
	}
	return "", fmt.Errorf("a line of more than %d characters", most)
}

// askOpenWire listens. A broker of ActiveMQ sends WireFormatInfo to everybody who
// connects: a length, the type 1, the word ActiveMQ, the version of the format and a
// map of properties, two of which are the name and the version of the broker.
func askOpenWire(w *wire) (Answer, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(w, head); err != nil {
		return nil, noAnswer(err)
	}
	length := binary.BigEndian.Uint32(head)
	if length < 14 || length > 32<<10 {
		return nil, noAnswer(fmt.Errorf("this is no greeting of a broker"))
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(w, body); err != nil {
		return nil, noAnswer(err)
	}
	if body[0] != 1 || string(body[1:9]) != "ActiveMQ" {
		return nil, noAnswer(fmt.Errorf("this is no greeting of a broker"))
	}
	out := Answer{"software": {Text: "ActiveMQ"}}
	if properties, err := wireProperties(body[13:]); err == nil {
		if name := properties["ProviderName"]; name != "" {
			out["software"] = Value{Text: clean(name, maxName)}
		}
		out.version(properties["ProviderVersion"])
	}
	return out, nil
}

// wireProperties reads the texts of the map in WireFormatInfo. Values of other types
// are stepped over, and a type that is not known ends the reading.
func wireProperties(raw []byte) (map[string]string, error) {
	in := bytes.NewReader(raw)
	broken := fmt.Errorf("the map of the greeting cannot be read")
	var there bool
	var size, count int32
	if binary.Read(in, binary.BigEndian, &there) != nil || !there || binary.Read(in, binary.BigEndian, &size) != nil ||
		int64(size) > int64(in.Len()) || binary.Read(in, binary.BigEndian, &count) != nil || count < 0 || count > 100 {
		return nil, broken
	}
	text := func() (string, bool) {
		var n uint16
		if binary.Read(in, binary.BigEndian, &n) != nil || int(n) > in.Len() {
			return "", false
		}
		b := make([]byte, n)
		_, _ = io.ReadFull(in, b)
		return string(b), true
	}
	widths := map[byte]int64{0: 0, 1: 1, 2: 1, 3: 2, 4: 2, 5: 4, 6: 8, 7: 8, 8: 4}
	out := map[string]string{}
	for range count {
		name, ok := text()
		kind, err := in.ReadByte()
		if !ok || err != nil {
			return out, broken
		}
		if width, known := widths[kind]; known {
			if _, err := in.Seek(width, io.SeekCurrent); err != nil {
				return out, broken
			}
			continue
		}
		if kind != 9 {
			return out, nil
		}
		value, ok := text()
		if !ok {
			return out, broken
		}
		out[name] = value
	}
	return out, nil
}
