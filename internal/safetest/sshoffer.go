package safetest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"provaset/internal/model"
)

// identification is the line of an SSH client (RFC 4253 section 4.2). The scanner
// says who it is.
var identification = []byte("SSH-2.0-Provaset_" + model.EngineVersion + "\r\n")

// goodbye is SSH_MSG_DISCONNECT, reason 11 (by application), without text, in the
// frame of a connection that is not encrypted yet (RFC 4253 sections 6 and 11.1).
var goodbye = func() []byte {
	payload := []byte{1, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0}
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	out = append(out, byte(padding))
	out = append(out, payload...)
	return append(out, make([]byte, padding)...)
}()

// askSSH reads the lists that a server offers before any key is exchanged. The
// scanner sends its identification line and says goodbye. It never sends lists of
// its own, so no key exchange begins.
func askSSH(w *wire) (Answer, error) {
	if _, err := w.Write(identification); err != nil {
		return nil, noAnswer(err)
	}
	line, err := sshLine(w)
	if err != nil {
		return nil, noAnswer(err)
	}
	payload, err := sshPacket(w)
	if err != nil {
		return nil, noAnswer(err)
	}
	lists, err := kexinit(payload)
	if err != nil {
		return nil, noAnswer(err)
	}
	_, _ = w.Write(goodbye) // the answer is there, whatever becomes of this
	return Answer{
		"software":  {Text: clean(line, 200)},
		"kex":       {List: lists[0]},
		"host_keys": {List: lists[1]},
		"ciphers":   {List: union(lists[2], lists[3])},
		"macs":      {List: union(lists[4], lists[5])},
	}, nil
}

// sshLine reads up to the identification line of the server. RFC 4253 allows other
// lines before it.
func sshLine(r io.Reader) (string, error) {
	const most = 8 << 10
	var line []byte
	one := make([]byte, 1)
	for read := 0; read < most; read++ {
		if _, err := io.ReadFull(r, one); err != nil {
			return "", err
		}
		if one[0] != '\n' {
			line = append(line, one[0])
			continue
		}
		if bytes.HasPrefix(line, []byte("SSH-")) {
			line = bytes.TrimSuffix(line, []byte("\r"))
			if !bytes.HasPrefix(line, []byte("SSH-2.0-")) && !bytes.HasPrefix(line, []byte("SSH-1.99-")) {
				return "", fmt.Errorf("a server of another version of the protocol")
			}
			_, software, _ := bytes.Cut(line[4:], []byte("-"))
			return string(software), nil
		}
		line = line[:0]
	}
	return "", fmt.Errorf("no identification line in the first %d bytes", most)
}

// sshPacket reads one packet that is not encrypted.
func sshPacket(r io.Reader) ([]byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	length, padding := binary.BigEndian.Uint32(head), uint32(head[4])
	if length < 2 || length > 35000 || padding+1 >= length {
		return nil, fmt.Errorf("a packet with a length that cannot be")
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:length-1-padding], nil
}

// kexinit reads the ten lists of SSH_MSG_KEXINIT (RFC 4253 section 7.1).
func kexinit(payload []byte) ([][]string, error) {
	if len(payload) < 17 || payload[0] != 20 {
		return nil, fmt.Errorf("the first message of the server is not its offer")
	}
	rest, lists := payload[17:], make([][]string, 10)
	for i := range lists {
		if len(rest) < 4 {
			return nil, fmt.Errorf("the offer of the server ends early")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, fmt.Errorf("the offer of the server has a list that is longer than the message")
		}
		names := bytes.Split(rest[4:4+n], []byte(","))
		if len(names) > maxListed {
			return nil, fmt.Errorf("the offer of the server has more than %d names in a list", maxListed)
		}
		lists[i] = []string{}
		for _, name := range names {
			if len(name) > 0 {
				lists[i] = append(lists[i], clean(string(name), maxName))
			}
		}
		rest = rest[4+n:]
	}
	return lists, nil
}

func union(a, b []string) []string {
	out := append([]string{}, a...)
	seen := map[string]bool{}
	for _, name := range a {
		seen[name] = true
	}
	for _, name := range b {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}
