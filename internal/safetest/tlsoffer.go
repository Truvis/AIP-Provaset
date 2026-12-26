package safetest

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"

	"provaset/internal/model"
)

// askTLS offers one version and one group of ciphers and reads the first answer.
// The connection ends before a key is made: neither side has proven or shown
// anything but what it is willing to speak.
func askTLS(w *wire, offer model.SafeOffer, host string) (Answer, error) {
	version, ciphers := tlsVersions[offer.Version], tlsCiphers[offer.Ciphers]
	if version == 0 || ciphers == nil {
		return nil, fmt.Errorf("%w: no offer is called %s with %s", ErrUnsafe, offer.Version, offer.Ciphers)
	}
	if _, err := w.Write(clientHello(version, ciphers, host)); err != nil {
		return nil, noAnswer(err)
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(w, head); err != nil {
		// Closing without a word is no answer. A server that refuses says so.
		return nil, noAnswer(err)
	}
	length := int(binary.BigEndian.Uint16(head[3:]))
	if head[1] != 3 || length == 0 || length > 1<<14+256 {
		return nil, noAnswer(fmt.Errorf("this is no answer of TLS"))
	}
	body := make([]byte, min(length, 512))
	if _, err := io.ReadFull(w, body); err != nil {
		return nil, noAnswer(err)
	}
	switch {
	case head[0] == 21 && len(body) >= 2: // an alert
		switch body[1] {
		case 40, 47, 70, 71: // handshake_failure, illegal_parameter, protocol_version, insufficient_security
			return Answer{"accepted": {Text: "no"}}, nil
		}
		return nil, noAnswer(fmt.Errorf("the server ended with the alert %d", body[1]))
	case head[0] == 22 && len(body) >= 38 && body[0] == 2: // server_hello
		got := binary.BigEndian.Uint16(body[4:])
		at := 39 + int(body[38])
		if at+2 > len(body) {
			return nil, noAnswer(fmt.Errorf("the first answer of the server is cut"))
		}
		cipher := binary.BigEndian.Uint16(body[at:])
		// Say goodbye as a client does that has changed its mind: close_notify.
		_, _ = w.Write([]byte{21, 3, byte(version), 0, 2, 1, 0})
		taken := "no"
		for _, c := range ciphers {
			if c == cipher && got == version {
				taken = "yes"
			}
		}
		name := tlsCipherNames[cipher]
		if name == "" {
			name = fmt.Sprintf("0x%04x", cipher)
		}
		shown := fmt.Sprintf("0x%04x", got)
		for word, number := range tlsVersions {
			if number == got {
				shown = word
			}
		}
		return Answer{"accepted": {Text: taken}, "version": {Text: shown}, "cipher": {Text: name}}, nil
	}
	return nil, noAnswer(fmt.Errorf("the first answer of the server is something else"))
}

// clientHello is the first message of a client (RFC 5246 section 7.4.1.2). The
// random part is made of zeros: no key is ever made from it.
func clientHello(version uint16, ciphers []uint16, host string) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // no session to go on with
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(ciphers)))
	for _, c := range ciphers {
		body = binary.BigEndian.AppendUint16(body, c)
	}
	body = append(body, 1, 0) // no compression
	if version > 0x0300 {
		var ext []byte
		add := func(number uint16, data []byte) {
			ext = binary.BigEndian.AppendUint16(ext, number)
			ext = binary.BigEndian.AppendUint16(ext, uint16(len(data)))
			ext = append(ext, data...)
		}
		if _, err := netip.ParseAddr(host); err != nil && host != "" && len(host) < 254 { // a name, for servers with several
			name := append([]byte{0}, binary.BigEndian.AppendUint16(nil, uint16(len(host)))...)
			name = append(name, host...)
			add(0, append(binary.BigEndian.AppendUint16(nil, uint16(len(name))), name...))
		}
		add(10, []byte{0, 6, 0, 23, 0, 24, 0, 29}) // groups: P-256, P-384, X25519
		add(11, []byte{1, 0})                      // points without compression
		if version >= 0x0303 {
			add(13, []byte{0, 16, 4, 1, 4, 3, 5, 1, 5, 3, 6, 1, 6, 3, 2, 1, 2, 3}) // RSA and ECDSA with SHA-2 and SHA-1
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
		body = append(body, ext...)
	}
	message := append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	first := uint16(0x0301)
	if version == 0x0300 {
		first = 0x0300
	}
	record := append([]byte{22}, binary.BigEndian.AppendUint16(nil, first)...)
	record = binary.BigEndian.AppendUint16(record, uint16(len(message)))
	return append(record, message...)
}
