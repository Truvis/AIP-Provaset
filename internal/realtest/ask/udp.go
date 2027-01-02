package ask

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"provaset/internal/realtest"
)

var dnsCodes = []string{"noerror", "formerr", "servfail", "nxdomain", "notimp", "refused"}

// dnsRecursion asks a name server for the zone of 127.in-addr.arpa, without the wish that it
// asks others. Every answer of a name server says whether it would ask others on behalf of
// the one who asks (RFC 1035 section 4.1.1, RA), also one to a question that does not want it.
// So the question goes nowhere else, whatever the server is told to do.
//
// The name is one that BIND and Unbound answer for on their own (RFC 6303). For others, such as
// "localhost", a BIND that looks names up for its own networks only writes a line with "denied"
// into its log, and fail2ban has a rule for that line (filter.d/named-refused.conf). A packet can
// get lost: there are two tries.
func dnsRecursion(c net.Conn) realtest.Answer {
	var id [2]byte
	_, _ = rand.Read(id[:])
	question := []byte("\x03127\x07in-addr\x04arpa\x00\x00\x06\x00\x01")
	packet := append([]byte{id[0], id[1], 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	buf := make([]byte, 4096)
	for range 2 {
		if _, err := c.Write(packet); err != nil {
			return realtest.Answer{Outcome: realtest.Refused, Why: "no name server answers there"}
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			n, err := c.Read(buf)
			if isTimeout(err) {
				break
			}
			if err != nil { // the machine says that the port is closed
				return realtest.Answer{Outcome: realtest.Refused, Why: "no name server answers there"}
			}
			b := buf[:n]
			if len(b) < 12 || b[0] != id[0] || b[1] != id[1] || b[2]&0x80 == 0 {
				continue // another packet than the answer to ours
			}
			if binary.BigEndian.Uint16(b[4:]) > 1 {
				return unclear("the server does not answer like a name server")
			}
			f := map[string][]string{"code": {"other"}}
			if code := int(b[3] & 0x0f); code < len(dnsCodes) {
				f["code"] = []string{dnsCodes[code]}
			}
			switch code := f["code"][0]; {
			case b[3]&0x80 != 0:
				f["recursion"] = []string{"yes"}
			case code == "noerror" || code == "nxdomain" || code == "refused": // another error is no answer to the question
				f["recursion"] = []string{"no"}
			}
			return answered(f)
		}
	}
	return realtest.Answer{Outcome: realtest.Silent, Why: "nothing was answered in time"}
}
