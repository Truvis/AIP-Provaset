package ask

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"time"

	"provaset/internal/realtest"
)

var dnsCodes = []string{"noerror", "formerr", "servfail", "nxdomain", "notimp", "refused"}

// dnsRecursion asks a name server for "localhost.", with the wish that it asks others on our
// behalf. The answer says whether it would. Every name server knows the name itself (RFC
// 6761 section 6.3), so nothing goes further. A packet can get lost: there are two tries.
func dnsRecursion(c net.Conn) realtest.Answer {
	var id [2]byte
	_, _ = rand.Read(id[:])
	question := []byte("\x09localhost\x00\x00\x01\x00\x01")
	packet := append([]byte{id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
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
			f := map[string][]string{"recursion": {"no"}, "code": {"other"}}
			if b[3]&0x80 != 0 {
				f["recursion"] = []string{"yes"}
			}
			if code := int(b[3] & 0x0f); code < len(dnsCodes) {
				f["code"] = []string{dnsCodes[code]}
			}
			return answered(f)
		}
	}
	return realtest.Answer{Outcome: realtest.Silent, Why: "nothing was answered in time"}
}
