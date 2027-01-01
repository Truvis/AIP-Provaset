package ask

import (
	"encoding/binary"
	"slices"
	"strings"

	"provaset/internal/realtest"
)

// sshHello reads what the server offered when the scan logged in. Nothing is sent.
func (r *Runner) sshHello() realtest.Answer {
	if r.Machine.Hello == nil {
		return held("the scan has no login over SSH, whose beginning would say it")
	}
	line, packet := r.Machine.Hello()
	lists, ok := parseKexInit(packet)
	if !ok {
		return unclear("the beginning of the login was not understood")
	}
	software := ""
	if parts := strings.SplitN(line, "-", 3); len(parts) == 3 {
		software = parts[2]
	}
	f := map[string][]string{"software": {software}, "kex": lists[0], "host_keys": lists[1], "ciphers": both(lists[2], lists[3]), "macs": both(lists[4], lists[5]), "compression": both(lists[6], lists[7])}
	return answered(f)
}

// both joins the lists of the two directions.
func both(a, b []string) []string { return append(slices.Clone(a), b...) }

const msgKexInit = 20

// parseKexInit reads the first packet of an SSH server (RFC 4253 sections 6 and 7.1): a
// length, padding, the number of the message, 16 bytes of chance and ten lists of names. The
// odd ones of each pair are for the way from the client to the server, the even ones for the
// other.
func parseKexInit(p []byte) (lists [10][]string, ok bool) {
	if len(p) < 6 {
		return lists, false
	}
	length := binary.BigEndian.Uint32(p)
	pad := int(p[4])
	if length < 2 || int64(length) > MaxRead || int64(len(p)) < 4+int64(length) || int(length)-1-pad < 17 {
		return lists, false
	}
	body := p[5 : 4+int(length)-pad]
	if body[0] != msgKexInit {
		return lists, false
	}
	body = body[17:]
	for i := range lists {
		if len(body) < 4 {
			return lists, false
		}
		n := binary.BigEndian.Uint32(body)
		if int64(n) > int64(len(body)-4) {
			return lists, false
		}
		lists[i] = []string{}
		if n > 0 {
			lists[i] = strings.Split(string(body[4:4+n]), ",")
		}
		body = body[4+n:]
	}
	return lists, true
}
