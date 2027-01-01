package collect

import (
	"context"
	"strings"
)

// PortOwner returns the name of the account whose process made the socket that listens on a
// port, "" when the machine does not say so for sure. An ordinary account does not see which
// program listens for somebody else, but the tables of the kernel have the number of the
// account for everybody. It tells a server of the machine from a container that has the port:
// the program that passes a port on to a container runs as root.
func PortOwner(ctx context.Context, t Transport, proto string, port int) string {
	uid := ""
	for _, f := range procNetFiles {
		if f.proto != proto {
			continue
		}
		data, err := t.ReadFile(ctx, f.path, DefaultMaxOutputBytes)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			return ""
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Fields(line) // sl local_address rem_address st queues timer retransmits uid
			if len(fields) < 8 || fields[3] != f.state {
				continue
			}
			l, err := parseProcNet([]byte(line), f.proto, f.state)
			if err != nil || len(l) != 1 {
				return ""
			}
			if l[0].Port != port {
				continue
			}
			if uid != "" && uid != fields[7] {
				return "" // two accounts share the port
			}
			uid = fields[7]
		}
	}
	if uid == "" {
		return ""
	}
	data, err := t.ReadFile(ctx, "/etc/passwd", DefaultMaxOutputBytes)
	if err != nil {
		return ""
	}
	name := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 7 && f[2] == uid {
			if name != "" {
				return "" // one number with two names
			}
			name = printable(f[0], 64)
		}
	}
	return name
}
