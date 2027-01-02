package core

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// A person compares host keys with text that comes from the machines
// themselves. This file reads the forms that this text can have:
//
//	SHA256:HpBQyC/VCtp8qWYimeLHaDyZh1HHHJ3+IEnRV7OR4oY        a fingerprint, also without "SHA256:"
//	256 SHA256:HpBQ... root@web-05 (ED25519)                  ssh-keygen -l
//	web-05,10.20.1.15 ssh-ed25519 AAAAC3...                   ssh-keyscan and known_hosts
//	|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3...                known_hosts with hashed names
//	ssh-ed25519 AAAAC3... root@web-05                         a .pub file

// fingerprintLine is one line of such a text.
type fingerprintLine struct {
	fingerprint string
	// kind is "ed25519", "ecdsa", "rsa" or "" when the line does not say it.
	kind   string
	hosts  []string // names without their port, "[name]:port" stays as it is
	hashed []hashedHost
}

// hashedHost is a name that known_hosts holds as HMAC-SHA1 with a salt.
type hashedHost struct{ salt, sum []byte }

const (
	maxKeyLines = 20_000
	// maxHashes bounds how many names are hashed for one comparison: every
	// hashed line has to be tried with every machine.
	maxHashes = 4_000_000
)

// keyKind is the short name of a key type, as ssh-keygen -l prints it.
func keyKind(keyType string) string {
	switch t := strings.ToLower(keyType); {
	case strings.Contains(t, "ed25519"):
		return "ed25519"
	case strings.Contains(t, "ecdsa"):
		return "ecdsa"
	case strings.Contains(t, "rsa"):
		return "rsa"
	default:
		return t
	}
}

func readFingerprints(text string) ([]fingerprintLine, error) {
	var out []fingerprintLine
	md5 := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '@' { // comments, and authorities and revoked keys of known_hosts
			continue
		}
		out = append(out, readFingerprint(line)...)
		md5 = md5 || strings.Contains(line, "MD5:")
		if len(out) > maxKeyLines {
			return nil, Invalidf("text", "At most %d lines can be compared at a time.", maxKeyLines)
		}
	}
	switch {
	case len(out) > 0:
		return out, nil
	case md5:
		return nil, Invalidf("text", "These are MD5 fingerprints. Print them again with SHA256: ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub")
	}
	return nil, Invalidf("text", "There is no fingerprint in this text. Paste the line that ssh-keygen -l prints. It has a part that starts with SHA256:.")
}

// readFingerprint reads what one line has. That can be several keys: a field of one line makes
// spaces of the line breaks in what somebody pastes.
func readFingerprint(line string) []fingerprintLine {
	fields := strings.Fields(line)
	if len(fields) == 1 && isSum(strings.TrimRight(fields[0], "=")) {
		fields[0] = "SHA256:" + fields[0]
	}
	var out []fingerprintLine
	// ssh-keygen -l, or a fingerprint alone.
	var at []int
	for i, f := range fields {
		if strings.HasPrefix(f, "SHA256:") {
			at = append(at, i)
		}
	}
	for n, i := range at {
		sum := strings.TrimRight(strings.TrimPrefix(fields[i], "SHA256:"), "=")
		if !isSum(sum) {
			continue
		}
		l := fingerprintLine{fingerprint: "SHA256:" + sum}
		rest := fields[i+1:]
		if n+1 < len(at) { // the next key begins with its length
			if rest = fields[i+1 : at[n+1]]; len(rest) > 0 && strings.Trim(rest[len(rest)-1], "0123456789") == "" {
				rest = rest[:len(rest)-1]
			}
		}
		if n := len(rest); n > 0 && strings.HasPrefix(rest[n-1], "(") && strings.HasSuffix(rest[n-1], ")") {
			l.kind = keyKind(strings.Trim(rest[n-1], "()"))
			rest = rest[:n-1]
		}
		l.addHosts(strings.Join(rest, ","))
		out = append(out, l)
	}
	if len(at) > 0 {
		return out
	}
	// A public key, with the names in front or a comment behind.
	for i, f := range fields {
		if (strings.HasPrefix(f, "ssh-") || strings.HasPrefix(f, "ecdsa-")) && i+1 < len(fields) && (i <= 1 || len(at) > 0) {
			at = append(at, i)
		}
	}
	for n, i := range at {
		raw, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil {
			continue
		}
		key, err := ssh.ParsePublicKey(raw)
		if err != nil || key.Type() != fields[i] {
			continue
		}
		l := fingerprintLine{fingerprint: ssh.FingerprintSHA256(key), kind: keyKind(fields[i])}
		if at[0] == 1 {
			l.addHosts(fields[i-1])
		} else {
			end := len(fields)
			if n+1 < len(at) {
				end = at[n+1]
			}
			l.addHosts(strings.Join(fields[i+2:max(i+2, end)], ","))
		}
		out = append(out, l)
	}
	return out
}

// isSum reports whether s is a SHA-256 in base64 without padding.
func isSum(s string) bool {
	raw, err := base64.RawStdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}

func (l *fingerprintLine) addHosts(list string) {
	for h := range strings.SplitSeq(list, ",") {
		if parts := strings.Split(h, "|"); len(parts) == 4 && parts[0] == "" && parts[1] == "1" {
			salt, err1 := base64.StdEncoding.DecodeString(parts[2])
			sum, err2 := base64.StdEncoding.DecodeString(parts[3])
			if err1 == nil && err2 == nil {
				l.hashed = append(l.hashed, hashedHost{salt, sum})
			}
			continue
		}
		// The comment of a key is "root@web-05".
		if h = strings.ToLower(h[strings.LastIndexByte(h, '@')+1:]); h != "" {
			l.hosts = append(l.hosts, h)
		}
	}
}

// keyList is a pasted text next to the machines of the inventory.
type keyList struct {
	lines []fingerprintLine
	// named has the lines that name a machine and no other one, by its id.
	named map[string][]int
	// several has, for a line whose name fits more than one machine, the ids
	// of these. Such a line decides nothing in a long list.
	several map[int]map[string]bool
	// owner is the machine that a line names, "" when it names nobody we know.
	owner []string
}

func newKeyList(lines []fingerprintLine, machines []Machine) (*keyList, error) {
	l := &keyList{lines: lines, named: map[string][]int{}, several: map[int]map[string]bool{}, owner: make([]string, len(lines))}
	full, short := map[string]map[string]bool{}, map[string]map[string]bool{} // name to ids
	add := func(to map[string]map[string]bool, name, id string) {
		if name == "" {
			return
		}
		if to[name] == nil {
			to[name] = map[string]bool{}
		}
		to[name][id] = true
	}
	for _, m := range machines {
		add(full, strings.ToLower(m.Name), m.ID)
		add(full, knownHostsName(m), m.ID)
		add(short, shortName(m.Name), m.ID)
		if host, port := hostPort(m); port == sshPort {
			add(short, shortName(host), m.ID)
		}
	}
	hashes := 0
	for i, line := range lines {
		one, many := map[string]bool{}, map[string]bool{}
		found := func(ids map[string]bool) {
			to := many
			if len(ids) == 1 {
				to = one
			}
			for id := range ids {
				to[id] = true
			}
		}
		for _, h := range line.hosts {
			ids := full[h]
			if len(ids) == 0 && !strings.Contains(h, ".") {
				ids = short[h] // the machine calls itself "web-05", and we have "web-05.example.com"
			} else if len(ids) == 0 {
				ids = full[shortName(h)] // the other way round
			}
			found(ids)
		}
		if len(line.hashed) > 0 {
			if hashes += len(line.hashed) * len(machines); hashes > maxHashes {
				return nil, Invalidf("text", "This list has too many hashed names. Paste the lines of ssh-keygen -l instead.")
			}
			for _, m := range machines {
				if slices.ContainsFunc(line.hashed, func(h hashedHost) bool { return h.is(knownHostsName(m)) }) {
					one[m.ID] = true
				}
			}
		}
		if len(one) == 0 && len(many) > 0 || len(one) > 1 {
			for id := range one {
				many[id] = true
			}
			l.several[i] = many
			continue
		}
		for id := range one {
			l.named[id] = append(l.named[id], i)
			l.owner[i] = id
		}
	}
	return l, nil
}

func (h hashedHost) is(name string) bool {
	mac := hmac.New(sha1.New, h.salt)
	mac.Write([]byte(name))
	return hmac.Equal(mac.Sum(nil), h.sum)
}

// sshPort is the port of SSH.
const sshPort = "22"

// hostPort returns the host and the port of an SSH target.
func hostPort(m Machine) (host, port string) {
	u, err := url.Parse(m.Target)
	if err != nil {
		return "", ""
	}
	if host, port = u.Hostname(), u.Port(); port == "" {
		port = sshPort
	}
	return strings.ToLower(host), port
}

// knownHostsName is the name that ssh writes into known_hosts.
func knownHostsName(m Machine) string {
	host, port := hostPort(m)
	if port == sshPort {
		return host
	}
	return "[" + host + "]:" + port
}

// shortName is the part of a name before the first dot. An address has none.
func shortName(name string) string {
	name = strings.ToLower(name)
	if _, err := netip.ParseAddr(name); err == nil || strings.ContainsAny(name, "[]: ") {
		return ""
	}
	name, _, _ = strings.Cut(name, ".")
	return name
}

// among compares a key with a whole list. It returns nil when the list says
// nothing about the machine. twice means that more than one machine shows this
// key.
func (l *keyList) among(k HostKey, twice bool) *KeyComparison {
	kind := keyKind(k.Type)
	var other *KeyComparison
	for _, i := range l.named[k.Machine.ID] {
		line := l.lines[i]
		if line.fingerprint == k.Fingerprint {
			return &KeyComparison{Match: true, Fingerprint: line.fingerprint}
		}
		if other == nil && (line.kind == "" || line.kind == kind) {
			other = &KeyComparison{Fingerprint: line.fingerprint}
		}
	}
	if len(l.named[k.Machine.ID]) > 0 {
		return other
	}
	// No line has the name of the machine. The names in host keys are often
	// those of the image that a machine was made from. A line that names
	// nobody we know counts when only one machine shows its key.
	for i, line := range l.lines {
		if line.fingerprint == k.Fingerprint && l.owner[i] == "" && l.several[i] == nil && !twice {
			return &KeyComparison{Match: true, Fingerprint: line.fingerprint}
		}
	}
	return nil
}

// single compares a key with what somebody pasted for this one machine.
func (l *keyList) single(k HostKey) (*KeyComparison, error) {
	kind := keyKind(k.Type)
	var other *KeyComparison
	stranger := true
	for i, line := range l.lines {
		if owner := l.owner[i]; owner != "" && owner != k.Machine.ID || l.several[i] != nil && !l.several[i][k.Machine.ID] {
			continue // it was printed by another machine
		}
		stranger = false
		if line.fingerprint == k.Fingerprint {
			return &KeyComparison{Match: true, Fingerprint: line.fingerprint}, nil
		}
		if other == nil && (line.kind == "" || line.kind == kind) {
			other = &KeyComparison{Fingerprint: line.fingerprint}
		}
	}
	switch {
	case stranger:
		return nil, Invalidf("text", "This text names another machine than %s. Run the command on %s itself.", k.Machine.Name, k.Machine.Name)
	case other == nil:
		return nil, Invalidf("text", "The machine has shown its %s key, and this is another kind of key. Print the right one: ssh-keygen -l -f /etc/ssh/ssh_host_%s_key.pub", strings.ToUpper(kind), kind)
	}
	return other, nil
}

// CompareKeys compares keys that machines have shown with a text that somebody pasted. alone says
// that the text is for the one key. machines are all that it can name. The answer has a place
// for every key, nil for one about which the text says nothing.
func CompareKeys(keys []HostKey, alone bool, machines []Machine, text string) ([]*KeyComparison, error) {
	lines, err := readFingerprints(text)
	if err != nil {
		return nil, err
	}
	list, err := newKeyList(lines, machines)
	if err != nil {
		return nil, err
	}
	out := make([]*KeyComparison, len(keys))
	if alone {
		out[0], err = list.single(keys[0])
		return out, err
	}
	shown := map[string]int{} // how many of the keys have a fingerprint
	for _, k := range keys {
		shown[k.Fingerprint]++
	}
	for i, k := range keys {
		out[i] = list.among(k, shown[k.Fingerprint] > 1)
	}
	return out, nil
}
