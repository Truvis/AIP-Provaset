package core

import (
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MachineMount is a directory of the configuration that can be read offline.
// People pick it by name and never see a path to type.
type MachineMount struct {
	Name string
	Path string
}

// target turns the input for a machine into its canonical target string, so
// that the same place always has the same text. A problem names the field:
// "address", "port", "user", "system", "url", "mount" or "kind".
//
// local: and docker: targets cannot be made: there is no kind for them. Both
// would give the console rights on the system that it runs on.
func (in *NewMachine) target(mounts []MachineMount) (string, error) {
	switch in.Kind {
	case AccessSSH:
		return in.sshTarget()
	case AccessWeb:
		return webTarget(in.URL)
	case AccessRootfs:
		for _, m := range mounts {
			if m.Name == in.Mount {
				return "rootfs:" + m.Path, nil
			}
		}
		return "", Invalidf("mount", "The configuration has no mounted file system with this name. An admin can add one there.")
	}
	return "", Invalidf("kind", "Choose how the machine is reached: over SSH, by a web address, or as a mounted file system.")
}

func (in *NewMachine) sshTarget() (string, error) {
	var problems Problems
	host, err := cleanHost("address", in.Address)
	problems.Add(err)
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Port < 1 || in.Port > 65535 {
		problems.Addf("port", "The port is a number from 1 to 65535.")
	}
	if in.User == "" {
		in.User = DefaultSSHUser
	}
	problems.Add(checkAccount(in.User))
	scheme := schemeSSH
	switch in.System {
	case "", SystemLinux:
	case SystemWindows:
		scheme = schemeWindows
		if in.User != WindowsAccount {
			problems.Addf("user", "On Windows the account has the name %s, because the set-up script makes no other.", WindowsAccount)
		}
	default:
		problems.Addf("system", "Choose linux or windows.")
	}
	if err := problems.Err(); err != nil {
		return "", err
	}
	return scheme + in.User + "@" + net.JoinHostPort(host, strconv.Itoa(in.Port)), nil
}

// maxAccount is the longest account name that Linux takes.
const maxAccount = 32

// checkAccount accepts the account names that Linux systems accept. The name
// stands in commands that a person runs as root, so nothing else gets in: no
// space, no quote, no sign with a meaning for a shell, and no hyphen at the
// start, which would make an option of it.
func checkAccount(user string) error {
	ok := user != "" && len(user) <= maxAccount
	for i := range len(user) {
		c := user[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		ok = ok && (letter || i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.'))
	}
	if !ok {
		return Invalidf("user", "An account name has 1 to %d letters, digits and . _ - without spaces, and starts with a letter or _.", maxAccount)
	}
	return nil
}

// cleanHost accepts a name or an IP address and returns its canonical form:
// lower case, without a dot at the end, and an IPv4 address never in the form
// of IPv6.
func cleanHost(field, s string) (string, error) {
	s = strings.TrimSpace(s)
	bad := func(format string, args ...any) (string, error) { return "", Invalidf(field, format, args...) }
	switch {
	case s == "":
		return bad("Enter a name or an IP address.")
	case strings.Contains(s, "://"):
		return bad("Only the name or the IP address belongs here, without %s.", Visible(s[:strings.Index(s, "://")+3], 20))
	case strings.Contains(s, "@"):
		return bad("The account belongs into its own field.")
	}
	inner := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(inner); err == nil {
		if addr.Zone() != "" {
			return bad("An address with a zone is not supported, because it means something else on every machine.")
		}
		return addr.Unmap().String(), nil
	}
	if strings.Contains(s, ":") {
		return bad("The port belongs into its own field.")
	}
	name := strings.ToLower(strings.TrimSuffix(s, "."))
	last := name[strings.LastIndexByte(name, '.')+1:]
	if last == "" || strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		// "10.30.0.300", and the short forms "127.1" and "0x7f000001", which
		// some systems read as an address.
		return bad("This is no IP address and no name.")
	}
	if len(name) > 253 {
		return bad("A name has at most 253 characters.")
	}
	for label := range strings.SplitSeq(name, ".") {
		if !checkLabel(label) {
			for _, r := range label {
				if r >= utf8.RuneSelf {
					return bad("Write a name with other letters than a to z in its ASCII form, which starts with xn--.")
				}
			}
			return bad("This is no IP address and no name. A name has letters, digits, hyphens and dots.")
		}
	}
	return name, nil
}

func checkLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// webTarget accepts "https://host[:port]" and "http://host[:port]".
func webTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	bad := func(message string) (string, error) { return "", Invalidf("url", "%s", message) }
	scheme, rest, ok := strings.Cut(raw, "://")
	scheme = strings.ToLower(scheme)
	if !ok || scheme != "https" && scheme != "http" {
		return bad("A web address starts with https:// or http://.")
	}
	rest = strings.TrimSuffix(rest, "/")
	if strings.ContainsAny(rest, "/?#") {
		return bad("Only the start of the address belongs here, for example https://shop.example.com. The console asks for the pages that its detections name.")
	}
	if strings.Contains(rest, "@") {
		return bad("A web address with a user name or a password is not accepted.")
	}
	host, port := rest, ""
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, ']') {
		host, port = rest[:i], rest[i+1:]
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strings.Trim(port, "0123456789") != "" {
			return bad("The port is a number from 1 to 65535.")
		}
		port = strings.TrimLeft(port, "0")
	}
	host, err := cleanHost("url", host)
	if err != nil {
		return "", err
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && port != map[string]string{"https": "443", "http": "80"}[scheme] {
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

// targetHost is the host in a target that target made. It is "" for a mounted
// file system.
func targetHost(target string) string {
	if strings.HasPrefix(target, "rootfs:") {
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// SamePlace reports whether two targets lead to the same server. The account says nothing.
func SamePlace(a, b string) bool { return place(a) == place(b) }

// place is a target without the account. Two accounts on one machine are one
// machine with one host key, and so are two ways of reading it over SSH.
func place(target string) string {
	if rest, ok := CutSSH(target); ok {
		return schemeSSH + rest[strings.LastIndexByte(rest, '@')+1:]
	}
	return target
}

// cleanTags trims tags, drops empty ones and repeats, and sorts them as the
// store does. A tag has no comma and no semicolon, because both separate tags
// in forms and files.
func cleanTags(tags []string) ([]string, error) {
	out := []string{}
	for _, t := range tags {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if utf8.RuneCountInString(t) > MaxTagLength || Visible(t, 0) != t || strings.ContainsAny(t, ",;") {
			return nil, Invalidf("tags", "A tag has at most %d visible characters and no comma or semicolon.", MaxTagLength)
		}
		if !slices.ContainsFunc(out, func(have string) bool { return tagKey(have) == tagKey(t) }) {
			out = append(out, t)
		}
	}
	if len(out) > MaxTags {
		return nil, Invalidf("tags", "A machine has at most %d tags.", MaxTags)
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(tagKey(a), tagKey(b)) })
	return out, nil
}

// tagKey is the form in which the store compares tags: without the case of the
// letters a to z.
func tagKey(tag string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, tag)
}

func checkNotes(notes string) error {
	if utf8.RuneCountInString(notes) > MaxNotes || !utf8.ValidString(notes) {
		return Invalidf("notes", "A note has at most %d characters.", MaxNotes)
	}
	return nil
}
