package collect

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
)

// The greeting rule (docs/PLATFORMS.md section 2.2). A target "ssh://..." says
// that a Unix system answers there. Our questions are Unix command lines, and on
// a switch or a firewall such a line is not harmless. So the first line that the
// server sends is read before anything of ours goes out but our own first line.
// When it is that of another kind of system, the connection ends: no key is
// offered, no user name is sent and no command.
//
// Every server sends this line before the encryption (RFC 4253 section 4.2). It is
// not proven by the host key. Whoever stands in the way can change it, and gains
// nothing by that: a wrong line can end a scan, and a missing one lets it go on as
// before.

// ErrNotUnix marks a server whose greeting is that of a system which is no Unix.
var ErrNotUnix = errors.New("another kind of system answers")

// strangers are the greetings of systems that take no Unix commands. A name that is
// missing here costs nothing but the protection: the target goes on as before. The
// words are those that the makers' own servers send. They are product knowledge and
// were not tried on the devices. FortiOS sends letters by chance and cannot be told
// this way. "*" stands for anything in front of the word.
var strangers = []struct{ start, what string }{
	{"cisco", "a Cisco device"},
	{"comware", "a switch of HPE or H3C (Comware)"},
	{"hpe comware", "a switch of HPE or H3C (Comware)"},
	{"huawei", "a Huawei device"},
	{"-", "a Huawei device"}, // the whole line is "SSH-2.0--"
	{"mocana ssh", "a switch or another device with the server of Mocana"},
	{"romsshell", "a device with the server RomSShell"},
	{"rosssh", "a MikroTik router"},
	{"netscreen", "a Juniper NetScreen firewall"},
	{"zyxel", "a Zyxel device"},
	{"arris", "a cable modem of ARRIS"},
	{"openssh_for_windows", "a Windows machine"},
	{"*bitvise ssh server", "a Windows machine with the server of Bitvise"},
	{"vshell", "a server of VanDyke (VShell)"},
	{"cerberusftp", "a file server (Cerberus)"},
	{"crushftp", "a file server (CrushFTP)"},
	{"mod_sftp", "a file server (ProFTPD)"},
	{"aws_sftp", "a file service of AWS"},
	{"gitlab-sshd", "a GitLab service"},
	{"babeld", "a GitHub service"},
	{"gerritcodereview", "a Gerrit service"},
	{"apache-sshd", "a program in Java, such as Jenkins, and no login to a system"},
	{"sshd-core", "a program in Java, such as Jenkins, and no login to a system"},
}

// stranger says which other kind of system a greeting belongs to, "" for none that
// is known. line is the first line of the server: "SSH-2.0-Cisco-1.25".
func stranger(line string) string {
	rest, ok := strings.CutPrefix(line, "SSH-")
	if !ok {
		return ""
	}
	_, software, ok := strings.Cut(rest, "-") // behind the version of the protocol
	if !ok {
		return ""
	}
	software = strings.ToLower(software)
	for _, s := range strangers {
		word, anywhere := strings.CutPrefix(s.start, "*")
		switch {
		case word == "-" && software != "-":
		case anywhere && strings.Contains(software, word), !anywhere && strings.HasPrefix(software, word):
			return s.what
		}
	}
	return ""
}

// maxGreeting is how much a server may send before its line. RFC 4253 allows other
// lines in front of it, and the library that speaks SSH has a limit of its own.
const maxGreeting = 16 << 10

// greeted is a connection that looks at the first line of the server on its way in.
type greeted struct {
	net.Conn
	// look says why nothing must be sent to a server with this line. Nil is the rule
	// for Unix systems.
	look func(line string) error
	seen []byte
	done bool
	err  error
	// hello keeps the line and the first packet behind it.
	hello helloTap
}

func unixOnly(line string) error {
	what, more := stranger(line), ""
	switch what {
	case "":
		return nil
	case "a Windows machine":
		more = ". Windows has a way of its own, ssh+windows://"
	}
	return fmt.Errorf("the server says %q, which is the greeting of %s. A target with ssh:// is a Unix system, so nothing was asked and no key was offered%s: %w", printable(line, 80), what, more, ErrNotUnix)
}

func (g *greeted) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	n, err := g.Conn.Read(p)
	if g.done || n == 0 {
		g.hello.more(p[:n])
		return n, err
	}
	g.seen = append(g.seen, p[:n]...)
	for {
		line, rest, complete := bytes.Cut(g.seen, []byte("\n"))
		if !complete {
			break
		}
		g.seen = rest
		if text := strings.TrimRight(string(line), "\r"); strings.HasPrefix(text, "SSH-") {
			g.done, g.seen = true, nil
			g.hello.begin(text, rest)
			look := g.look
			if look == nil {
				look = unixOnly
			}
			if g.err = look(text); g.err != nil {
				return 0, g.err
			}
			break
		}
	}
	if len(g.seen) > maxGreeting {
		g.done, g.seen = true, nil
	}
	return n, err
}
