// Package greet reads what a device says to everybody who connects
// (docs/PLATFORMS.md section 3.7, docs/research/platforms/outside.md section 4).
//
// The questions are a closed table of Go functions. What is sent is a constant,
// except for the address of the device in it. No content, no setting and no
// answer of a device can add a byte. No question holds a user name, a password
// or a community, and there is one try of each.
//
// Every answer is hostile: it has a limit of size and of time, it is cut into
// named fields by decoders of our own, and only those fields leave the package.
// The body of a page and the values of cookies are thrown away.
package greet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits of one answer.
const (
	MaxBytes = 64 << 10
	MaxTime  = 10 * time.Second
	// ListenTime is how long a server may take before it says something by
	// itself.
	ListenTime = 5 * time.Second
	// maxField is the most characters of one field.
	maxField = 300
)

// Question is one exchange of the table.
type Question string

const (
	// Listen sends nothing. It reads what a server says by itself.
	Listen Question = "listen"
	// Web sends one GET for the page "/" without encryption.
	Web Question = "web"
	// Certificate opens TLS and reads the certificate. Nothing is sent through
	// the encryption.
	Certificate Question = "tls"
	// WebTLS opens TLS, reads the certificate, and sends the same GET.
	WebTLS Question = "web-tls"
	// Printer sends one Get-Printer-Attributes with five attributes to the
	// port for that, 631. Nothing is printed by it.
	Printer Question = "printer"
)

// Questions are all there are.
func Questions() []Question { return []Question{Listen, Web, Certificate, WebTLS, Printer} }

// Services that an answer can belong to.
const (
	SSH    = "ssh"
	FTP    = "ftp"
	SMTP   = "smtp"
	POP3   = "pop3"
	IMAP   = "imap"
	MySQL  = "mysql"
	VNC    = "vnc"
	Telnet = "telnet"
	Other  = "other" // said something that no decoder knows
	TLS    = "tls"
	HTTP   = "http"
	IPP    = "ipp"
)

// Fields says which fields an answer of a service can have.
func Fields() map[string][]string {
	line := []string{"line"}
	return map[string][]string{
		SSH: line, FTP: line, SMTP: line, POP3: line, IMAP: line, VNC: line, Telnet: line, Other: line,
		MySQL: {"version", "refused"},
		TLS:   {"version", "subject", "organisation", "issuer", "names", "not_before", "not_after", "key_sha256", "self_signed"},
		HTTP:  {"status", "server", "powered_by", "title", "realm", "generator", "jenkins", "cookies"},
		IPP:   {"status", "server", "make_and_model", "uuid", "firmware_name", "firmware_version", "id_maker", "id_model"},
	}
}

// Answer is what a device said about one service. All text in it is cleaned:
// one line, visible characters, at most 300 of them.
type Answer struct {
	Service string            `json:"service"`
	Fields  map[string]string `json:"fields"`
}

// Heard is the result of a question.
type Heard struct {
	Answers []Answer
	// Raw has the bytes that the decoders have read, for the recorder. For
	// TLS these are the certificate and what came through the encryption.
	// Nothing else may store or show it.
	Raw Raw
}

// Raw is an exchange as it came.
type Raw struct {
	// Bytes is what the server said, in clear text.
	Bytes []byte
	// Certificate is the first certificate of a TLS server (DER), and
	// TLSVersion the version that was agreed, for example "1.3".
	Certificate []byte
	TLSVersion  string
}

// ErrNoAnswer: the device took the connection and said nothing that fits the
// question. That is no fault of the device.
var ErrNoAnswer = errors.New("no answer")

// Ask puts one question on an open connection. It does not close it: see
// Leave. The error matches ErrNoAnswer when the device stayed silent or spoke
// something else, and any other error means that the connection broke.
func Ask(ctx context.Context, q Question, conn net.Conn, to netip.AddrPort) (Heard, error) {
	limit := MaxTime
	if q == Listen {
		limit = ListenTime
	}
	end := time.Now().Add(limit)
	if t, ok := ctx.Deadline(); ok && t.Before(end) {
		end = t
	}
	if err := conn.SetDeadline(end); err != nil {
		return Heard{}, err
	}
	// Whoever ends the search ends this at once.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	var raw Raw
	var err error
	switch q {
	case Listen:
		raw.Bytes, err = listen(ctx, conn, end)
	case Web:
		raw.Bytes, err = exchange(conn, webRequest(to))
	case Certificate:
		raw, err = overTLS(ctx, conn, nil)
	case WebTLS:
		raw, err = overTLS(ctx, conn, webRequest(to))
	case Printer:
		raw.Bytes, err = exchange(conn, printerRequest(to))
	default:
		return Heard{}, fmt.Errorf("greet: there is no question %q", q)
	}
	if ctx.Err() != nil {
		return Heard{}, ctx.Err()
	}
	h := Heard{Answers: Decode(q, to.Port(), raw), Raw: raw}
	if len(h.Answers) > 0 {
		return h, nil // an error after the answer changes nothing
	}
	// Whoever closes after a question, without a word, did not bear it.
	if dropped := errors.Is(err, io.ErrUnexpectedEOF) && len(raw.Bytes) == 0; !dropped && !broke(err) {
		return h, ErrNoAnswer
	}
	return h, err
}

// broke reports whether a connection was torn off. Silence, an orderly end, an
// alert of TLS and a language that nobody understands are none of that.
func broke(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	var op *net.OpError
	return errors.As(err, &op) && (op.Op == "read" || op.Op == "write") || errors.Is(err, io.ErrClosedPipe)
}

// Leave ends a connection in an orderly way. The system answers with a reset
// when something unread is left, and small devices do not like those.
func Leave(conn net.Conn) {
	if c, ok := conn.(interface{ CloseWrite() error }); ok && c.CloseWrite() == nil {
		conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		io.Copy(io.Discard, io.LimitReader(conn, MaxBytes))
	}
	conn.Close()
}

// Decode cuts an exchange into fields. The recorder and the tests of the rules
// use it on stored bytes, so what a rule sees there is what it sees in a run.
func Decode(q Question, port uint16, raw Raw) []Answer {
	var out []Answer
	add := func(service string, fields map[string]string) {
		clean := map[string]string{}
		for name, v := range fields {
			if v = Clean(v); v != "" {
				clean[name] = v
			}
		}
		if len(clean) > 0 {
			out = append(out, Answer{service, clean})
		}
	}
	switch q {
	case Listen:
		add(decodeGreeting(port, raw.Bytes))
	case Certificate:
		add(TLS, decodeCertificate(raw))
	case WebTLS:
		add(TLS, decodeCertificate(raw))
		add(HTTP, decodeWeb(raw.Bytes))
	case Web:
		add(HTTP, decodeWeb(raw.Bytes))
	case Printer:
		add(IPP, decodePrinter(raw.Bytes))
	}
	return out
}

// Clean makes one line of visible characters out of hostile text.
func Clean(s string) string {
	var b strings.Builder
	n, space := 0, false
	for _, r := range s {
		switch {
		case r == utf8.RuneError || !unicode.IsPrint(r) && !unicode.IsSpace(r):
			r = '.'
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		if n++; n > maxField {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// listen reads until a line ends, a packet of MySQL is whole, the server has said
// nothing more for half a second, or the time is over: a device that says one
// letter now and then gets no more of it for each.
func listen(ctx context.Context, conn net.Conn, end time.Time) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	for len(out) < MaxBytes {
		n, err := conn.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			if len(out) > 0 {
				err = nil
			}
			return out, err
		}
		if greetingEnds(out) {
			return out, nil
		}
		next := time.Now().Add(500 * time.Millisecond)
		if next.After(end) {
			next = end
		}
		// Whoever stopped the search has set a deadline in the past. This one must
		// not take its place, so the question comes after it.
		if conn.SetReadDeadline(next) != nil || ctx.Err() != nil {
			return out, nil
		}
	}
	return out, nil
}

func greetingEnds(b []byte) bool {
	if isMySQL(b) {
		return len(b) >= 4+mysqlLength(b)
	}
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 || i != len(b)-1 {
		return false
	}
	lines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\n")
	last := lines[len(lines)-1]
	switch {
	case strings.HasPrefix(string(b), "SSH-"), strings.HasPrefix(string(b), "RFB "), strings.HasPrefix(last, "+OK"), strings.HasPrefix(last, "* OK"):
		return true
	case strings.HasPrefix(last, "SSH-"): // a server may say something before (RFC 4253, 4.2)
		return true
	}
	// "220-" goes on, "220 " is the last line.
	return len(last) > 3 && last[3] == ' ' && isDigits(last[:3])
}

func isDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

// isMySQL reports whether b starts like the greeting of MySQL and MariaDB:
// three bytes of length, packet number 0, protocol version 10 or an error.
func isMySQL(b []byte) bool {
	return len(b) >= 5 && b[3] == 0 && (b[4] == 10 || b[4] == 0xff) && mysqlLength(b) > 1 && mysqlLength(b) < 1024
}

func mysqlLength(b []byte) int { return int(b[0]) | int(b[1])<<8 | int(b[2])<<16 }

func decodeGreeting(port uint16, b []byte) (service string, fields map[string]string) {
	if len(b) == 0 {
		return Other, nil
	}
	if isMySQL(b) {
		p := b[5:min(len(b), 4+mysqlLength(b))]
		if b[4] == 0xff {
			if len(p) < 2 {
				return MySQL, nil
			}
			// It holds our address or name, which is nobody's business.
			return MySQL, map[string]string{"refused": fmt.Sprint(int(p[0]) | int(p[1])<<8)}
		}
		version, _, whole := bytes.Cut(p, []byte{0})
		if !whole {
			return MySQL, nil
		}
		return MySQL, map[string]string{"version": string(version)}
	}
	text := string(telnetText(b))
	lines := strings.Split(strings.ReplaceAll(text, "\r", "\n"), "\n")
	lines = slices.DeleteFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "" })
	if len(lines) == 0 {
		if port == 23 {
			return Telnet, map[string]string{"line": "(asks for options)"}
		}
		return Other, nil
	}
	if i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "SSH-") }); i >= 0 {
		return SSH, map[string]string{"line": lines[i]}
	}
	line := map[string]string{"line": strings.Join(lines[:min(3, len(lines))], " ")}
	first := lines[0]
	switch {
	case strings.HasPrefix(first, "RFB "):
		return VNC, line
	case strings.HasPrefix(first, "+OK"):
		return POP3, line
	case strings.HasPrefix(first, "* OK"), strings.HasPrefix(first, "* PREAUTH"), strings.HasPrefix(first, "* BYE"):
		return IMAP, line
	case len(first) > 3 && isDigits(first[:3]) && (first[3] == ' ' || first[3] == '-'):
		switch {
		case port == 21 || port == 2121:
			return FTP, line
		case port == 25 || port == 587 || port == 2525 || strings.Contains(first, "SMTP"):
			return SMTP, line
		case strings.Contains(strings.ToUpper(first), "FTP"):
			return FTP, line
		}
	case port == 23:
		return Telnet, line
	}
	return Other, line
}

// telnetText leaves out the commands of telnet (RFC 854): 255, a command, and
// for four of them an option. Nothing is answered to them.
func telnetText(b []byte) []byte {
	if !bytes.Contains(b, []byte{255}) {
		return b
	}
	var out []byte
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] != 255:
			out = append(out, b[i])
		case i+1 < len(b) && b[i+1] >= 251 && b[i+1] <= 254:
			i += 2
		case i+1 < len(b) && b[i+1] == 250: // until 255 240
			end := bytes.Index(b[i:], []byte{255, 240})
			if end < 0 {
				return out
			}
			i += end + 1
		default:
			i++
		}
	}
	return out
}
