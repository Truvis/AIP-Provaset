package document

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// A document that a Windows machine sends over SSH (docs/PLATFORMS.md stage 9).
//
// On the machine a task of Windows writes the document, and the one program that the
// scan account may start prints it. The scanner sends one word with 128 bits that it
// made up for this one question. The program puts them into the two lines around the
// document, with the clock of the machine and one word about the last reading: "ok", or the
// kind of the error when the task could not read the machine the last time:
//
//	-----BEGIN PROVASET FACTS 2 <the bits> 2026-12-26T18:00:00Z ok-----
//	{ ... }
//	-----END PROVASET FACTS <the bits>-----
//
// What this proves, together with the approved host key:
//
//   - Whoever answers holds the private host key of the machine. Only its administrators
//     and Windows itself can read that one.
//   - The answer was made for this question. A stored answer has other bits.
//   - The document names the host keys of the machine that wrote it. One that was copied
//     from another machine, for example with a disk image, names other ones.
//
// What it cannot prove: a machine that somebody has taken over can write whatever it
// likes into its document. Two machines from one disk image that still share their host
// keys are one machine for this check. And a machine that was set back to an earlier state
// shows the document of that state, until its task has run or the document is too old.

const (
	// MaxAnswer is how much a machine may send: a document and the two lines.
	MaxAnswer = MaxBytes + 4<<10
	// MaxAgeOverSSH is how old the document may be. The task writes one every four
	// hours and after each start, so an older one means that it no longer runs. A
	// computer of a person sleeps at night, a server does not: for it the limit is
	// MaxAgeOfServer.
	MaxAgeOverSSH = 26 * time.Hour
	// MaxAgeOfServer is two readings, and the time that they may take. A document of a
	// computer that is older gets a sentence in the report.
	MaxAgeOfServer = 9 * time.Hour

	wordStart = "facts-"
	markBegin = "-----BEGIN PROVASET FACTS"
	markEnd   = "-----END PROVASET FACTS"

	maxHostKeys = 8
	maxHostKey  = 1500 // RSA with 8192 bits
)

// Reasons why an answer holds no document that counts. Each error says more.
var (
	// ErrOpenAccount: another program than ours answered. Whoever has the key can do
	// more than read one document.
	ErrOpenAccount = errors.New("the account of the scanner is not limited to its one program")
	// ErrNoDocument: our program runs and has nothing to give.
	ErrNoDocument = errors.New("the machine has no facts to give")
	// ErrBadAnswer: what came is not one whole document for this question.
	ErrBadAnswer = errors.New("the answer cannot be used")
)

const lookAtSetup = `On the machine, "Prepare-ProvasetTarget.ps1 -Check" says what is wrong`

var (
	beginRE   = regexp.MustCompile(`^-----BEGIN PROVASET FACTS 2 ([0-9a-f]{32}) ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) (ok|[A-Z][A-Za-z0-9]{0,59})-----$`)
	endRE     = regexp.MustCompile(`^-----END PROVASET FACTS ([0-9a-f]{32})-----$`)
	failedRE  = regexp.MustCompile(`^-----PROVASET FAILED ([A-Za-z][A-Za-z0-9.]{0,60})-----$`)
	hostKeyRE = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]{20,}={0,2}$`)
	// The prompt of cmd.exe, of PowerShell, and the first line of a new window
	promptRE = regexp.MustCompile(`(?m)^(PS )?([^\r\n]{0,80} )?[A-Za-z]:\\[^\r\n]{0,300}>|^Microsoft Windows \[|^Windows PowerShell\r?$`)
)

// Word makes the question for one session. once is what the answer has to repeat.
func Word() (word, once string) {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails: it ends the program instead
	once = hex.EncodeToString(b)
	return wordStart + once, once
}

// Sent is what the two lines around a document say.
type Sent struct {
	// Clock is the clock of the machine when it answered.
	Clock time.Time
	// Failed is the kind of the error when the machine could not read itself the last time,
	// and "" when it could. The document is from before that.
	Failed string
}

// Unwrap takes the one document out of an answer. status is the exit status of the
// program. No error repeats a word of the machine that has not one of the closed forms:
// nobody knows what stands there.
func Unwrap(out []byte, status int, once string) (d *Document, sent Sent, err error) {
	bad := func(kind error, format string, args ...any) (*Document, Sent, error) {
		return nil, Sent{}, fmt.Errorf("%w: "+format, append([]any{kind}, args...)...)
	}
	if len(out) > MaxAnswer {
		return bad(ErrBadAnswer, "it is larger than %d MB", MaxBytes>>20)
	}
	text := bytes.TrimSpace(bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n")))
	begins, ends := linesWith(text, markBegin), linesWith(text, markEnd)
	switch {
	case len(text) == 0 && status == 0:
		return bad(ErrNoDocument, "it took the login and answered nothing. %s", lookAtSetup)
	case len(text) == 0:
		// "'facts-...' is not recognized as an internal or external command" comes as an
		// error text, in the language of the machine.
		return bad(ErrOpenAccount, "the question was taken for a command, or the program did not start. %s", lookAtSetup)
	case promptRE.Match(text) && len(begins) == 0:
		return bad(ErrOpenAccount, "a command line of Windows answered. Whoever has the key of the scanner can use it. %s", lookAtSetup)
	case bytes.Equal(text, []byte("-----PROVASET REFUSED-----")):
		return bad(ErrBadAnswer, "the program on the machine did not get the question. A program between the two may have changed it. %s", lookAtSetup)
	}
	if m := failedRE.FindSubmatch(text); m != nil {
		switch why := string(m[1]); why {
		case "NoFacts":
			return bad(ErrNoDocument, "its task has written nothing yet. The first time takes some minutes. If it stays like this: %s", lookAtSetup)
		case "Writable":
			return bad(ErrBadAnswer, "on the machine, somebody who is no administrator may change the file with the facts. Run Prepare-ProvasetTarget.ps1 again there")
		case "NotAllowed":
			return bad(ErrNoDocument, "the account of the scanner may not read the file. %s", lookAtSetup)
		case "TooLarge":
			return bad(ErrNoDocument, "the file is larger than %d MB", MaxBytes>>20)
		default:
			return bad(ErrNoDocument, "its program stopped with the error %s. %s", why, lookAtSetup)
		}
	}
	first, rest, _ := bytes.Cut(text, []byte("\n"))
	begin := beginRE.FindSubmatch(first)
	switch {
	case len(begins) > 1 || len(ends) > 1:
		return bad(ErrBadAnswer, "it holds more than one document")
	case len(begins) == 0:
		return bad(ErrOpenAccount, "another program answered. %s", lookAtSetup)
	case begins[0] != 0:
		return bad(ErrBadAnswer, "something stands in front of the document. Another program writes into the answer. %s", lookAtSetup)
	case begin == nil:
		return bad(ErrBadAnswer, "the set-up of the machine is from another version. Run Prepare-ProvasetTarget.ps1 of this version there")
	case string(begin[1]) != once:
		return bad(ErrBadAnswer, "it was made for another question. A stored answer was sent")
	case len(ends) == 0:
		return bad(ErrBadAnswer, "it is cut off: the last line is missing")
	}
	last := bytes.LastIndexByte(rest, '\n') + 1
	end := endRE.FindSubmatch(rest[last:])
	switch {
	case end == nil:
		return bad(ErrBadAnswer, "something stands behind the document. Another program writes into the answer. %s", lookAtSetup)
	case string(end[1]) != once:
		return bad(ErrBadAnswer, "its last line was made for another question")
	case status != 0:
		return bad(ErrBadAnswer, "the program on the machine ended with an error behind the document")
	}
	if sent.Clock, err = time.Parse(time.RFC3339, string(begin[2])); err != nil {
		return bad(ErrBadAnswer, "the clock of the machine shows no time that exists")
	}
	if word := string(begin[3]); word != "ok" {
		sent.Failed = word
	}
	if d, err = Parse(rest[:last]); err != nil {
		return nil, Sent{}, fmt.Errorf("%w: %w", ErrBadAnswer, err)
	}
	// The document was written by the task, and it came over SSH. That is what counts for
	// every rule, and not the way that the reader saw.
	d.Through = ThroughSSH
	return d, sent, nil
}

// linesWith returns where the lines of text begin that begin with start.
func linesWith(text []byte, start string) (at []int) {
	for from := 0; from <= len(text); {
		if bytes.HasPrefix(text[from:], []byte(start)) {
			at = append(at, from)
		}
		n := bytes.IndexByte(text[from:], '\n')
		if n < 0 {
			break
		}
		from += n + 1
	}
	return at
}

// Doubt returns why the document of a machine says nothing about this machine today, or "".
// hostKey is the key that the machine proved to have in this session, sent is the clock that Unwrap
// returned, now is the clock of the scanner. most is how old it may be, 0 for the usual limit.
//
// The age is counted with the clock of the machine, which wrote both times. So a clock that
// is wrong makes no old document fresh.
func (d *Document) Doubt(hostKey string, sent, now time.Time, most time.Duration) string {
	const again = `Start the task "Facts" in the folder "Provaset" of the Task Scheduler, or restart the machine`
	age := sent.Sub(d.CollectedAt)
	if most <= 0 {
		most = MaxAgeOverSSH
		if d.server() {
			most = MaxAgeOfServer
		}
	}
	switch {
	case d.Account == "standard":
		return "not checked: an ordinary account has written the facts, and not the task of Windows. " + lookAtSetup
	case len(d.HostKeys) == 0:
		return "not checked: the facts do not say of which machine they are. " + lookAtSetup
	case !contains(d.HostKeys, hostKey):
		return "not checked: the facts name other host keys than the one of this machine. They come from another machine, for example with a copied disk, or the host key is newer than the facts. " + again
	case age < -maxBefore:
		return fmt.Sprintf("not checked: the facts are from %s, and the clock of the machine shows %s. The clock was set back", stamp(d.CollectedAt), stamp(sent))
	case age > most:
		return fmt.Sprintf("not checked: the facts are from %s, %d hours old. The machine writes new ones every four hours, so its task no longer does its work. %s", stamp(d.CollectedAt), int(age/time.Hour), lookAtSetup)
	}
	return d.Stale(now, max(most, MaxAge))
}

// server reports whether the document is one of a Windows Server. A document that does not
// say it is taken for one: then the shorter limit counts.
func (d *Document) server() bool {
	kind := ""
	reader{d: d}.get("os.installation", &kind)
	return kind != "Client"
}

// Told says in one sentence when the machine wrote the document and what that leaves open.
func (d *Document) Told(sent Sent) string {
	const open = ". What changed since then is not in this report"
	wrote := "the machine wrote its facts on " + stamp(d.CollectedAt)
	switch {
	case sent.Failed != "":
		return wrote + ", and it could not read itself the last time (" + sent.Failed + "). It gives old facts until that works again" + open + ". " + lookAtSetup
	case sent.Clock.Sub(d.CollectedAt) >= MaxAgeOfServer:
		return wrote + ". It should write new ones every four hours, so more than one reading is missing. After a night in sleep that is normal" + open + ". " + lookAtSetup
	}
	return wrote + ", and writes new ones every four hours and after a restart" + open
}

// maxBefore is how far a document may be in front of the clock that wrote it: the clock was
// corrected in between.
const maxBefore = 10 * time.Minute

// Clock returns a sentence when the clock of the machine is far from ours, or "".
func Clock(sent, now time.Time) string {
	if off := sent.Sub(now).Abs(); off > maxBefore {
		return fmt.Sprintf("the clock of the machine shows %s, which is wrong by about %s. Every time in the facts is wrong by as much", stamp(sent), off.Round(time.Minute))
	}
	return ""
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func contains(keys []string, key string) bool {
	for _, k := range keys {
		if k == key && key != "" {
			return true
		}
	}
	return false
}

// guards are the questions whether somebody who is no administrator may change a part of
// the set-up, with the name of the part.
var guards = []struct{ id, what string }{
	{"guard.facts_writable_by_others", `the file with the facts`},
	{"guard.program_writable_by_others", `the programs of Provaset, which Windows starts with full rights`},
	{"guard.ssh_config_writable_by_others", `the settings of the SSH server`},
	{"guard.ssh_key_writable_by_others", `the list of keys of the scan account`},
}

// Tampering returns why nobody can rely on the document at all, or "": somebody without
// the rights of an administrator could have written it.
func (d *Document) Tampering() string {
	var open []string
	for _, g := range guards {
		if yes := (reader{d: d}).known(g.id); yes != nil && *yes {
			open = append(open, g.what)
		}
	}
	if len(open) == 0 {
		return ""
	}
	return "not checked: on the machine, somebody who is no administrator may change " + strings.Join(open, " and ") + ". Run Prepare-ProvasetTarget.ps1 again there"
}

// Gaps names what is missing in the block of the SSH server for the scan account, and what
// nobody knows about the set-up, one sentence each. The document itself is not in doubt.
func (d *Document) Gaps() []string {
	var out []string
	for _, g := range guards {
		if (reader{d: d}).known(g.id) == nil {
			out = append(out, "nobody knows whether only administrators may change "+g.what+": "+reader{d: d}.why(g.id))
		}
	}
	for _, q := range []struct{ id, what string }{
		{"ssh.block_present", "no block for the scan account"},
		{"ssh.force_command", "no program that the account is held to (ForceCommand)"},
		{"ssh.permit_tty_no", "no ban on terminals (PermitTTY no)"},
		{"ssh.tcp_forwarding_no", "no ban on forwarded connections (AllowTcpForwarding no)"},
		{"ssh.only_public_key", "no limit to keys (AuthenticationMethods publickey)"},
	} {
		if yes := (reader{d: d}).known(q.id); yes != nil && !*yes {
			out = append(out, "the settings of the SSH server have "+q.what+". Whoever steals the key of the scanner can do more than read the facts. "+lookAtSetup)
		}
	}
	return out
}
