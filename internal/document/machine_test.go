package document

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/collect/windowstest"
)

const aKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlayedPlayedPlayedPlayedPlayedPlayedPlay"

var sentAt = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

func played(t *testing.T, at time.Time, change func(doc, answers map[string]any)) string {
	t.Helper()
	text, err := windowstest.Document("testdata/windows-11-26h2-standard.json", at, []string{aKey}, change)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestTheOneDocumentOfAnAnswer(t *testing.T) {
	word, once := Word()
	if other, _ := Word(); other == word || !strings.HasPrefix(word, "facts-") || len(once) != 32 {
		t.Fatalf("%q %q", word, other)
	}
	d, sent, err := Unwrap([]byte(windowstest.Send(word, played(t, sentAt.Add(-time.Hour), nil), sentAt)), 0, once)
	if err != nil {
		t.Fatal(err)
	}
	if !sent.Clock.Equal(sentAt) || sent.Failed != "" || d.Through != ThroughSSH || d.Account != "system" || !slices.Equal(d.HostKeys, []string{aKey}) || len(d.Answers) < 50 {
		t.Errorf("%+v %+v", sent, d)
	}
	if why := d.Doubt(aKey, sent.Clock, sentAt.Add(time.Minute), 0); why != "" {
		t.Error(why)
	}
	if d.Tampering() != "" || len(d.Gaps()) != 0 {
		t.Error(d.Tampering(), d.Gaps())
	}
}

func TestAnswersThatAreNoDocument(t *testing.T) {
	word, once := Word()
	good := windowstest.Send(word, played(t, sentAt.Add(-time.Hour), nil), sentAt)
	other, _ := Word()
	line := func(n int) string { return strings.SplitAfter(good, "\n")[n] }
	for name, c := range map[string]struct {
		text   string
		status int
		kind   error
		want   string
	}{
		"nothing":                          {"", 0, ErrNoDocument, "answered nothing"},
		"blank lines":                      {"\r\n\r\n", 0, ErrNoDocument, "answered nothing"},
		"an error text and no answer":      {"", 1, ErrOpenAccount, "taken for a command"},
		"no status and no answer":          {"", -1, ErrOpenAccount, "did not start"},
		"a prompt of cmd":                  {"Microsoft Windows [Version 10.0.26100.1]\r\n(c) Microsoft Corporation.\r\n\r\nC:\\Users\\erika.mustermann>", 0, ErrOpenAccount, "command line of Windows"},
		"a prompt of sshd":                 {"provaset@PC-77 C:\\Users\\provaset>", 0, ErrOpenAccount, "command line of Windows"},
		"a prompt of PowerShell":           {"Windows PowerShell\r\n\r\nPS C:\\Users\\provaset> ", 0, ErrOpenAccount, "command line of Windows"},
		"another program":                  {"hello erika.mustermann\r\n", 0, ErrOpenAccount, "another program answered"},
		"the program was not asked":        {"-----PROVASET REFUSED-----\r\n", 3, ErrBadAnswer, "did not get the question"},
		"no facts yet":                     {"-----PROVASET FAILED NoFacts-----\r\n", 2, ErrNoDocument, "written nothing yet"},
		"no right to read":                 {"-----PROVASET FAILED NotAllowed-----\r\n", 2, ErrNoDocument, "may not read"},
		"facts that others may change":     {"-----PROVASET FAILED Writable-----\r\n", 2, ErrBadAnswer, "somebody who is no administrator may change the file with the facts"},
		"another error":                    {"-----PROVASET FAILED OutOfMemoryException-----\r\n", 2, ErrNoDocument, "the error OutOfMemoryException"},
		"a set-up of a test":               {"-----BEGIN PROVASET FACTS-----\r\n{}\r\n-----END PROVASET FACTS-----\r\n", 0, ErrBadAnswer, "from another version"},
		"a set-up of the first version":    {strings.Replace(strings.Replace(good, "FACTS 2", "FACTS 1", 1), "Z ok-----", "Z-----", 1), 0, ErrBadAnswer, "from another version"},
		"a word of nobody's list":          {strings.Replace(good, "Z ok-----", "Z erika.mustermann-----", 1), 0, ErrBadAnswer, "from another version"},
		"a stored answer":                  {windowstest.Send(other, "{}", sentAt), 0, ErrBadAnswer, "another question"},
		"the last line of another":         {strings.Replace(good, "END PROVASET FACTS "+once, "END PROVASET FACTS "+other[6:], 1), 0, ErrBadAnswer, "last line was made for another"},
		"two documents":                    {good + good, 0, ErrBadAnswer, "more than one document"},
		"cut off":                          {good[:len(good)/2], 0, ErrBadAnswer, "cut off"},
		"only the first line":              {line(0), 0, ErrBadAnswer, "cut off"},
		"a text in front":                  {"Welcome erika.mustermann\r\n" + good, 0, ErrBadAnswer, "in front of the document"},
		"a text behind":                    {good + "bye\r\n", 0, ErrBadAnswer, "behind the document"},
		"an error behind":                  {good, 1, ErrBadAnswer, "ended with an error"},
		"a time that does not exist":       {strings.Replace(good, "2026-12-26T12:00:00Z ok-----", "2026-13-26T12:00:00Z ok-----", 1), 0, ErrBadAnswer, "no time that exists"},
		"a letter changed in the document": {strings.Replace(good, `"os.ubr"`, `"os.erika.mustermann"`, 1), 0, ErrBadAnswer, "does not ask"},
		"too large":                        {strings.Repeat("x", MaxAnswer+1), 0, ErrBadAnswer, "larger than 16 MB"},
	} {
		d, _, err := Unwrap([]byte(c.text), c.status, once)
		if d != nil || !errors.Is(err, c.kind) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name != "a letter changed in the document" && strings.Contains(err.Error(), "mustermann") {
			t.Errorf("%s: the error repeats what the machine said: %v", name, err)
		}
	}
}

func TestADocumentOfAnotherTimeOrMachine(t *testing.T) {
	word, once := Word()
	for name, c := range map[string]struct {
		written, sent, now time.Time
		change             func(doc, answers map[string]any)
		key, want          string
	}{
		"of another machine":                            {sentAt, sentAt, sentAt, nil, strings.Replace(aKey, "Played", "Copied", 1), "other host keys"},
		"of a scan without key":                         {sentAt, sentAt, sentAt, nil, "", "other host keys"},
		"of nobody knows which":                         {sentAt, sentAt, sentAt, func(d, _ map[string]any) { delete(d, "host_keys") }, aKey, "do not say of which machine"},
		"of an ordinary account":                        {sentAt, sentAt, sentAt, func(d, _ map[string]any) { d["account"] = "standard" }, aKey, "ordinary account"},
		"27 hours old":                                  {sentAt.Add(-27 * time.Hour), sentAt, sentAt, nil, aKey, "27 hours old"},
		"27 hours old, with a clock that runs in front": {sentAt.Add(13 * time.Hour), sentAt.Add(40 * time.Hour), sentAt, nil, aKey, "27 hours old"},
		"from the future":                               {sentAt.Add(time.Hour), sentAt, sentAt, nil, aKey, "set back"},
		"of a machine whose clock is years behind":      {sentAt.AddDate(-2, 0, 0), sentAt.AddDate(-2, 0, 0), sentAt, nil, aKey, "days old"},
		"of a machine whose clock is far in front":      {sentAt.AddDate(0, 0, 3), sentAt.AddDate(0, 0, 3), sentAt, nil, aKey, "in the future"},
		"25 hours old, on a machine that was asleep":    {sentAt.Add(-25 * time.Hour), sentAt, sentAt, nil, aKey, ""},
		"10 hours old, on a server":                     {sentAt.Add(-10 * time.Hour), sentAt, sentAt, onServer, aKey, "10 hours old"},
		"10 hours old, on nobody knows what":            {sentAt.Add(-10 * time.Hour), sentAt, sentAt, func(_, a map[string]any) { a["os.installation"] = map[string]any{"state": "missing"} }, aKey, "10 hours old"},
		"8 hours old, on a server":                      {sentAt.Add(-8 * time.Hour), sentAt, sentAt, onServer, aKey, ""},
	} {
		d, sent, err := Unwrap([]byte(windowstest.Send(word, played(t, c.written, c.change), c.sent)), 0, once)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if why := d.Doubt(c.key, sent.Clock, c.now, 0); (why == "") != (c.want == "") || !strings.Contains(why, c.want) {
			t.Errorf("%s: %q", name, why)
		}
	}
	// A person can allow more.
	d, sent, err := Unwrap([]byte(windowstest.Send(word, played(t, sentAt.Add(-10*time.Hour), onServer), sentAt)), 0, once)
	if err != nil || d.Doubt(aKey, sent.Clock, sentAt, 20*time.Hour) != "" {
		t.Error(err)
	}
	if Clock(sentAt, sentAt.Add(5*time.Minute)) != "" || !strings.Contains(Clock(sentAt.Add(3*time.Hour), sentAt), "3h0m0s") {
		t.Error("the clock")
	}
}

func onServer(_, answers map[string]any) {
	answers["os.installation"] = map[string]any{"state": "ok", "value": "Server Core"}
}

// A machine that can no longer read itself gives its last good document. The report says it, and never
// that new facts come every four hours.
func TestWhatTheMachineSaysAboutItsLastReading(t *testing.T) {
	word, once := Word()
	for name, c := range map[string]struct {
		age  time.Duration
		last string
		want string
		not  string
	}{
		"all is well":             {3 * time.Hour, "ok", "writes new ones every four hours", "could not"},
		"the last reading failed": {3 * time.Hour, "ManagementException", "could not read itself the last time (ManagementException)", "writes new ones"},
		"since yesterday":         {25 * time.Hour, "OutOfMemoryException", "could not read itself the last time (OutOfMemoryException)", "writes new ones"},
		"a night in sleep":        {10 * time.Hour, "ok", "more than one reading is missing", "writes new ones"},
	} {
		d, sent, err := Unwrap([]byte(windowstest.SendAfter(word, played(t, sentAt.Add(-c.age), nil), sentAt, c.last)), 0, once)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if said := d.Told(sent); !strings.Contains(said, c.want) || strings.Contains(said, c.not) || !strings.Contains(said, "the machine wrote its facts on 2026-12-2") {
			t.Errorf("%s: %s", name, said)
		}
	}
}

func TestASetUpThatOthersCanChange(t *testing.T) {
	word, once := Word()
	state := func(id string, a any) *Document {
		d, _, err := Unwrap([]byte(windowstest.Send(word, played(t, sentAt, func(_, answers map[string]any) { answers[id] = a }), sentAt)), 0, once)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, g := range guards {
		if why := state(g.id, map[string]any{"state": "ok", "value": true}).Tampering(); !strings.Contains(why, g.what) {
			t.Errorf("%s: %q", g.id, why)
		}
		d := state(g.id, map[string]any{"state": "refused", "why": "AccessDenied"})
		if gaps := d.Gaps(); d.Tampering() != "" || len(gaps) != 1 || !strings.Contains(gaps[0], "nobody knows") {
			t.Errorf("%s: %q %q", g.id, d.Tampering(), gaps)
		}
	}
	if gaps := state("ssh.permit_tty_no", map[string]any{"state": "ok", "value": false}).Gaps(); len(gaps) != 1 || !strings.Contains(gaps[0], "PermitTTY no") {
		t.Error(gaps)
	}
}

func TestHostKeysOfADocument(t *testing.T) {
	for _, bad := range []any{[]string{"ssh-ed25519"}, []string{"ssh-dss AAAAB3NzaC1kc3MAAACBAAAA"}, []string{aKey + " SYSTEM@PC-77"}, []string{aKey + "\n"}, []string{"ssh-rsa " + strings.Repeat("A", 1500)}, slices.Repeat([]string{aKey}, 9), "x"} {
		if _, err := Parse([]byte(played(t, sentAt, func(d, _ map[string]any) { d["host_keys"] = bad }))); err == nil {
			t.Errorf("%.60v is taken", bad)
		}
	}
}
