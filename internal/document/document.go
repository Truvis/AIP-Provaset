// Package document reads the recorded answers of one machine: a JSON file that
// a script on the machine wrote (docs/PLATFORMS.md section 2.2, "Document").
//
// The file is input from outside. A machine that somebody has taken over can
// write anything into it, so everything is checked: the size, the form, the
// name of every question, and the form of every answer. A question that is not
// in the table does not exist. Nothing in a document is ever used as a path, a
// command or an address.
//
// An answer has a state. "missing" is a fact: the setting is not there.
// "refused" and "failed" mean that nobody knows.
package document

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

const (
	// MaxBytes is the largest document.
	MaxBytes = 16 << 20
	// MaxAge is how old a document may be to say something about today.
	MaxAge = 7 * 24 * time.Hour
	// maxAhead is how far the clock of a machine may be in front of ours.
	maxAhead = 26 * time.Hour

	kind          = "provaset-facts"
	formatVersion = "1.0"
	prefix        = "facts:"
	extension     = ".json"
)

// Ways in which the account was signed in.
const (
	ThroughConsole = "console"
	ThroughSSH     = "ssh"
)

// States of an answer.
const (
	StateOK      = "ok"
	StateMissing = "missing"
	StateRefused = "refused"
	StateFailed  = "failed"
)

// Document is one recorded file.
type Document struct {
	Kind          string    `json:"kind"`
	SchemaVersion string    `json:"schema_version"`
	Family        string    `json:"family"`
	Recorder      Recorder  `json:"recorder"`
	CollectedAt   time.Time `json:"collected_at"`
	// Account says with which rights the questions were asked: administrator,
	// standard or system.
	Account string `json:"account"`
	// Through is how the account was signed in: console or ssh.
	Through string `json:"through"`
	// Test names the step of docs/WINDOWS_TESTING.md, "" for a file that is
	// no part of a test.
	Test string `json:"test,omitempty"`
	// Replaced counts names and addresses that the recorder took out.
	Replaced int `json:"replaced,omitempty"`
	// HostKeys are the public host keys of the SSH server of the machine, as in the
	// first two words of ssh_host_ed25519_key.pub. They say of which machine the
	// answers are (machine.go). Only the reader writes them, never the recorder.
	HostKeys []string          `json:"host_keys,omitempty"`
	Answers  map[string]Answer `json:"answers"`
}

// Recorder is the script that wrote the file.
type Recorder struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Answer is what the machine said to one question.
type Answer struct {
	State string `json:"state"`
	// Value has the form that the table gives the question. Only with StateOK.
	Value jsontext.Value `json:"value,omitempty"`
	// Why is the type of the error, one word. Never its text, which can hold
	// names.
	Why string `json:"why,omitempty"`
}

var (
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	wordRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]{0,79}$`)
	versionRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){1,2}$`)
	strict    = json.JoinOptions(json.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
)

// Understands reports whether a target names a recorded document.
func Understands(target string) bool { return strings.HasPrefix(target, prefix) }

// Name returns the name in a target "facts:<name>". The name is one file in the
// directory of recorded documents and never a path.
func Name(target string) (string, error) {
	name := strings.TrimPrefix(target, prefix)
	if !Understands(target) || !nameRE.MatchString(name) || strings.Contains(name, "..") {
		return "", errors.New("expected facts:<name>, where <name> is the name of a recorded file without its ending: letters, digits, dot, dash and underscore")
	}
	return strings.TrimSuffix(name, extension), nil
}

// Open reads the document of a target from a directory.
func Open(dir, target string) (*Document, error) {
	name, err := Name(target)
	if err != nil {
		return nil, err
	}
	if dir == "" {
		return nil, errors.New("no directory with recorded files is given (--facts-dir)")
	}
	root, err := os.OpenRoot(dir) // a link cannot lead out of it
	if err != nil {
		return nil, fmt.Errorf("the directory with recorded files: %w", err)
	}
	defer root.Close()
	info, err := root.Stat(name + extension)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no recorded file %s%s", name, extension)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s%s is no ordinary file", name, extension)
	}
	f, err := root.Open(name + extension)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse checks a document in full. A file with one answer of a wrong form is
// refused as a whole: it was not written by the recorder of this version, or
// somebody has changed it.
func Parse(raw []byte) (*Document, error) {
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("the file is larger than %d MB", MaxBytes>>20)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // an editor on Windows adds it
	var d Document
	if err := json.Unmarshal(raw, &d, strict); err != nil {
		return nil, fmt.Errorf("the file does not have the form of a recorded document: %w", err)
	}
	switch {
	case d.Kind != kind:
		return nil, errors.New("the file is no recorded document of Provaset")
	case d.SchemaVersion != formatVersion:
		return nil, fmt.Errorf("the file has format %.20q, and this version reads %s", d.SchemaVersion, formatVersion)
	case d.Family != model.FamilyWindows:
		return nil, fmt.Errorf("the family %.40q is not known", d.Family)
	case !wordRE.MatchString(d.Recorder.Name) || !versionRE.MatchString(d.Recorder.Version):
		return nil, errors.New("the name or the version of the recorder is missing")
	case d.CollectedAt.IsZero():
		return nil, errors.New("the time of the recording is missing")
	case d.Account != "administrator" && d.Account != "standard" && d.Account != "system":
		return nil, fmt.Errorf("the account %.40q is not known", d.Account)
	case d.Through != ThroughConsole && d.Through != ThroughSSH:
		return nil, fmt.Errorf("the way %.40q is not known", d.Through)
	case d.Test != "" && !nameRE.MatchString(d.Test):
		return nil, errors.New("the name of the test is not usable")
	case d.Replaced < 0 || len(d.Answers) == 0:
		return nil, errors.New("the file holds no answers")
	case len(d.HostKeys) > maxHostKeys || slices.ContainsFunc(d.HostKeys, func(k string) bool { return len(k) > maxHostKey || !hostKeyRE.MatchString(k) }):
		return nil, errors.New("the host keys do not have the form of host keys")
	}
	for id, a := range d.Answers {
		q, ok := questions[id]
		if !ok {
			return nil, fmt.Errorf("the file answers %.80q, which this version does not ask", id)
		}
		if err := a.check(q); err != nil {
			return nil, fmt.Errorf("the answer to %s: %w", id, err)
		}
	}
	return &d, nil
}

func (a Answer) check(q question) error {
	if a.Why != "" && !wordRE.MatchString(a.Why) {
		return errors.New("the reason is not one word")
	}
	switch a.State {
	case StateOK:
		if len(a.Value) == 0 || a.Why != "" {
			return errors.New("it says ok and has no value")
		}
		return q.form(a.Value)
	case StateMissing, StateRefused, StateFailed:
		if len(a.Value) != 0 {
			return fmt.Errorf("it says %s and has a value", a.State)
		}
		return nil
	}
	return fmt.Errorf("the state %.20q is not known", a.State)
}

// Stale returns why a document says nothing about today, or "".
func (d *Document) Stale(now time.Time, maxAge time.Duration) string {
	at := d.CollectedAt.UTC().Format(time.RFC3339)
	switch age := now.Sub(d.CollectedAt); {
	case age > maxAge:
		return fmt.Sprintf("not checked: the facts are from %s, %d days old. Record them again", at, int(age/(24*time.Hour)))
	case age < -maxAhead:
		return fmt.Sprintf("not checked: the facts are from %s, which is in the future. The clock of the machine or of the scanner is wrong", at)
	}
	return ""
}
