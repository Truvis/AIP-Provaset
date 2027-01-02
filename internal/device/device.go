// Package device asks network systems, hypervisors and other appliances for their name
// and version. It holds the ways in and nothing about flaws: what a version means is
// decided by the rows of the maker (package makers), the same for every way.
//
// This file has the frame. Each way in is a file of its own that adds one entry to ways
// (docs/PLATFORMS.md section 5.5 says how). The rules hold for all of them:
//
//   - Only questions from a closed table in the code. Nothing from the content, from the
//     configuration or from an answer of the device becomes a command, an address or an
//     object. There is no code that could write.
//   - One connection per device and one login attempt per scan. An answer has a limit in
//     size and in time. More than that is an error, and an error means "not known".
//   - No secret is sent before a person has approved the identity of the device, and none
//     stands in a fact, an error text or a log, also when the device sends it back (hide.go).
//   - What the device says is data. A version that does not fit the scheme of its system
//     is unknown with the reason, and never the nearest one that would fit.
package device

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"provaset/internal/model"
)

// Way is one way of asking devices.
type Way struct {
	// Prefix is how its targets begin, "snmp://" or "api+vsphere://".
	Prefix string
	// Transport is the word for the report, one of the Transport constants of model.
	Transport string
	// Check looks at the form of a target without a connection. The error repeats no
	// secret that somebody typed into the target.
	Check func(target string) error
	// Uses says what of an Access the way needs. Anything else in the list of a person is
	// a mistake, and an entry with it is refused: a password that is not needed is a risk.
	Uses Uses
	// Read asks the device. It fills the facts with Facts.SetDevice, and names with
	// AddUnknown what it could not find out. An error is for a device that gave no usable
	// answer at all: the target has failed then.
	Read func(ctx context.Context, target string, o Options) (*model.Facts, error)
}

// Uses is what a way takes from an Access.
type Uses struct {
	Certificate, HostKey, SNMP, Password bool
}

// takes checks that an access has nothing that the way does not use.
func (w *Way) takes(a *Access) error {
	for _, c := range []struct {
		there, used bool
		what        string
	}{
		{a.certified(), w.Uses.Certificate, "a certificate"},
		{len(a.HostKeys) > 0 || a.Key != nil, w.Uses.HostKey, "a host key or a key file"},
		{len(a.Engine) > 0 || a.Auth != "" || a.Privacy != "" || !a.AuthSecret.Empty() || !a.PrivacySecret.Empty(), w.Uses.SNMP, "an engine id or a secret of SNMP"},
		{!a.Password.Empty(), w.Uses.Password, "a password"},
	} {
		if c.there && !c.used {
			return fmt.Errorf("%s:// needs no such thing as %s", strings.TrimSuffix(w.Prefix, "://"), c.what)
		}
	}
	return nil
}

// Options is what a way may need besides the target.
type Options struct {
	// Warn receives warnings, one line each. It is never nil in Read.
	Warn io.Writer
	// Access tells what a person has allowed for a target: the approved identity and the
	// secrets. Nil means that nobody has approved anything. An error ends the scan of the
	// target. It never holds a secret.
	Access func(target string) (Access, error)
	// Dial opens a connection, "tcp" or "udp". Nil means the one of the system. The console
	// limits here where a scan may go.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// ways is the table.
var ways = table()

func table() []Way {
	out := []Way{vsphereWay, snmpWay, upnpWay, webWay("api+epmm"), webWay("api+fmc")}
	for _, name := range shellNames {
		out = append(out, shellWay(name))
	}
	return out
}

const second = time.Second

// now is the clock, for the tests.
var now = time.Now

// ReplaceWays puts other ways in the place of the table and returns the function that
// puts them back. It is for tests of the packages that scan.
func ReplaceWays(other []Way) (undo func()) {
	was := ways
	ways = other
	return func() { ways = was }
}

func find(target string) *Way {
	for i := range ways {
		if strings.HasPrefix(target, ways[i].Prefix) {
			return &ways[i]
		}
	}
	return nil
}

// Understands reports whether a target belongs to one of the ways.
func Understands(target string) bool { return find(target) != nil }

// Forms returns the beginnings of the targets, for a message about a target that nobody
// understands.
func Forms() []string {
	var out []string
	for _, w := range ways {
		out = append(out, w.Prefix)
	}
	return out
}

// Transport names the way for the report.
func Transport(target string) string {
	if w := find(target); w != nil {
		return w.Transport
	}
	return ""
}

// CheckTarget checks the form of a target that Understands accepts.
func CheckTarget(target string) error {
	w := find(target)
	if w == nil {
		return errors.New("no way in is known for the target")
	}
	return w.Check(target)
}

// Read asks a device and checks what the way made of the answer: a reader that forgets a
// part fails here, and not in a report that looks better than it is.
func Read(ctx context.Context, target string, o Options) (*model.Facts, error) {
	w := find(target)
	if w == nil {
		return nil, errors.New("no way in is known for the target")
	}
	if o.Warn == nil {
		o.Warn = io.Discard
	}
	f, err := hiding(ctx, target, o, w.Read)
	if err != nil {
		return nil, err
	}
	switch {
	case f == nil || f.Device == nil || f.OS == nil || f.Target == nil || f.OS.ID != f.Device.System:
		return nil, errors.New("the reader did not say what the device is")
	case f.OS.VersionID == "" && !f.IsUnknown("device.version") && !f.IsUnknown("device"):
		return nil, fmt.Errorf("the reader has no version of %s and does not say why", f.Device.System)
	}
	f.Normalize()
	return f, nil
}
