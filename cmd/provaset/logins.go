package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"provaset/internal/device"
	"provaset/internal/model"
)

const loginsUsage = `usage: provaset logins --config <file> [--forget <target> | --forget-all]

Lists the devices that refused their login. "provaset run" does not ask them again, also after
a restart, so that no account is locked. It asks one again when its secret or its key has changed,
or after --forget. Look at the account on the device first.

--config is the file that "provaset run" is started with. The list is the file
refused-logins.json in content.state_dir.
`

// loginsFile is the list in the state directory. It outlives the service: a container that is
// started again and again would send the same password each time, until the account is locked.
const loginsFile = "refused-logins.json"

type refusedLogin struct {
	Target string    `json:"target"`
	At     time.Time `json:"at"`
	// Login changes with the secret or the key (device.Access.Mark).
	Login string `json:"login"`
}

type refusedList struct {
	Version int            `json:"version"`
	Salt    string         `json:"salt"`
	Refused []refusedLogin `json:"refused"`
}

// logins keeps the list. The file is read each time, so that "provaset logins --forget" works
// while the service runs.
type logins struct {
	path string
	mu   sync.Mutex
	// kept is what could not be written.
	kept []refusedLogin
}

func newLogins(stateDir string) *logins { return &logins{path: filepath.Join(stateDir, loginsFile)} }

func (l *logins) read() (*refusedList, error) {
	list := &refusedList{Version: 1}
	raw, err := readCapped(l.path, maxConfigBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, list); err != nil || list.Version != 1 {
			return nil, fmt.Errorf("%s has another form than this program writes", l.path)
		}
	}
	for _, x := range l.kept {
		if !slices.Contains(list.Refused, x) {
			list.Refused = append(list.Refused, x)
		}
	}
	return list, nil
}

func (l *logins) write(list *refusedList) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	return writeFile(l.path, append(raw, '\n'), 0o600)
}

// check says why a device may not be asked: it refused this login before.
func (l *logins) check(target string, a device.Access) error {
	if !a.LogsIn() {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	list, err := l.read()
	if err != nil {
		return fmt.Errorf("it was not asked, because nobody knows whether it has refused the login before: %w", err)
	}
	i := slices.IndexFunc(list.Refused, func(x refusedLogin) bool { return x.Target == target })
	if i < 0 {
		return nil
	}
	salt, err := hex.DecodeString(list.Salt)
	if x := list.Refused[i]; err != nil || x.Login == "" || x.Login == a.Mark(salt) {
		return fmt.Errorf("it was not asked again, because the device refused the login at %s. Look at the account. Then change the secret, or run \"provaset logins --forget\" for this target", x.At.UTC().Format(time.RFC3339))
	}
	return l.drop(list, func(x refusedLogin) bool { return x.Target == target }) // it has another login now
}

// refused notes that a device refused a login.
func (l *logins) refused(target string, a device.Access, at time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	list, err := l.read()
	if err != nil {
		list = &refusedList{Version: 1}
	}
	salt, bad := hex.DecodeString(list.Salt)
	if bad != nil || len(salt) < 16 {
		salt = make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		list.Salt = hex.EncodeToString(salt)
	}
	x := refusedLogin{Target: target, At: at.UTC().Truncate(time.Second), Login: a.Mark(salt)}
	list.Refused = append(slices.DeleteFunc(list.Refused, func(x refusedLogin) bool { return x.Target == target }), x)
	if err == nil {
		err = l.write(list)
	}
	if err != nil {
		x.Login = "" // the salt is lost with this process, so this one stays until a person clears it
		l.kept = append(l.kept, x)
	}
	return err
}

func (l *logins) drop(list *refusedList, gone func(refusedLogin) bool) error {
	l.kept = slices.DeleteFunc(l.kept, gone)
	list.Refused = slices.DeleteFunc(list.Refused, gone)
	return l.write(list)
}

func (a *app) logins(_ context.Context, args []string) (int, error) {
	fs := newFlags("logins")
	file := fs.String("config", "", "")
	forget := fs.String("forget", "", "")
	all := fs.Bool("forget-all", false, "")
	rest, err := fs.parse(args)
	switch {
	case err != nil:
		return 0, err
	case len(rest) > 0:
		return 0, usagef("unexpected argument %q", rest[0])
	case *file == "":
		return 0, usagef("--config is required")
	case *all && *forget != "":
		return 0, usagef("--forget and --forget-all contradict each other")
	}
	data, err := readCapped(*file, maxConfigBytes)
	if err != nil {
		return 0, err
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return 0, fmt.Errorf("configuration %s: %w", *file, err)
	}
	l := newLogins(cfg.Content.StateDir)
	list, err := l.read()
	if err != nil {
		return 0, err
	}
	n := len(list.Refused)
	if *all || *forget != "" {
		if err := l.drop(list, func(x refusedLogin) bool { return *all || x.Target == *forget }); err != nil {
			return 0, err
		}
		if n -= len(list.Refused); n == 0 && *forget != "" {
			return 0, errors.New("the list has no such target")
		}
		fmt.Fprintf(a.stdout, "%d taken off the list. The next round asks again\n", n)
		return model.ExitOK, nil
	}
	if n == 0 {
		fmt.Fprintln(a.stdout, "no device has refused its login")
	}
	for _, x := range list.Refused {
		fmt.Fprintf(a.stdout, "%s  %s\n", x.At.UTC().Format(time.RFC3339), oneLine(x.Target))
	}
	return model.ExitOK, nil
}
