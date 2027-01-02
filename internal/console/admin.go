package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/auth"
	"provaset/internal/console/core"
	"provaset/internal/console/store"
	"provaset/internal/vercmp"
)

// MasterKeyBytes is the length of a master key.
const MasterKeyBytes = 32

// NewMasterKey returns the contents of a new master key file: the standard
// base64 of 32 random bytes and a line break. "openssl rand -base64 32" makes
// the same.
func NewMasterKey() []byte {
	key := make([]byte, MasterKeyBytes)
	rand.Read(key) // never returns an error
	return append([]byte(base64.StdEncoding.EncodeToString(key)), '\n')
}

// InitFiles are the names that Init makes in its directory.
const (
	InitConfig    = "console.yaml"
	InitMasterKey = "master.key"
	InitTrust     = "trust"
)

// Init writes a master key, a commented configuration and an empty trust
// directory. It never replaces anything: when one of the names exists it
// writes nothing.
func Init(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if strings.ContainsAny(dir, "\"\n\r\\") {
		return fmt.Errorf("%q has a character that does not fit into the configuration file. Choose another directory", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{InitConfig, InitMasterKey, InitTrust} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%s exists already and is not replaced. Nothing was written", filepath.Join(dir, name))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	config, err := configFor(dir)
	if err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dir, InitTrust), 0o755); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{InitMasterKey, NewMasterKey(), 0o600}, {InitConfig, config, 0o644}} {
		if err := writeNew(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeNew(name string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// configFor is Example with the paths of a directory. The comments stay.
func configFor(dir string) ([]byte, error) {
	out := Example
	for _, r := range [][2]string{
		{"data_dir: /data/console", "data_dir: " + quote(filepath.Join(dir, "data"))},
		{"master_key_file: /secrets/console/master.key", "master_key_file: " + quote(filepath.Join(dir, InitMasterKey))},
		{"  trust_dir: /trust", "  trust_dir: " + quote(filepath.Join(dir, InitTrust))},
		{"  state_dir: /data/state", "  state_dir: " + quote(filepath.Join(dir, "state"))},
	} {
		line := []byte("\n" + r[0] + "\n")
		if bytes.Count(out, line) != 1 {
			return nil, fmt.Errorf("the example configuration does not have the line %q once", r[0])
		}
		out = bytes.Replace(out, line, []byte("\n"+r[1]+"\n"), 1)
	}
	return out, nil
}

// quote writes a path as a YAML string. Init has refused the characters that
// would need an escape.
func quote(path string) string { return `"` + path + `"` }

// ConfigForData is a configuration for the two commands that need the data of a
// console and nothing else: Backup and ResetPassword. compose.yaml runs them in
// a container that has no configuration and never sees the master key.
func ConfigForData(dir string) (*Config, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%q is not an absolute path", dir)
	}
	return &Config{DataDir: filepath.Clean(dir)}, nil
}

// Backup writes a consistent copy of the database to a new file. The console
// may be running. The copy does not contain the master key.
//
// The page about the console says when the last one was made. That it could not
// be noted, for example because the data directory belongs to another user, is no
// fault of the backup.
func Backup(ctx context.Context, cfg *Config, output string) error {
	if err := store.Backup(ctx, cfg.DatabaseFile(), output); err != nil {
		return err
	}
	noteBackup(cfg, output, time.Now())
	return nil
}

// ResetPassword gives a user a one-time password and ends all their sessions.
// With codes it also switches their one-time codes off, for somebody who has
// lost the phone and the recovery codes too. The console may be running.
func ResetPassword(ctx context.Context, cfg *Config, opts Options, user string, codes bool) (string, error) {
	if err := hasDatabase(cfg); err != nil {
		return "", err
	}
	var users core.Users
	if cfg.MasterKeyFile == "" { // ConfigForData
		s, err := store.Open(ctx, cfg.DatabaseFile(), store.Options{Now: opts.Now, Compare: vercmp.OfUpdates})
		if err != nil {
			return "", err
		}
		defer s.Close()
		users = auth.NewUsers(auth.Options{Store: s, Now: opts.Now})
	} else {
		c, err := open(ctx, cfg, opts, false)
		if err != nil {
			return "", err
		}
		defer c.Close()
		users = c.parts.services.Users
	}
	by := core.System("command line")
	if off, err := disabled(ctx, users, by, user); err != nil {
		return "", err
	} else if off { // a password for it would be a promise that the sign-in does not keep
		return "", fmt.Errorf("the account %s is disabled, so no password works. An admin can enable it in Settings, Users and teams. The admins are: %s", core.Visible(user, 100), admins(ctx, users, by))
	}
	password, err := users.ResetPassword(ctx, by, user)
	if errors.Is(err, core.ErrNotFound) {
		// Whoever can run this command can read the database as well, and may have
		// forgotten the name too.
		return "", fmt.Errorf("%w The admins are: %s", err, admins(ctx, users, by))
	}
	if err != nil || !codes {
		return password, err
	}
	// A user without codes is what was asked for.
	if err := users.ResetTOTP(ctx, by, user); err != nil && !errors.Is(err, core.ErrConflict) {
		return "", err
	}
	return password, nil
}

// disabled reports whether the account with a name or an id cannot sign in at all.
func disabled(ctx context.Context, users core.Users, p core.Principal, user string) (bool, error) {
	for page := (core.Page{Limit: core.MaxPageSize}); ; {
		list, err := users.List(ctx, p, page)
		if err != nil {
			return false, err
		}
		for _, u := range list.Items {
			if u.ID == user || core.UserNameKey(u.Name) == core.UserNameKey(user) {
				return u.Disabled, nil
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			return false, nil
		}
	}
}

// admins names the users with the role admin, those that are disabled marked.
func admins(ctx context.Context, users core.Users, p core.Principal) string {
	var names []string
	for page := (core.Page{Limit: core.MaxPageSize}); ; {
		list, err := users.List(ctx, p, page)
		if err != nil {
			return "not known"
		}
		for _, u := range list.Items {
			if slices.Contains(u.Roles, core.RoleAdmin) {
				name := core.Visible(u.Name, 100)
				if u.Disabled {
					name += " (disabled)"
				}
				names = append(names, name)
			}
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
	}
	if len(names) == 0 {
		return "nobody, the setup was never finished"
	}
	return strings.Join(names, ", ")
}

// hasDatabase stops a subcommand that would otherwise make an empty database,
// for example because the configuration file is the wrong one.
func hasDatabase(cfg *Config) error {
	if _, err := os.Stat(cfg.DatabaseFile()); err != nil {
		return fmt.Errorf("there is no database of a console in %s: %w", cfg.DataDir, err)
	}
	return nil
}

// RotateMasterKey wraps every stored secret with the key in newKeyFile. The
// console must not be running, because it works with the old key. Afterwards
// master_key_file has to name the new file.
func RotateMasterKey(ctx context.Context, cfg *Config, opts Options, newKeyFile string) (int, error) {
	if err := CheckMasterKeyFile(newKeyFile, cfg.DataDir); err != nil {
		return 0, fmt.Errorf("new key: %w", err)
	}
	if err := hasDatabase(cfg); err != nil {
		return 0, err
	}
	c, err := open(ctx, cfg, opts, true)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.parts.vault.Rotate(ctx, c.store, newKeyFile)
}
