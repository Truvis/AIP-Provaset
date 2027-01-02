package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"provaset/internal/console/vault"
)

// keyDigest stands in the data directory of a deployed console and names its
// master key without telling it. The container that makes the backups cannot
// read the key and has to say which one a backup belongs to.
const keyDigest = "master-key.sha256"

// firstKey makes sure that a deployed console has a master key before anything
// needs one: the one that somebody has given, or a new one. It reports whether
// it has made one.
//
// It never makes a key for a database that is there already: nothing in that
// could be opened with it, and the message about the lost key would be gone.
func (c *Config) firstKey() (made bool, err error) {
	if c.deployed == nil || c.deployed.keyMounted {
		return false, nil
	}
	if _, err := os.Lstat(c.MasterKeyFile); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	key := []byte(c.deployed.key + "\n")
	if c.deployed.key == "" {
		if _, err := os.Lstat(c.DatabaseFile()); err == nil {
			return false, fmt.Errorf("the master key is gone: there is a database and no %s. Put your copy of the key into %s and deploy again. Without it the stored logins cannot be read", c.MasterKeyFile, EnvMasterKey)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		key, made = NewMasterKey(), true
	}
	if err := writeNew(c.MasterKeyFile, key, 0o600); err != nil {
		return false, fmt.Errorf("the master key could not be written: %w", err)
	}
	if err := vault.CheckKeyFile(c.MasterKeyFile); err != nil { // one that was mistyped must not stay
		return false, errors.Join(fmt.Errorf("%s: %w", EnvMasterKey, err), os.Remove(c.MasterKeyFile))
	}
	return made, nil
}

// givenKey compares the key of the variable with the one that is stored. When
// it is another one, the one that opens the database counts: after a restore on
// a new machine that is the one somebody has just typed. The one of before stays
// beside it.
func (c *Console) givenKey(ctx context.Context) error {
	d := c.cfg.deployed
	if d == nil || d.keyMounted || d.key == "" {
		return nil
	}
	file := c.cfg.MasterKeyFile
	stored, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(stored)) == d.key {
		return nil
	}
	given := file + ".given"
	if err := os.Remove(given); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNew(given, []byte(d.key+"\n"), 0o600); err != nil {
		return err
	}
	if err := vault.Fits(ctx, given, c.store); err != nil {
		return errors.Join(fmt.Errorf("the key in %s is not the one of this console. The one in its volume was not changed. Take the variable out, or put the right key in. What the check said: %w", EnvMasterKey, err), os.Remove(given))
	}
	if err := os.Rename(file, file+".until-"+stampOf(c.opts.Now())); err != nil {
		return err
	}
	if err := os.Rename(given, file); err != nil {
		return err
	}
	c.log.Warn("the master key in " + EnvMasterKey + " opens this database, and the stored one does not. It is the master key from now on")
	return nil
}

// noteKey writes the digest of the master key for the backups. Spaces do not
// count, as in scripts/lib/backup.sh.
func (c *Config) noteKey() error {
	if c.deployed == nil {
		return nil
	}
	key, err := os.ReadFile(c.MasterKeyFile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bytes.Join(bytes.Fields(key), nil))
	clear(key)
	return replaceFile(filepath.Join(c.DataDir, keyDigest), []byte(hex.EncodeToString(sum[:])+"\n"))
}

// keyNotice is for the log of a console that has just made its master key.
func keyNotice(file string) string {
	return "This console has made its master key. It opens the logins that the console stores, no backup contains it, and nobody\n" +
		"can make it again. Keep a copy in your password manager. It is the file " + filepath.Base(file) + " in the volume that ends in master-key:\n" +
		"  docker compose cp console:" + file + " ."
}

// stampOf is for file names.
func stampOf(t time.Time) string { return t.UTC().Format("20060102T150405Z") }
