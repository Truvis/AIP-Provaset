package console

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"provaset/internal/console/vault"
	"provaset/internal/content"
)

// CheckEnvironment looks at the files and directories that the configuration
// names. The console runs it at start and refuses to start with a problem.
// "provaset console check-config" runs it too. It changes nothing.
//
// Warnings are things that work and that somebody should know.
func (c *Config) CheckEnvironment() (warnings []string, err error) {
	var problems Problems
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	warn := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }

	if err := c.checkKeyPlace(); err != nil {
		problem("master_key_file: %v", err)
	} else if err := vault.CheckKeyFile(c.MasterKeyFile); err != nil {
		problem("master_key_file: %v", err)
	}
	if fi, err := os.Stat(c.DataDir); err == nil {
		if !fi.IsDir() {
			problem("data_dir: %s is not a directory", c.DataDir)
		} else if fi.Mode().Perm()&0o007 != 0 {
			problem("data_dir: every user of the machine can open %s (mode %04o). Run: chmod o-rwx %s", c.DataDir, fi.Mode().Perm(), c.DataDir)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		problem("data_dir: %v", err)
	}
	if c.Server.CertFile != "" {
		if _, err := tls.LoadX509KeyPair(c.Server.CertFile, c.Server.KeyFile); err != nil {
			problem("server.tls: %v", err)
		} else if fi, err := os.Stat(c.Server.KeyFile); err == nil && fi.Mode().Perm()&0o007 != 0 {
			problem("server.tls.key_file: every user of the machine can read %s (mode %04o)", c.Server.KeyFile, fi.Mode().Perm())
		}
	}
	if keys, err := content.LoadTrust(c.Content.TrustDir); err != nil {
		problem("content.trust_dir: %v", err)
	} else if len(keys) == 0 {
		problem("content.trust_dir: %s has no public key. Put the key of your content publisher there, as <key id>.json", c.Content.TrustDir)
	}
	if strings.Contains(c.Content.Source, "/OWNER/REPO/") {
		problem("content.source still has the placeholder OWNER/REPO. Name the repository that publishes your detection content")
	}
	if c.ReviewDir != "" {
		if fi, err := os.Stat(c.ReviewDir); err != nil {
			problem("review.dir: %v", err)
		} else if !fi.IsDir() {
			problem("review.dir: %s is not a directory", c.ReviewDir)
		}
	}
	for _, m := range c.Mounts {
		if fi, err := os.Stat(m.Path); err != nil || !fi.IsDir() {
			warn("mounts: %s (%s) is not a directory right now. Machines that use it cannot be scanned", m.Name, m.Path)
		}
	}
	for _, p := range c.Network.Allowed {
		if p.Bits() == 0 {
			warn("network.allowed_networks: %s lets the console connect to every address. Name your own networks", p)
		}
	}
	for _, p := range c.Network.Notification {
		if p.Bits() == 0 {
			warn("network.notification_networks: %s lets an admin send notices to every address. Name the networks of your mail server and webhooks when you know them", p)
		}
	}
	if c.deployed != nil {
		for i := range problems {
			problems[i] = inVariables(problems[i])
		}
		for i := range warnings {
			warnings[i] = inVariables(warnings[i])
		}
	}
	if len(problems) > 0 {
		return warnings, problems
	}
	return warnings, nil
}

// checkKeyPlace is CheckMasterKeyFile for this configuration. A secret of Docker
// has the mode 0444 and is seen by this container alone, so its mode says nothing.
func (c *Config) checkKeyPlace() error {
	if c.deployed == nil || !c.deployed.keyMounted {
		return CheckMasterKeyFile(c.MasterKeyFile, c.DataDir)
	}
	if fi, err := os.Stat(c.MasterKeyFile); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", c.MasterKeyFile)
	}
	if inside(c.MasterKeyFile, c.DataDir) {
		return fmt.Errorf("%s lies inside the data of the console. Keep it elsewhere", c.MasterKeyFile)
	}
	return nil
}

// CheckMasterKeyFile checks where the master key lies and who can read it. It
// must be a file outside the data directory, also after symbolic links are
// followed, and readable by its owner only. internal/console/vault checks what
// is in it.
func CheckMasterKeyFile(file, dataDir string) error {
	real, err := filepath.EvalSymlinks(file)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s does not exist. \"provaset console init\" makes a new key. If this console had one before, put that one back: stored secrets cannot be read without it", file)
	}
	if err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", file)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("%s can be read or changed by others (mode %04o). Run: chmod 600 %s", file, mode, file)
	}
	if data, err := filepath.EvalSymlinks(dataDir); err == nil {
		dataDir = data
	}
	if inside(real, dataDir) {
		return fmt.Errorf("%s lies inside data_dir. Keep it elsewhere, so that a copy of the data does not include the key", file)
	}
	return nil
}
