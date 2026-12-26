package device

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"provaset/internal/snmp"
)

// The file that "provaset scan --devices" and "provaset run" read. It says for each
// device which identity a person has approved and where the secrets lie. It holds no
// secret itself: every one is a file of its own. examples/devices.yaml explains the keys.

// accessFile is the whole file.
type accessFile struct {
	Version int           `yaml:"version"`
	Devices []accessEntry `yaml:"devices"`
}

type accessEntry struct {
	Target         string   `yaml:"target"`
	Certificates   textList `yaml:"certificate"`
	Authority      string   `yaml:"certificate_authority"`
	HostKeys       textList `yaml:"host_key"`
	Engine         string   `yaml:"engine_id"`
	Auth           string   `yaml:"auth"`
	Privacy        string   `yaml:"privacy"`
	AuthSecret     string   `yaml:"auth_secret_file"`
	PrivacySecret  string   `yaml:"privacy_secret_file"`
	Password       string   `yaml:"password_file"`
	PrivateKeyFile string   `yaml:"key_file"`
}

// textList is one text or a list of them: a device can have two approved keys while its
// certificate is being renewed.
type textList []string

func (l *textList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = textList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return fmt.Errorf("line %d: want one text or a list of them", n.Line)
	}
	*l = list
	return nil
}

const (
	maxAccessFile = 1 << 20
	maxSecretFile = 16 << 10
	// shortSecret is where a warning begins. A device that lies can collect a checksum made
	// with a secret of SNMP and try words at home (RFC 3414 section 11.2).
	shortSecret = 20
	leastSecret = 8 // RFC 3414 section 11.2
)

// ReadAccess reads the file and every secret that it names. The result answers for
// Options.Access: a target that is not in the file is a device that nobody has approved.
func ReadAccess(path string, warn io.Writer) (func(target string) (Access, error), error) {
	raw, err := readLimited(path, maxAccessFile)
	if err != nil {
		return nil, err
	}
	var file accessFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s is empty", path)
		}
		return nil, fmt.Errorf("%s: %s", path, quotedRE.ReplaceAllString(err.Error(), "a value"))
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s holds more than one YAML document", path)
	}
	if file.Version != 1 {
		return nil, fmt.Errorf("%s: version must be 1", path)
	}
	out := map[string]Access{}
	var passwords []Secret
	for i, e := range file.Devices {
		a, err := e.access(filepath.Dir(path), warn)
		if err != nil {
			return nil, fmt.Errorf("%s, device %d: %w", path, i+1, err)
		}
		if _, twice := out[e.Target]; twice {
			return nil, fmt.Errorf("%s, device %d: the target is there twice", path, i+1)
		}
		if !a.Password.Empty() {
			for _, other := range passwords {
				if subtle.ConstantTimeCompare(other.bytes(), a.Password.bytes()) == 1 {
					return nil, fmt.Errorf("%s, device %d: another device has the same password. Whoever takes over one of them could log in to the other. Give each device a password of its own", path, i+1)
				}
			}
			passwords = append(passwords, a.Password)
		}
		out[e.Target] = a
	}
	return func(target string) (Access, error) { return out[target], nil }, nil
}

func (e *accessEntry) access(dir string, warn io.Writer) (a Access, err error) {
	if !Understands(e.Target) {
		return a, fmt.Errorf("the target is no device. It begins with one of %s", strings.Join(Forms(), ", "))
	}
	if err := CheckTarget(e.Target); err != nil {
		return a, err
	}
	for _, pin := range e.Certificates {
		if err := checkPin(pin); err != nil {
			return a, fmt.Errorf("certificate: %w", err)
		}
		a.Keys = append(a.Keys, pin)
	}
	for _, print := range e.HostKeys {
		if err := checkHostKey(print); err != nil {
			return a, fmt.Errorf("host_key: %w", err)
		}
		a.HostKeys = append(a.HostKeys, print)
	}
	if e.Engine != "" {
		if a.Engine, err = parseEngine(e.Engine); err != nil {
			return a, fmt.Errorf("engine_id: %w", err)
		}
	}
	if e.Authority != "" {
		raw, err := readLimited(within(dir, e.Authority), maxAccessFile)
		if err != nil {
			return a, err
		}
		if a.Authority = x509.NewCertPool(); !a.Authority.AppendCertsFromPEM(raw) {
			return a, fmt.Errorf("certificate_authority: %s holds no certificate", e.Authority)
		}
	}
	if a.Auth, a.Privacy = e.Auth, e.Privacy; e.Auth != "" || e.Privacy != "" {
		if err := snmp.CheckAlgorithms(e.Auth, e.Privacy); err != nil {
			return a, err
		}
	}
	for _, s := range []struct {
		name, file string
		to         *Secret
	}{{"auth_secret_file", e.AuthSecret, &a.AuthSecret}, {"privacy_secret_file", e.PrivacySecret, &a.PrivacySecret}, {"password_file", e.Password, &a.Password}} {
		if s.file == "" {
			continue
		}
		if *s.to, err = readSecret(within(dir, s.file), warn); err != nil {
			return a, secretFileError(s.name, "the password", err)
		}
	}
	if e.PrivateKeyFile != "" {
		if a.Key, err = readKey(within(dir, e.PrivateKeyFile), warn); err != nil {
			return a, secretFileError("key_file", "the key", err)
		}
	}
	return a, find(e.Target).takes(&a)
}

// quotedRE matches the beginning of a value that package yaml puts into its message.
var quotedRE = regexp.MustCompile("`[^`]*`")

// secretFileError says why a file with a secret cannot be used. When it cannot be opened, the
// name is left out: somebody may have typed the secret itself there.
func secretFileError(key, what string, err error) error {
	var p *fs.PathError
	if errors.As(err, &p) {
		return fmt.Errorf("the file that %s names cannot be read: %w. The name of a file belongs there, and not %s itself", key, p.Err, what)
	}
	return fmt.Errorf("%s: %w", key, err)
}

func within(dir, file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(dir, file)
}

func readLimited(path string, most int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, most+1))
	if err == nil && int64(len(raw)) > most {
		err = fmt.Errorf("%s is larger than %d bytes", path, most)
	}
	return raw, err
}

// readPrivate reads a file that nobody else should read.
func readPrivate(path string, warn io.Writer) ([]byte, error) {
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(warn, "warning: %s holds a secret and other users can read it (mode %04o).\n", path, fi.Mode().Perm())
	}
	return readLimited(path, maxSecretFile)
}

// readSecret reads a password: the first line of the file, without the end of the line.
// No error text holds a part of it.
func readSecret(path string, warn io.Writer) (Secret, error) {
	raw, err := readPrivate(path, warn)
	if err != nil {
		return Secret{}, err
	}
	line, rest, _ := bytes.Cut(raw, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	switch {
	case len(bytes.TrimSpace(rest)) > 0:
		return Secret{}, fmt.Errorf("%s has more than one line", path)
	case len(line) < leastSecret:
		return Secret{}, fmt.Errorf("the secret in %s is shorter than %d characters", path, leastSecret)
	case bytes.ContainsFunc(line, func(r rune) bool { return r < ' ' || r > '~' }):
		return Secret{}, fmt.Errorf("the secret in %s has a character that is not printable ASCII. Devices do not agree about those", path)
	case len(line) < shortSecret:
		fmt.Fprintf(warn, "warning: the secret in %s is short. A device that lies can try to guess it at home. Use 32 random characters.\n", path)
	}
	return NewSecret(line), nil
}

func readKey(path string, warn io.Writer) (crypto.Signer, error) {
	raw, err := readPrivate(path, warn)
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		// The text of the library names no part of the key.
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: this kind of key is not used", path)
	}
	return signer, nil
}
