package model

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Fact names. os and pkg are always collected. The others are collected only
// when a detection lists a matching request in "requires".
const (
	FactOS        = "os"
	FactPkg       = "pkg"
	FactUnit      = "unit"
	FactListeners = "listeners"
	FactSSHD      = "sshd"
	FactNginx     = "nginx"
	FactKV        = "kv"
	FactFile      = "file"
	FactSysctl    = "sysctl"
	FactProc      = "proc"
	FactProduct   = "product"
	// The facts below came later (docs/COVERAGE.md section 3). Their rules
	// are in settings.go.
	FactKernel     = "kernel"
	FactKmod       = "kmod"
	FactIni        = "ini"
	FactDirectives = "directives"
	FactHTTPD      = "httpd"
	FactXMLConf    = "xmlconf"
	FactPHP        = "php"
	FactJSONConf   = "jsonconf"
	FactYAMLConf   = "yamlconf"
	// FactInstances is every place that runs a program (instances.go).
	FactInstances = "instances"
)

// FactNames returns every fact group in document order.
func FactNames() []string {
	return []string{
		FactOS, FactPkg, FactUnit, FactListeners, FactSSHD, FactNginx,
		FactKV, FactFile, FactSysctl, FactProc, FactProduct,
		FactKernel, FactKmod, FactIni, FactDirectives, FactHTTPD, FactXMLConf,
		FactPHP, FactJSONConf, FactYAMLConf, FactInstances,
		FactAdvisories,
	}
}

// RequestableFacts returns the fact names that may appear in "requires". This
// is the closed catalogue: content cannot ask for anything else.
func RequestableFacts() []string {
	return []string{
		FactUnit, FactListeners, FactSSHD, FactNginx, FactKV,
		FactFile, FactSysctl, FactProc, FactProduct,
		FactKernel, FactKmod, FactIni, FactDirectives, FactHTTPD, FactXMLConf,
		FactPHP, FactJSONConf, FactYAMLConf, FactInstances,
	}
}

// Formats of a kv request.
const (
	KVSpace  = "space"  // "Key value value": key, then whitespace-separated tokens
	KVEquals = "equals" // "key = value value": key, '=', then whitespace-separated tokens
)

// Products whose version the engine can tell, by a fixed version command or
// from a file of the installation. A product request or a product row may
// only name one of these.
const (
	ProductNginx   = "nginx"   // nginx -v
	ProductOpenSSH = "openssh" // sshd -V
	ProductHTTPD   = "httpd"   // httpd -v, or apache2 -v on Debian-family systems
	ProductTomcat  = "tomcat"  // read from the files of the installation, no command runs
)

// KnownProducts returns the product names the catalogue accepts.
func KnownProducts() []string {
	return []string{ProductNginx, ProductOpenSSH, ProductHTTPD, ProductTomcat}
}

// IsKnownProduct reports whether name is in KnownProducts.
func IsKnownProduct(name string) bool {
	for _, p := range KnownProducts() {
		if p == name {
			return true
		}
	}
	return false
}

// MaxParamLen is the longest fact request parameter.
const MaxParamLen = 200

// AllowedPathPrefixes is the engine allowlist for kv and file requests
// (SPEC section 4). A path must start with one of these and name something
// below it.
func AllowedPathPrefixes() []string {
	return []string{
		"/etc/", "/usr/lib/systemd/", "/lib/systemd/", "/usr/local/etc/", "/opt/", "/proc/sys/",
	}
}

// These expressions are the same ones the facts schema uses. The test
// TestCatalogueAgreesWithSchema keeps the two in step.
var (
	paramRE   = regexp.MustCompile(`^[A-Za-z0-9_.@:+/-]{1,200}$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:+-]*$`)
	sysctlRE  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_@:+-]*(\.[A-Za-z0-9_@:+-]+)*$`)
	shadowRE  = regexp.MustCompile(`^/etc/(g?shadow([-~].*|\.(bak|old|orig|save).*)?|master\.passwd|security/opasswd)$`)
	hostKeyRE = regexp.MustCompile(`^/etc/ssh/([^/]+/)*ssh_host_[^/]*_key$`)
	keyFileRE = regexp.MustCompile(`\.([kK][eE][yY]|[pP][eE][mM])$`)
	// Directories in which every file is a key or holds one.
	secretDirRE = regexp.MustCompile(`^/etc/(wireguard|ipsec\.d/private|swanctl/(private|rsa|ecdsa|pkcs8|pkcs12)|ssl/private|pki/tls/private|letsencrypt/(live|archive|keys|accounts)|NetworkManager/system-connections)/`)
	// Files whose name says that what they hold is a secret: ipsec.secrets, chap-secrets,
	// smb-credentials, sasl_passwd, .htpasswd. Not /etc/passwd, which holds none.
	secretFileRE = regexp.MustCompile(`/([^/]*([sS][eE][cC][rR][eE][tT]|[cC][rR][eE][dD][eE][nN][tT][iI][aA][lL])[^/]*|[^/]+[pP][aA][sS][sS][wW][dD][^/]*|[pP][aA][sS][sS][wW][dD][^/]+|\.pgpass|\.netrc|\.my\.cnf|[^/]*\.(keytab|p12|pfx|jks|kdbx))$`)
)

// ValidParam reports whether s satisfies the base rule for every fact request
// parameter: 1 to 200 characters from [A-Za-z0-9_.@:+/-].
func ValidParam(s string) bool { return paramRE.MatchString(s) }

// ValidateName checks a unit, process or product name: a valid parameter with
// no slash and no "..", starting with a letter, digit or underscore so that it
// can never be read as a command option.
func ValidateName(s string) error {
	switch {
	case s == "":
		return errors.New("name is empty")
	case !ValidParam(s):
		return fmt.Errorf("name %q has characters outside [A-Za-z0-9_.@:+/-] or is longer than %d", s, MaxParamLen)
	case !nameRE.MatchString(s):
		return fmt.Errorf("name %q must start with a letter, digit or underscore and contain no slash", s)
	case strings.Contains(s, ".."):
		return fmt.Errorf("name %q contains \"..\"", s)
	}
	return nil
}

// ValidateSysctlKey checks a dotted sysctl key such as
// kernel.unprivileged_userns_clone: no slash and no empty segment.
func ValidateSysctlKey(s string) error {
	switch {
	case s == "":
		return errors.New("sysctl key is empty")
	case !ValidParam(s):
		return fmt.Errorf("sysctl key %q has characters outside [A-Za-z0-9_.@:+/-] or is longer than %d", s, MaxParamLen)
	case !sysctlRE.MatchString(s):
		return fmt.Errorf("sysctl key %q must be dot-separated words with no slash and no empty segment", s)
	}
	return nil
}

// DeniedPath reports whether p is on the deny list, whatever the allowlist
// says: /etc/shadow and /etc/gshadow (and their backups), SSH host private
// keys under /etc/ssh/, any file ending in .key or .pem, and the directories of keys
// of WireGuard, IPsec, TLS and NetworkManager.
//
// Collectors call this a second time on the path a symlink resolves to.
func DeniedPath(p string) bool {
	return shadowRE.MatchString(p) || hostKeyRE.MatchString(p) || keyFileRE.MatchString(p) || secretDirRE.MatchString(p)
}

// SecretFile reports whether the name of a file says that it holds secrets. A detection
// cannot request such a file, and no link of one it can request may lead there. What a
// reader looks for by itself is another matter: a program can have "credentials" in the
// name of a library, and its version stands there.
func SecretFile(p string) bool { return secretFileRE.MatchString(p) }

// secretKeySuffixes are endings of lower-cased kv keys that name a secret,
// also when they are not a word of their own ("bindpw", "dbpassword").
var secretKeySuffixes = []string{
	"password", "passwd", "passphrase", "secret", "token", "credential", "credentials",
	"apikey", "privatekey", "presharedkey", "secretkey", "accesskey", "bindpw", "rootpw", "requirepass", "masterauth", "primaryauth", "pass_phrase",
}

// secretLastWords name a secret when they are the last word of a key.
var secretLastWords = map[string]bool{"pass": true, "pwd": true, "pw": true, "auth": true, "secrets": true}

// secretKeyWords name a secret when they stand before the word "key" or
// "keys", as in api_key, SECRET_KEY_BASE or aws.secret-access-key.
var secretKeyWords = map[string]bool{
	"api": true, "access": true, "secret": true, "private": true, "preshared": true, "shared": true, "psk": true,
	"encryption": true, "signing": true, "master": true, "auth": true, "account": true, "session": true,
}

// passesTo are the words before "pass" in the nginx directives that hand a
// request on: proxy_pass, fastcgi_pass.
var passesTo = map[string]bool{"proxy": true, "fastcgi": true, "uwsgi": true, "scgi": true, "grpc": true, "memcached": true}

// SecretKey reports whether a lower-cased kv key names a secret. Collectors
// replace the value of such a key, and the lint warns about a condition that
// compares it. The words of a key are separated by "_", "-" or ".". A setting
// about a secret is not one: passwordauthentication, permitemptypasswords,
// password_encryption, server_tokens.
func SecretKey(key string) bool {
	for _, s := range secretKeySuffixes {
		if strings.HasSuffix(key, s) {
			return true
		}
	}
	words := strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	if len(words) == 0 {
		return false
	}
	last := len(words) - 1
	if secretLastWords[words[last]] && !(words[last] == "pass" && last > 0 && passesTo[words[last-1]]) {
		return true
	}
	for i := 1; i < len(words); i++ {
		if (words[i] == "key" || words[i] == "keys") && secretKeyWords[words[i-1]] {
			return true
		}
	}
	return false
}

// plainSettings are values that no one uses as a secret: switches and the
// names of authentication methods.
var plainSettings = map[string]bool{
	"0": true, "1": true, "yes": true, "no": true, "true": true, "false": true, "on": true, "off": true,
	"enable": true, "enabled": true, "disable": true, "disabled": true, "none": true, "default": true,
	"required": true, "optional": true, "basic": true, "digest": true, "ldap": true, "pam": true, "md5": true,
	"scram-sha-256": true, "peer": true, "trust": true, "cert": true, "certificate": true, "gss": true,
	"gssapi": true, "kerberos": true, "sasl": true, "saslauthd": true, "oauth": true, "oauth2": true, "oidc": true,
	"saml": true, "radius": true, "plain": true, "login": true, "ntlm": true, "file": true, "internal": true,
}

// PlainSetting reports whether a value says how something works and holds no
// secret, whatever its key is called: "auth = off", "smtp_auth = plain".
func PlainSetting(value string) bool { return plainSettings[strings.ToLower(value)] }

// ValidatePath checks a kv or file request path against SPEC section 4: a
// valid parameter, absolute and clean (no "..", no "//", no "." segment, no
// trailing slash), inside the allowlist and not on the deny list.
func ValidatePath(p string) error {
	switch {
	case p == "":
		return errors.New("path is empty")
	case !ValidParam(p):
		return fmt.Errorf("path %q has characters outside [A-Za-z0-9_.@:+/-] or is longer than %d", p, MaxParamLen)
	case !strings.HasPrefix(p, "/"):
		return fmt.Errorf("path %q is not absolute", p)
	case strings.Contains(p, ".."):
		return fmt.Errorf("path %q contains \"..\"", p)
	case strings.Contains(p, "//"), strings.Contains(p, "/./"), strings.HasSuffix(p, "/."), strings.HasSuffix(p, "/"):
		return fmt.Errorf("path %q is not clean", p)
	}
	allowed := false
	for _, prefix := range AllowedPathPrefixes() {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("path %q is outside the allowlist %v", p, AllowedPathPrefixes())
	}
	if DeniedPath(p) || SecretFile(p) {
		return fmt.Errorf("path %q is on the deny list", p)
	}
	return nil
}

// FactRequest is one entry of a detection's "requires" list: a request for a
// fact from the closed catalogue.
//
//	{"fact":"unit","name":N}
//	{"fact":"listeners"}
//	{"fact":"sshd"}
//	{"fact":"nginx"}
//	{"fact":"kv","path":P,"format":"space"|"equals"}
//	{"fact":"file","path":P}
//	{"fact":"sysctl","key":K}
//	{"fact":"proc","name":N}
//	{"fact":"product","name":N}
//	{"fact":"kernel"}
//	{"fact":"kmod","name":N}
//	{"fact":"ini"|"directives"|"xmlconf"|"jsonconf"|"yamlconf","path":P,"format":F,"keys":[...]}
//	{"fact":"httpd"|"php","keys":[...]}
//	{"fact":"instances","name":N} and, for a program whose configuration a fact reads, "keys":[...]
type FactRequest struct {
	Fact   string `json:"fact"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	Format string `json:"format,omitempty"`
	Key    string `json:"key,omitempty"`
	// Keys names the settings whose values the request asks for. Nothing
	// else of the configuration is returned.
	Keys KeyList `json:"keys,omitempty"`
}

// Validate checks the request against the catalogue: a known fact, exactly the
// parameters that fact takes, and every parameter inside its rule. It is the
// single implementation of the allowlist. The detection lint and the
// collectors both call it, and the facts schema encodes the same rules.
func (r FactRequest) Validate() error {
	unused := func(fields ...string) error {
		for _, f := range fields {
			var v string
			switch f {
			case "name":
				v = r.Name
			case "path":
				v = r.Path
			case "format":
				v = r.Format
			case "key":
				v = r.Key
			case "keys":
				v = string(r.Keys)
			}
			if v != "" {
				return fmt.Errorf("fact %q does not take %q", r.Fact, f)
			}
		}
		return nil
	}
	wrap := func(err error) error {
		if err != nil {
			return fmt.Errorf("fact %q: %w", r.Fact, err)
		}
		return nil
	}
	if !usesKeys(r.Fact) && r.Fact != FactInstances {
		if err := unused("keys"); err != nil {
			return err
		}
	}
	switch r.Fact {
	case FactUnit, FactProc:
		if err := unused("path", "format", "key"); err != nil {
			return err
		}
		return wrap(ValidateName(r.Name))
	case FactProduct:
		if err := unused("path", "format", "key"); err != nil {
			return err
		}
		if err := ValidateName(r.Name); err != nil {
			return wrap(err)
		}
		if !IsKnownProduct(r.Name) {
			return fmt.Errorf("fact %q: product %q is not one of %v", r.Fact, r.Name, KnownProducts())
		}
		return nil
	case FactInstances:
		if err := unused("path", "format", "key"); err != nil {
			return err
		}
		return wrap(validateProgram(r))
	case FactListeners, FactSSHD, FactNginx, FactKernel:
		return unused("name", "path", "format", "key")
	case FactKmod:
		if err := unused("path", "format", "key"); err != nil {
			return err
		}
		return wrap(ValidateModuleName(r.Name))
	case FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		if err := unused("name", "key"); err != nil {
			return err
		}
		if formats := FormatsOf(r.Fact); !slices.Contains(formats, r.Format) {
			return fmt.Errorf("fact %q: format must be one of %v, got %q", r.Fact, formats, r.Format)
		}
		if err := ValidatePath(r.Path); err != nil {
			return wrap(err)
		}
		return wrap(validateKeys(r))
	case FactHTTPD, FactPHP:
		if err := unused("name", "path", "format", "key"); err != nil {
			return err
		}
		return wrap(validateKeys(r))
	case FactKV:
		if err := unused("name", "key"); err != nil {
			return err
		}
		if r.Format != KVSpace && r.Format != KVEquals {
			return fmt.Errorf("fact %q: format must be %q or %q, got %q", r.Fact, KVSpace, KVEquals, r.Format)
		}
		return wrap(ValidatePath(r.Path))
	case FactFile:
		if err := unused("name", "format", "key"); err != nil {
			return err
		}
		return wrap(ValidatePath(r.Path))
	case FactSysctl:
		if err := unused("name", "path", "format"); err != nil {
			return err
		}
		return wrap(ValidateSysctlKey(r.Key))
	case FactOS, FactPkg:
		return fmt.Errorf("fact %q is always collected and cannot be requested", r.Fact)
	case "":
		return errors.New("fact request has no fact name")
	}
	return fmt.Errorf("fact %q is not in the catalogue %v", r.Fact, RequestableFacts())
}

// Param returns the request's single parameter (name, path or key), or "" for
// facts that take none.
func (r FactRequest) Param() string {
	switch r.Fact {
	case FactUnit, FactProc, FactProduct, FactKmod, FactInstances:
		return r.Name
	case FactKV, FactFile, FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		return r.Path
	case FactSysctl:
		return r.Key
	}
	return ""
}

// ID returns a stable identity for the request, used to de-duplicate requests
// across detections: "listeners", "unit:cups-browsed.service",
// "kv:/etc/cups/cups-browsed.conf". The kv format is not part of the identity
// because facts are keyed by path alone. Two kv requests for one path with
// different formats conflict and the collector reports that path as unknown.
// The same holds for the formats of the later facts. Their keys are not part
// of the identity either: the collector serves the keys of all requests for
// one path together.
func (r FactRequest) ID() string {
	if p := r.Param(); p != "" {
		return r.Fact + ":" + p
	}
	return r.Fact
}

// UnknownPaths returns the canonical unknown paths this request can produce.
// A collector that cannot serve the request at all adds every one of them to
// Facts.Unknown.
func (r FactRequest) UnknownPaths() []string {
	switch r.Fact {
	case FactUnit:
		return []string{UnknownUnitEnabled(r.Name), UnknownUnitActive(r.Name)}
	case FactListeners:
		return []string{UnknownListeners}
	case FactSSHD:
		return []string{UnknownSSHD}
	case FactNginx:
		return []string{UnknownNginx}
	case FactKV:
		return []string{UnknownKV(r.Path)}
	case FactFile:
		return []string{UnknownFile(r.Path)}
	case FactSysctl:
		return []string{UnknownSysctl(r.Key)}
	case FactProc:
		return []string{UnknownProc(r.Name)}
	case FactProduct:
		return []string{UnknownProduct(r.Name)}
	case FactKernel, FactHTTPD, FactPHP:
		return []string{r.Fact}
	case FactKmod:
		var out []string
		for _, field := range KmodFields() {
			out = append(out, UnknownKmod(r.Name, field))
		}
		return out
	case FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		return []string{UnknownConf(r.Fact, r.Path)}
	case FactInstances:
		return []string{UnknownInstances(r.Name)}
	}
	return nil
}
