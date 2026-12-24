package model

import (
	"errors"
	"fmt"
	"regexp"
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
)

// FactNames returns every fact group in document order.
func FactNames() []string {
	return []string{
		FactOS, FactPkg, FactUnit, FactListeners, FactSSHD, FactNginx,
		FactKV, FactFile, FactSysctl, FactProc, FactProduct,
	}
}

// RequestableFacts returns the fact names that may appear in "requires". This
// is the closed catalogue: content cannot ask for anything else.
func RequestableFacts() []string {
	return []string{
		FactUnit, FactListeners, FactSSHD, FactNginx, FactKV,
		FactFile, FactSysctl, FactProc, FactProduct,
	}
}

// Formats of a kv request.
const (
	KVSpace  = "space"  // "Key value value": key, then whitespace-separated tokens
	KVEquals = "equals" // "key = value value": key, '=', then whitespace-separated tokens
)

// Products the engine has a fixed version command for. A product request or a
// product row may only name one of these.
const (
	ProductNginx   = "nginx"   // nginx -v
	ProductOpenSSH = "openssh" // sshd -V
	ProductHTTPD   = "httpd"   // httpd -v, or apache2 -v on Debian-family systems
)

// KnownProducts returns the product names the catalogue accepts.
func KnownProducts() []string {
	return []string{ProductNginx, ProductOpenSSH, ProductHTTPD}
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
	shadowRE  = regexp.MustCompile(`^/etc/g?shadow-?$`)
	hostKeyRE = regexp.MustCompile(`^/etc/ssh/([^/]+/)*ssh_host_[^/]*_key$`)
	keyFileRE = regexp.MustCompile(`\.([kK][eE][yY]|[pP][eE][mM])$`)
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
// says: /etc/shadow and /etc/gshadow (and their "-" backups), SSH host private
// keys under /etc/ssh/, and any file ending in .key or .pem.
//
// Collectors call this a second time on the path a symlink resolves to.
func DeniedPath(p string) bool {
	return shadowRE.MatchString(p) || hostKeyRE.MatchString(p) || keyFileRE.MatchString(p)
}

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
	if DeniedPath(p) {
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
type FactRequest struct {
	Fact   string `json:"fact"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	Format string `json:"format,omitempty"`
	Key    string `json:"key,omitempty"`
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
	case FactListeners, FactSSHD, FactNginx:
		return unused("name", "path", "format", "key")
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
	case FactUnit, FactProc, FactProduct:
		return r.Name
	case FactKV, FactFile:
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
	}
	return nil
}
