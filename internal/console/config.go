package console

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"provaset/internal/console/discover"
	"provaset/internal/content"
	"provaset/internal/scan"
)

// Example is the commented configuration file. examples/console.yaml is a
// copy of it, which a test checks, and "provaset console init" writes it with the
// paths of the chosen directory.
//
//go:embed console.yaml
var Example []byte

// MaxConfigBytes caps the configuration file.
const MaxConfigBytes = 1 << 20

// Config is a configuration file that passed every check of its form. Values
// that were left out have their defaults.
type Config struct {
	Server        ServerConfig
	DataDir       string
	MasterKeyFile string
	Content       ContentConfig
	Scan          ScanConfig
	Network       NetworkConfig
	Mounts        []Mount
	Auth          AuthConfig
	Retention     RetentionConfig
	// ReviewDir is the directory of detection files for the review workspace.
	// Empty switches the workspace off.
	ReviewDir string
	// deployed is set by ConfigFromEnv, for a console that compose.yaml has
	// started. Nil for one with a configuration file.
	deployed *deployed
}

// ServerConfig is how browsers reach the console.
type ServerConfig struct {
	// Listen is "address:port".
	Listen string
	// PublicURL is what a browser shows: scheme and host, no path.
	PublicURL *url.URL
	Aliases   []string
	// CertFile and KeyFile are both set or both empty. Empty means a
	// self-signed certificate, or none when PlainHTTP is true.
	CertFile string
	KeyFile  string
	// BehindProxy: TrustedProxies end TLS and forward requests.
	BehindProxy    bool
	TrustedProxies []netip.Prefix
}

// PlainHTTP reports whether the console listens without TLS. That is the case
// behind a proxy without a certificate for the last stretch, and on a
// loopback address with an http:// public URL.
func (s ServerConfig) PlainHTTP() bool {
	return s.CertFile == "" && (s.BehindProxy || s.PublicURL.Scheme == "http")
}

// ContentConfig is where signed detection content comes from. The rules are
// those of "provaset run".
type ContentConfig struct {
	Source        string
	TrustDir      string
	StateDir      string
	PullInterval  time.Duration
	PullJitter    time.Duration
	AddedSource   string        // where the part that may only add is, empty: added/ in Source
	StatusFile    string        // what the helper beside the console says about the version data, empty: there is none
	MaxContentAge time.Duration // 0: stale content is used and flagged
}

// ScanConfig bounds the scan engine.
type ScanConfig struct {
	Strict         bool
	MachinesAtOnce int
	MachineTimeout time.Duration
}

// NetworkConfig says where the console may connect to (CONSOLE.md section 5).
// Denied wins over Allowed. A loopback, link-local, multicast or unspecified
// address is refused unless an entry of Allowed lies completely inside that
// special range: 0.0.0.0/0 does not open 127.0.0.1.
type NetworkConfig struct {
	Allowed []netip.Prefix
	Denied  []netip.Prefix
	// Notification lists the networks of mail servers and webhooks. It is
	// checked like Allowed, and it is a list of its own: a webhook on the
	// internet must not open that address for scans. Empty switches
	// notifications off. Denied wins here too.
	Notification []netip.Prefix
	// Discovery lists networks that may be searched, and those that are never
	// touched. Empty switches discovery off.
	Discovery []discover.Network
}

// Mount is a directory that rootfs machines can use. A user picks it by name
// and never types a path.
type Mount struct {
	Name string
	Path string
}

// AuthConfig are the limits of sessions.
type AuthConfig struct {
	IdleLimit     time.Duration
	AbsoluteLimit time.Duration
	// RequireTOTP forces one-time codes for admin and operator.
	RequireTOTP bool
}

// RetentionConfig says how long files are kept. Findings and their history
// stay as long as their machine.
type RetentionConfig struct {
	// ScanReports is how long the report of a scan is kept, and how long a
	// deleted machine stays in the reports about the past before it is purged.
	ScanReports time.Duration
	// Reports is how long a finished report is kept that nobody marked to
	// keep, Audit how long an entry of the audit log.
	Reports time.Duration
	Audit   time.Duration
}

// DatabaseFile is the path of the database.
func (c *Config) DatabaseFile() string { return filepath.Join(c.DataDir, "console.db") }

// Problems is a list of everything that is wrong with a configuration.
type Problems []string

func (p Problems) Error() string { return strings.Join(p, "; ") }

// ReadConfig reads and checks a configuration file. It touches no other file:
// see CheckEnvironment.
func ReadConfig(file string) (*Config, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxConfigBytes {
		return nil, Problems{fmt.Sprintf("the file is larger than %d bytes", MaxConfigBytes)}
	}
	return ParseConfig(data)
}

// file is the configuration as it is written. No key holds a secret, and
// there is no key that switches a signature, certificate or host key check
// off.
type file struct {
	Version int `yaml:"version"`
	Server  struct {
		Listen    string   `yaml:"listen"`
		PublicURL string   `yaml:"public_url"`
		Aliases   []string `yaml:"aliases"`
		TLS       struct {
			CertFile string `yaml:"cert_file"`
			KeyFile  string `yaml:"key_file"`
		} `yaml:"tls"`
		BehindProxy    bool     `yaml:"behind_proxy"`
		TrustedProxies []string `yaml:"trusted_proxies"`
	} `yaml:"server"`
	DataDir       string `yaml:"data_dir"`
	MasterKeyFile string `yaml:"master_key_file"`
	Content       struct {
		Source        string   `yaml:"source"`
		AddedSource   string   `yaml:"added_source"`
		TrustDir      string   `yaml:"trust_dir"`
		StateDir      string   `yaml:"state_dir"`
		PullInterval  duration `yaml:"pull_interval"`
		PullJitter    duration `yaml:"pull_jitter"`
		MaxContentAge duration `yaml:"max_content_age"`
	} `yaml:"content"`
	Scan struct {
		Strict         bool     `yaml:"strict"`
		MachinesAtOnce int      `yaml:"machines_at_once"`
		MachineTimeout duration `yaml:"machine_timeout"`
	} `yaml:"scan"`
	Network struct {
		Allowed      []string        `yaml:"allowed_networks"`
		Denied       []string        `yaml:"denied_networks"`
		Notification []string        `yaml:"notification_networks"`
		Discovery    []searchNetwork `yaml:"discovery_networks"`
	} `yaml:"network"`
	Mounts []struct {
		Name string `yaml:"name"`
		Path string `yaml:"path"`
	} `yaml:"mounts"`
	Auth struct {
		IdleLimit     duration `yaml:"idle_limit"`
		AbsoluteLimit duration `yaml:"absolute_limit"`
		RequireTOTP   bool     `yaml:"require_totp"`
	} `yaml:"auth"`
	Retention struct {
		ScanReportDays int `yaml:"scan_report_days"`
		ReportDays     int `yaml:"report_days"`
		AuditDays      int `yaml:"audit_days"`
	} `yaml:"retention"`
	Review struct {
		Dir string `yaml:"dir"`
	} `yaml:"review"`
}

// duration is a Go duration in the file: 90s, 10m, 6h, or 0.
type duration time.Duration

func (d *duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if n.Kind != yaml.ScalarNode || err != nil || v < 0 {
		return fmt.Errorf("line %d: %q is not a duration such as 90s, 10m or 6h", n.Line, n.Value)
	}
	*d = duration(v)
	return nil
}

// ParseConfig decodes and checks a configuration. Unknown keys, repeated keys
// and a second YAML document are errors, so that a typing mistake cannot
// silently switch a setting off. The error is a Problems value with
// everything that was found, or an error of the YAML parser.
func ParseConfig(data []byte) (*Config, error) {
	f, err := decodeConfig(data)
	if err != nil {
		return nil, err
	}
	return f.check()
}

// check makes the configuration of a file that was read.
func (f *file) check() (*Config, error) {
	c := checker{}
	cfg := c.config(f)
	if len(c.problems) > 0 {
		return nil, c.problems
	}
	return cfg, nil
}

// decodeConfig reads the YAML and fills in the defaults.
func decodeConfig(data []byte) (*file, error) {
	var f file
	// The defaults.
	f.Scan.MachinesAtOnce = scan.DefaultConcurrency
	f.Scan.MachineTimeout = duration(scan.DefaultTargetTimeout)
	f.Auth.IdleLimit = duration(30 * time.Minute)
	f.Auth.AbsoluteLimit = duration(8 * time.Hour)
	f.Retention.ScanReportDays = 400
	f.Retention.ReportDays = 400
	f.Retention.AuditDays = 400

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, Problems{"the file is empty"}
		}
		var types *yaml.TypeError
		if errors.As(err, &types) {
			return nil, Problems(explain(types.Errors))
		}
		return nil, Problems{strings.TrimPrefix(err.Error(), "yaml: ")}
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, Problems{"the file holds more than one YAML document"}
	}
	return &f, nil
}

var unknownKey = regexp.MustCompile(`^(line \d+): field (\S+) not found in type .*$`)

// explain rewrites the messages of the YAML library, which name Go types.
func explain(errs []string) []string {
	out := make([]string, len(errs))
	for i, e := range errs {
		out[i] = unknownKey.ReplaceAllString(e, "$1: there is no setting $2 here")
	}
	return out
}

// checker collects problems, so that one run shows all of them.
type checker struct{ problems Problems }

func (c *checker) problem(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

func (c *checker) config(f *file) *Config {
	if f.Version != 1 {
		c.problem("version must be 1")
	}
	cfg := &Config{
		Server:        c.server(f),
		DataDir:       c.path("data_dir", f.DataDir, true),
		MasterKeyFile: c.path("master_key_file", f.MasterKeyFile, true),
		Content: ContentConfig{
			Source: strings.TrimSpace(f.Content.Source), AddedSource: strings.TrimSpace(f.Content.AddedSource), TrustDir: c.path("content.trust_dir", f.Content.TrustDir, true),
			StateDir: c.path("content.state_dir", f.Content.StateDir, true), PullInterval: time.Duration(f.Content.PullInterval),
			PullJitter: time.Duration(f.Content.PullJitter), MaxContentAge: time.Duration(f.Content.MaxContentAge),
		},
		Scan:    ScanConfig{Strict: f.Scan.Strict, MachinesAtOnce: f.Scan.MachinesAtOnce, MachineTimeout: time.Duration(f.Scan.MachineTimeout)},
		Network: c.network(f),
		Auth:    AuthConfig{IdleLimit: time.Duration(f.Auth.IdleLimit), AbsoluteLimit: time.Duration(f.Auth.AbsoluteLimit), RequireTOTP: f.Auth.RequireTOTP},
		Retention: RetentionConfig{
			ScanReports: c.days("retention.scan_report_days", f.Retention.ScanReportDays),
			Reports:     c.days("retention.report_days", f.Retention.ReportDays),
			Audit:       c.days("retention.audit_days", f.Retention.AuditDays),
		},
		ReviewDir: c.path("review.dir", f.Review.Dir, false),
	}
	if cfg.DataDir != "" && inside(cfg.MasterKeyFile, cfg.DataDir) {
		c.problem("master_key_file must lie outside data_dir: whoever gets a copy of the data directory must not get the key with it")
	}
	if cfg.DataDir != "" && inside(cfg.Content.TrustDir, cfg.DataDir) {
		c.problem("content.trust_dir must lie outside data_dir: the console can write there and must not be able to add a key that it trusts")
	}
	if cfg.Content.Source == "" {
		c.problem("content.source is required")
	} else if err := content.CheckSource(cfg.Content.Source); err != nil {
		c.problem("content.source: %v", err)
	}
	if cfg.Content.AddedSource != "" {
		if err := content.CheckSource(cfg.Content.AddedSource); err != nil {
			c.problem("content.added_source: %v", err)
		}
	}
	if cfg.Content.PullInterval <= 0 {
		c.problem("content.pull_interval is required and must be more than 0")
	}
	if n := cfg.Scan.MachinesAtOnce; n < 1 || n > 64 {
		c.problem("scan.machines_at_once must be from 1 to 64")
	}
	if t := cfg.Scan.MachineTimeout; t < time.Minute || t > 2*time.Hour {
		c.problem("scan.machine_timeout must be from 1m to 2h")
	}
	if t := cfg.Auth.IdleLimit; t < time.Minute || t > 24*time.Hour {
		c.problem("auth.idle_limit must be from 1m to 24h")
	}
	if t := cfg.Auth.AbsoluteLimit; t < cfg.Auth.IdleLimit || t > 7*24*time.Hour {
		c.problem("auth.absolute_limit must be at least auth.idle_limit and at most 168h")
	}
	seen := map[string]bool{}
	for i, m := range f.Mounts {
		cfg.Mounts = append(cfg.Mounts, c.mount(i, m.Name, m.Path, seen))
	}
	return cfg
}

func (c *checker) server(f *file) ServerConfig {
	in := f.Server
	out := ServerConfig{
		Listen: in.Listen, Aliases: in.Aliases, BehindProxy: in.BehindProxy, PublicURL: &url.URL{},
		CertFile: c.path("server.tls.cert_file", in.TLS.CertFile, false), KeyFile: c.path("server.tls.key_file", in.TLS.KeyFile, false),
	}
	loopback := false
	if in.Listen == "" {
		c.problem("server.listen is required, for example 127.0.0.1:8443")
	} else if host, port, err := net.SplitHostPort(in.Listen); err != nil {
		c.problem("server.listen must be an address and a port, for example 127.0.0.1:8443 or 0.0.0.0:8443")
	} else {
		addr, addrErr := netip.ParseAddr(host)
		if host != "" && addrErr != nil {
			c.problem("server.listen: %q is not an IP address", host)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			c.problem("server.listen: the port must be a number from 1 to 65535")
		}
		loopback = addrErr == nil && addr.Unmap().IsLoopback()
	}

	if in.PublicURL == "" {
		c.problem("server.public_url is required: the address of the console in a browser, for example https://scanner.example.com")
	} else if u, err := url.Parse(in.PublicURL); err != nil || u.Scheme != "https" && u.Scheme != "http" || !validHost(u.Host) || u.User != nil ||
		strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		c.problem("server.public_url must be a scheme and a host, for example https://scanner.example.com or https://localhost:8443")
	} else {
		out.PublicURL = &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host)}
	}
	for i, a := range in.Aliases {
		if !validHost(a) {
			c.problem("server.aliases[%d]: %q is not a host name with an optional port", i, a)
		}
	}
	if (out.CertFile == "") != (out.KeyFile == "") {
		c.problem("server.tls needs both cert_file and key_file, or neither for a self-signed certificate")
	}

	switch {
	case in.BehindProxy:
		if len(in.TrustedProxies) == 0 {
			c.problem("server.behind_proxy needs server.trusted_proxies: the addresses that may connect and whose forwarded headers count")
		}
		if out.PublicURL.Scheme == "http" {
			c.problem("server.public_url must start with https:// behind a proxy: browsers send the session cookie over HTTPS only")
		}
	case len(in.TrustedProxies) > 0:
		c.problem("server.trusted_proxies has no effect without server.behind_proxy: true")
	case out.PublicURL.Scheme == "http":
		if !loopback || !loopbackName(out.PublicURL.Hostname()) {
			c.problem("server.public_url: plain HTTP is for this machine only. Listen on 127.0.0.1 and use http://localhost, or use https://")
		}
		if out.CertFile != "" {
			c.problem("server.public_url starts with http:// and server.tls names a certificate. Use https://")
		}
	}
	out.TrustedProxies = c.prefixes("server.trusted_proxies", in.TrustedProxies)
	for _, p := range out.TrustedProxies {
		if p.Bits() == 0 {
			c.problem("server.trusted_proxies: %s trusts everybody. Name the addresses of the proxy", p)
		}
	}
	return out
}

func loopbackName(host string) bool {
	addr, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && addr.Unmap().IsLoopback()
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$`)

// validHost accepts a name or an address with an optional port, as it appears
// in a Host header.
func validHost(s string) bool {
	host := s
	if h, port, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
		host = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && (addr.Is4() || strings.HasPrefix(s, "["))
	}
	return len(host) <= 253 && hostName.MatchString(host)
}

func (c *checker) network(f *file) NetworkConfig {
	out := NetworkConfig{
		Allowed:      c.prefixes("network.allowed_networks", f.Network.Allowed),
		Denied:       c.prefixes("network.denied_networks", f.Network.Denied),
		Notification: c.prefixes("network.notification_networks", f.Network.Notification),
	}
	if len(f.Network.Allowed) == 0 {
		c.problem("network.allowed_networks needs at least one network: the console connects to machines in these networks only")
	}
	out.Discovery = c.searchNetworks(f.Network.Discovery, out.Allowed)
	return out
}

// covered reports whether one of the networks contains all of p.
func covered(p netip.Prefix, networks []netip.Prefix) bool {
	for _, n := range networks {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// prefixes reads networks in CIDR form. A single address stands for itself.
func (c *checker) prefixes(name string, list []string) []netip.Prefix {
	var out []netip.Prefix
	for i, s := range list {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if addr, aerr := netip.ParseAddr(s); aerr == nil && addr.Zone() == "" {
			p, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		switch {
		case err != nil:
			c.problem("%s[%d]: %q is not a network such as 10.0.0.0/8 or 2001:db8::/32", name, i, s)
		case p.Addr().Is4In6():
			c.problem("%s[%d]: write %s as an IPv4 network", name, i, s)
		case p != p.Masked():
			c.problem("%s[%d]: %s has bits behind the mask. Did you mean %s?", name, i, s, p.Masked())
		default:
			out = append(out, p)
		}
	}
	return out
}

func (c *checker) days(name string, n int) time.Duration {
	if n < 1 || n > 3650 {
		c.problem("%s must be from 1 to 3650 days", name)
	}
	return time.Duration(n) * 24 * time.Hour
}

// path checks a file or directory name. A relative one is an error, because
// what it means would depend on where the console was started.
func (c *checker) path(name, value string, required bool) string {
	switch {
	case value == "" && required:
		c.problem("%s is required", name)
	case value != "" && !filepath.IsAbs(value):
		c.problem("%s must be an absolute path", name)
	case strings.ContainsFunc(value, func(r rune) bool { return r < ' ' }):
		c.problem("%s has a control character", name)
	case value != "":
		return filepath.Clean(value)
	}
	return ""
}

var mountName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)

func (c *checker) mount(i int, name, dir string, seen map[string]bool) Mount {
	if !mountName.MatchString(name) {
		c.problem("mounts[%d].name must have 1 to 40 letters, digits, dots, hyphens or underscores", i)
	} else if seen[strings.ToLower(name)] {
		c.problem("mounts[%d]: the name %s is used twice", i, name)
	}
	seen[strings.ToLower(name)] = true
	switch clean := path.Clean(dir); {
	case clean == "/":
		c.problem("mounts[%d].path must not be /: that is the system the console runs on", i)
	case !path.IsAbs(dir) || clean != dir:
		c.problem("mounts[%d].path must be an absolute path without . or .. parts and without a trailing slash", i)
	default:
		if err := scan.CheckTarget("rootfs:" + dir); err != nil {
			c.problem("mounts[%d].path: %v", i, err)
		}
	}
	return Mount{Name: name, Path: dir}
}

// inside reports whether path is dir or lies below it. Both are clean.
func inside(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return path != "" && err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
