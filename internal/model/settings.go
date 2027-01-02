package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// This file has the shapes and rules of the facts of docs/COVERAGE.md
// section 3: kernel, kmod, and the facts that return named settings of a
// program (ini, directives, httpd, xmlconf, php, jsonconf, yamlconf).

// Setting is one place where a configuration sets a key, as the program that
// reads the file understands it.
type Setting struct {
	// Value is the value as one string. Args are its parts: the arguments of
	// a directive, the items of a list. A collector always fills Value. It
	// fills Args when the parts cannot be told from Value by splitting it at
	// white space and commas, which is what an expression sees otherwise.
	Value string   `json:"value"`
	Args  []string `json:"args,omitempty"`
	// Context says where the setting stands: the section of an ini file, the
	// enclosing blocks or elements joined by "/". Empty at the top level.
	Context string `json:"context,omitempty"`
	// Block and Blocks have the meaning they have in NginxDirective.
	Block  int   `json:"block,omitempty"`
	Blocks []int `json:"blocks,omitempty"`
	// At is the file and the line, where the reader of the program knows them.
	At string `json:"at,omitempty"`
	// Redacted is true when the key names a secret. Value is then empty, and
	// an expression that reads it is unknown.
	Redacted bool `json:"redacted,omitempty"`
}

// Settings maps every key that was asked for to the places that set it. A key
// that is asked for and not set has an empty list. A key that is not in the
// map was not asked for, and reading it is unknown.
type Settings map[string][]Setting

// KernelFact describes the running kernel.
type KernelFact struct {
	Release string `json:"release,omitempty"` // uname -r
	// Package is the installed package the running kernel came from, and
	// PackageVersion the version of the build that runs. That is not always
	// the version on disk: Debian replaces a kernel by a newer build of the
	// same name.
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	// NewerInstalled is true when a newer kernel of the same kind is
	// installed and will run after a restart.
	NewerInstalled *bool `json:"newer_installed,omitempty"`
	// Installed is every kernel image of an rpm system. rpm keeps several builds
	// under one name, and the package list has one of them.
	Installed []KernelImage `json:"installed,omitempty"`
	// LivePatches are the names of the patches that are loaded into the kernel
	// while it runs. What they fix is not known.
	LivePatches []string `json:"live_patches,omitempty"`
	// Args holds the boot arguments of KernelArgs that are set, with "_" for
	// "-" in the name. Values are split at commas. A name that is given
	// several times keeps all its values.
	Args map[string][]string `json:"args,omitzero"`
}

// KernelImage is one installed package that holds a kernel.
type KernelImage struct {
	Package string `json:"package"`
	Version string `json:"version"`
	// Source and Vendor are as PkgFact has them. Two builds under one name can have
	// two sources: until 9.2 the realtime kernel of Red Hat had one of its own.
	Source string `json:"source,omitempty"`
	Vendor string `json:"vendor,omitempty"`
}

// KmodFact is the state of one kernel module. A nil field is unknown.
type KmodFact struct {
	Loaded      *bool `json:"loaded,omitempty"`      // in /proc/modules
	Builtin     *bool `json:"builtin,omitempty"`     // part of the kernel image
	Available   *bool `json:"available,omitempty"`   // a module file belongs to the kernel
	Blocked     *bool `json:"blocked,omitempty"`     // modprobe or the kernel refuses to load it
	Blacklisted *bool `json:"blacklisted,omitempty"` // not loaded by alias. By name it still is
}

// Fields of a kmod fact, in document order.
const (
	KmodLoaded      = "loaded"
	KmodBuiltin     = "builtin"
	KmodAvailable   = "available"
	KmodBlocked     = "blocked"
	KmodBlacklisted = "blacklisted"
)

// KmodFields returns the field names of a kmod fact.
func KmodFields() []string {
	return []string{KmodLoaded, KmodBuiltin, KmodAvailable, KmodBlocked, KmodBlacklisted}
}

// Field returns the named field, nil when it is unknown.
func (k KmodFact) Field(name string) *bool {
	switch name {
	case KmodLoaded:
		return k.Loaded
	case KmodBuiltin:
		return k.Builtin
	case KmodAvailable:
		return k.Available
	case KmodBlocked:
		return k.Blocked
	case KmodBlacklisted:
		return k.Blacklisted
	}
	return nil
}

// HTTPDFact is the Apache HTTP Server view of a target.
type HTTPDFact struct {
	// Config is the main configuration file that was read. An expression
	// cannot read it. It is in the evidence of a finding, because a server can
	// be started with another file than the default one.
	Config  string `json:"config,omitempty"`
	Version string `json:"version,omitempty"`
	// Modules holds the identifiers of the loaded modules, static ones
	// included, for example "rewrite_module".
	Modules []string `json:"modules,omitzero"`
	// Directives holds the directives that were asked for, by lower-case name.
	Directives Settings `json:"directives,omitzero"`
}

// PHPFact holds the settings of every PHP server interface on a target.
type PHPFact struct {
	SAPIs []PHPSAPI `json:"sapis"`
}

// PHPSAPI is one way PHP runs on a target, with the settings it starts with.
type PHPSAPI struct {
	Name    string `json:"name"` // "apache2handler", "fpm-fcgi", "cli" or "cgi-fcgi", as PHP_SAPI
	Pool    string `json:"pool,omitempty"`
	Version string `json:"version,omitempty"` // "8.2", from the directory name
	// Config is the main configuration file of FPM, or the php.ini of any
	// other interface, that was read. Empty when there is none. An expression
	// cannot read it.
	Config   string   `json:"config,omitempty"`
	Settings Settings `json:"settings"`
}

// settingGroups returns every Settings map of the document.
func (f *Facts) settingGroups() []Settings {
	var out []Settings
	for _, byPath := range []map[string]Settings{f.Ini, f.Directives, f.XMLConf, f.JSONConf, f.YAMLConf} {
		for _, s := range byPath {
			out = append(out, s)
		}
	}
	if f.HTTPD != nil {
		out = append(out, f.HTTPD.Directives)
	}
	if f.PHP != nil {
		for _, s := range f.PHP.SAPIs {
			out = append(out, s.Settings)
		}
	}
	for _, list := range f.Instances {
		for _, i := range list {
			out = append(out, i.Settings)
		}
	}
	return out
}

// ConfByFact returns the map of a fact that is keyed by file, or nil.
func (f *Facts) ConfByFact(fact string) map[string]Settings {
	switch fact {
	case FactIni:
		return f.Ini
	case FactDirectives:
		return f.Directives
	case FactXMLConf:
		return f.XMLConf
	case FactJSONConf:
		return f.JSONConf
	case FactYAMLConf:
		return f.YAMLConf
	}
	return nil
}

// Formats of the facts that are keyed by file. Each names the program whose
// rules decide what the file means. There is no general format: the programs
// differ in which of two lines wins, in what a comment is and in which other
// files and options count.
const (
	IniSamba   = "samba"   // smb.conf
	IniGrafana = "grafana" // grafana.ini
	IniAirflow = "airflow" // airflow.cfg

	DirectivesRedis   = "redis"   // redis.conf and valkey.conf
	DirectivesPostfix = "postfix" // main.cf
	DirectivesSquid   = "squid"   // squid.conf
	// DirectivesMiniserv is miniserv.conf of Webmin and Usermin.
	DirectivesMiniserv = "miniserv"

	XMLTomcatServer = "tomcat-server" // server.xml
	XMLTomcatWeb    = "tomcat-web"    // web.xml
	XMLImageMagick  = "imagemagick"   // policy.xml
	XMLActiveMQ     = "activemq"      // activemq.xml and jetty.xml

	JSONDocker = "docker" // daemon.json
	YAMLMongod = "mongod" // mongod.conf
)

// FormatsOf returns the formats a fact accepts, nil for a fact without one.
func FormatsOf(fact string) []string {
	switch fact {
	case FactKV:
		return []string{KVSpace, KVEquals}
	case FactIni:
		return []string{IniSamba, IniGrafana, IniAirflow}
	case FactDirectives:
		return []string{DirectivesRedis, DirectivesPostfix, DirectivesSquid, DirectivesMiniserv}
	case FactXMLConf:
		return []string{XMLTomcatServer, XMLTomcatWeb, XMLImageMagick, XMLActiveMQ}
	case FactJSONConf:
		return []string{JSONDocker}
	case FactYAMLConf:
		return []string{YAMLMongod}
	}
	return nil
}

// keyedByFile reports whether a fact is a map from file path to Settings.
func keyedByFile(fact string) bool {
	switch fact {
	case FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		return true
	}
	return false
}

// usesKeys reports whether a request for the fact names the settings it wants.
func usesKeys(fact string) bool {
	return keyedByFile(fact) || fact == FactHTTPD || fact == FactPHP
}

// UsesKeys is usesKeys for other packages.
func UsesKeys(fact string) bool { return usesKeys(fact) }

// Limits of a key list.
const (
	MaxKeys   = 32
	MaxKeyLen = 100
)

// KeyList is the "keys" list of a fact request. It is a string underneath, so
// that requests stay comparable. The zero value is an absent list.
type KeyList string

// Keys builds a KeyList.
func Keys(keys ...string) KeyList { return KeyList(strings.Join(keys, "\n")) }

// List returns the keys.
func (k KeyList) List() []string {
	if k == "" {
		return nil
	}
	return strings.Split(string(k), "\n")
}

// Has reports whether key is in the list, spelled the same way.
func (k KeyList) Has(key string) bool { return slices.Contains(k.List(), key) }

// Merge returns the keys of both lists without duplicates.
func (k KeyList) Merge(other KeyList) KeyList {
	out := k.List()
	for _, key := range other.List() {
		if !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return Keys(out...)
}

func (k KeyList) MarshalJSON() ([]byte, error) { return json.Marshal(k.List()) }

func (k *KeyList) UnmarshalJSON(data []byte) error {
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	if list == nil {
		return errors.New("keys must be a list of strings")
	}
	if len(list) == 0 {
		return errors.New("keys must not be empty")
	}
	for _, key := range list {
		if key == "" || strings.Contains(key, "\n") {
			return errors.New("a key must not be empty or hold a line break")
		}
	}
	*k = Keys(list...)
	return nil
}

// A key is only ever compared with what a file says. It never becomes a path
// or an argument. So the rules are about form, and white space is allowed
// where a program has it in its names ("vfs objects").
var (
	iniKeyRE    = regexp.MustCompile(`^(\*|[A-Za-z0-9_][A-Za-z0-9_.@:+ -]*)/[A-Za-z0-9_][A-Za-z0-9_.@:+ -]*$`)
	wordKeyRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:+-]*$`)
	sshdKeyRE   = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	nginxKeyRE  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	httpdKeyRE  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	phpKeyRE    = regexp.MustCompile(`^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$`)
	treeKeyRE   = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
	moduleRE    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	xmlParamKey = regexp.MustCompile(`^(init-param|property):[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
)

// ValidateModuleName checks the name of a kernel module. The kernel treats
// "-" and "_" as the same, and a request uses "_", so that one module has one
// name.
func ValidateModuleName(s string) error {
	if !moduleRE.MatchString(s) {
		return fmt.Errorf("module name %q must be 1 to 64 letters, digits and underscores (write \"_\" for \"-\")", s)
	}
	return nil
}

// xmlKeys is the closed list of what an xmlconf request may ask for:
// "Element@attribute" for an attribute and "element" for the text of an
// element. The list holds no attribute that carries a password. "@set" keys
// tell whether such an attribute is there.
var xmlKeys = map[string][]string{
	XMLTomcatServer: {
		"Server@port", "Server@shutdown", "Listener@className",
		"Connector@port", "Connector@protocol", "Connector@address", "Connector@SSLEnabled", "Connector@secure",
		"Connector@scheme", "Connector@redirectPort", "Connector@secretRequired", "Connector@requiredSecret",
		"Connector@secret", "Connector@allowTrace", "Connector@allowedRequestAttributesPattern",
		"Connector@rejectIllegalHeader", "Connector@relaxedPathChars", "Connector@relaxedQueryChars",
		"Connector@maxPostSize", "Connector@maxHttpHeaderSize", "Connector@allowHostHeaderMismatch",
		"UpgradeProtocol@className",
		"SSLHostConfig@protocols", "SSLHostConfig@certificateVerification", "SSLHostConfig@ciphers",
		"SSLHostConfig@hostName",
		"Host@name", "Host@appBase", "Host@autoDeploy", "Host@unpackWARs", "Host@deployXML",
		"Context@path", "Context@docBase", "Context@privileged", "Context@allowLinking",
		"Manager@className", "Store@className", "Store@directory", "Valve@className", "Valve@allow", "Valve@deny",
		"Valve@showServerInfo", "Valve@showReport", "Realm@className", "Cluster@className", "Resources@allowLinking",
	},
	XMLTomcatWeb: {
		"servlet-name", "servlet-class", "filter-name", "filter-class", "url-pattern", "http-method",
		"http-method-omission", "transport-guarantee", "auth-method", "role-name", "http-only", "secure",
	},
	XMLImageMagick: {
		"policy@domain", "policy@rights", "policy@pattern", "policy@name", "policy@value",
	},
	XMLActiveMQ: {
		"broker@brokerName", "broker@useJmx", "broker@persistent",
		"transportConnector@name", "transportConnector@uri", "managementContext@createConnector",
		"managementContext@connectorPort", "simpleAuthenticationPlugin@anonymousAccessAllowed",
		"jaasAuthenticationPlugin@configuration", "authorizationEntry@queue", "authorizationEntry@topic",
		"import@resource", "bean@id", "bean@class",
	},
}

// xmlParams says which formats take a parameter key: "init-param:readonly"
// for the value of a named servlet parameter, "property:contextPath" for the
// value of a named Spring property.
var xmlParams = map[string]string{XMLTomcatWeb: "init-param:", XMLActiveMQ: "property:"}

// XMLKeys returns the fixed keys of an xmlconf format, sorted, and the prefix
// of the keys that name a parameter, "" when the format has none.
func XMLKeys(format string) (keys []string, paramPrefix string) {
	keys = slices.Clone(xmlKeys[format])
	slices.Sort(keys)
	return keys, xmlParams[format]
}

// validateKeys checks the key list of a request whose fact and format are
// known to be valid.
func validateKeys(r FactRequest) error {
	keys := r.Keys.List()
	if len(keys) == 0 {
		return errors.New("keys must name at least one setting: only the values of named settings are returned")
	}
	if len(keys) > MaxKeys {
		return fmt.Errorf("%d keys, at most %d", len(keys), MaxKeys)
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if len(key) > MaxKeyLen {
			return fmt.Errorf("a key is longer than %d characters", MaxKeyLen)
		}
		if seen[key] {
			return fmt.Errorf("key %q is listed twice", key)
		}
		seen[key] = true
		if err := validateKey(r.Fact, r.Format, key); err != nil {
			return err
		}
	}
	return nil
}

func validateKey(fact, format, key string) error {
	ok, form := false, ""
	switch fact {
	case FactSSHD:
		ok, form = sshdKeyRE.MatchString(key), "a keyword of sshd_config in lower case"
	case FactNginx:
		ok, form = nginxKeyRE.MatchString(key), "the name of a directive"
	case FactIni:
		ok, form = iniKeyRE.MatchString(key), `"section/key", with "*" for every section`
	case FactDirectives:
		ok, form = wordKeyRE.MatchString(key), "the name of a directive"
	case FactHTTPD:
		ok, form = httpdKeyRE.MatchString(key), "the name of a directive or section in lower case"
	case FactPHP:
		ok, form = phpKeyRE.MatchString(key), "the name of a php.ini setting"
	case FactJSONConf, FactYAMLConf:
		ok, form = treeKeyRE.MatchString(key), "names joined by dots"
	case FactXMLConf:
		prefix := xmlParams[format]
		ok = slices.Contains(xmlKeys[format], key) ||
			prefix != "" && strings.HasPrefix(key, prefix) && xmlParamKey.MatchString(key)
		form = "one of the elements and attributes the engine knows for this format"
	}
	if !ok || strings.HasSuffix(key, " ") || strings.Contains(key, "  ") {
		return fmt.Errorf("key %q must be %s", key, form)
	}
	return nil
}

// KernelArgs returns the boot arguments the kernel fact tells about. A boot
// line can hold passwords, so everything else on it is left out.
func KernelArgs() []string { return slices.Clone(kernelArgs) }

var kernelArgs = []string{
	"amd_iommu", "apparmor", "audit", "cgroup_disable", "cgroup_no_v1", "enforcing", "fips",
	"gather_data_sampling", "init_on_alloc", "init_on_free", "initcall_blacklist", "intel_iommu", "iommu",
	"ipv6.disable", "ipv6.disable_ipv6", "kvm.nx_huge_pages", "kvm_amd.nested", "kvm_intel.nested",
	"kvm_intel.vmentry_l1d_flush", "l1tf", "lockdown", "lsm", "mds", "mitigations", "mmio_stale_data",
	"modprobe.blacklist", "module.sig_enforce", "module_blacklist", "namespace.unpriv_enable", "nokaslr",
	"nopti", "nosmap", "nosmep", "nosmt", "nospectre_v1", "nospectre_v2", "page_poison", "pti",
	"reg_file_data_sampling", "retbleed", "security", "selinux", "slab_nomerge", "slub_debug",
	"spec_rstack_overflow", "spec_store_bypass_disable", "spectre_v2", "spectre_v2_user", "srbds",
	"systemd.unified_cgroup_hierarchy", "tsx", "tsx_async_abort", "user_namespace.enable", "vsyscall",
}

// IsKernelArg reports whether the kernel fact tells about a boot argument.
func IsKernelArg(name string) bool { return slices.Contains(kernelArgs, name) }

// Canonical unknown paths of the later facts.
const (
	UnknownKernel        = "kernel"
	UnknownKernelRelease = "kernel.release"
	UnknownKernelPackage = "kernel.package"
	UnknownKernelVersion = "kernel.package_version"
	UnknownKernelNewer   = "kernel.newer_installed"
	UnknownKernelArgs    = "kernel.args"
	UnknownHTTPD         = "httpd"
	UnknownHTTPDVersion  = "httpd.version"
	UnknownHTTPDModules  = "httpd.modules"
	UnknownPHP           = "php"
)

// UnknownKmod returns "kmod.<name>.<field>".
func UnknownKmod(name, field string) string { return "kmod." + name + "." + field }

// UnknownConf returns "<fact>.<path>" for a fact that is keyed by file.
func UnknownConf(fact, path string) string { return fact + "." + path }

// UnknownConfKey returns "<fact>.<path>#<key>" for one setting of a file.
func UnknownConfKey(fact, path, key string) string { return fact + "." + path + "#" + key }

// UnknownHTTPDDirective returns "httpd.directives.<name>".
func UnknownHTTPDDirective(name string) string { return "httpd.directives." + name }

// secretSettings are the names of settings that hold a secret and that
// SecretKey does not know: it was made for the keys of kv files.
var secretSettings = map[string]bool{
	"fernet_key": true, "sql_alchemy_conn": true, "tls-key-file-pass": true, "keyfile": false,
	"default_pw": true, "adminpassword": true, "admin_password_hash": true, "wsrep_sst_auth": true, "userinfo": true,
	"smbpasswd file": false, "passwd program": false, "passdb backend": false,
}

// SecretSetting reports whether a key of the facts in this file names a
// secret. The value of such a setting is never collected. The section, the
// element or the prefix in front of the name does not count.
func SecretSetting(key string) bool {
	name := strings.ToLower(key)
	if i := strings.LastIndexAny(name, "/@:"); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.LastIndexByte(name, '.'); i >= 0 && !SecretKey(name) {
		name = name[i+1:]
	}
	if known, ok := secretSettings[name]; ok {
		return known
	}
	return SecretKey(strings.ReplaceAll(name, " ", "_"))
}
