package collect

import (
	"context"
	"regexp"
	"strings"

	"provaset/internal/model"
)

// osReleasePaths are read in this order, as os-release(5) specifies.
var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

var (
	osReleaseKeyRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	osIDRE         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	osVersionRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
)

// collectOS fills facts.OS from os-release. When no file can be read, or the
// file has no usable ID, the fact is unknown.
func (c *collector) collectOS(ctx context.Context) {
	var lastErr error
	for _, p := range osReleasePaths {
		data, err := c.readFile(ctx, p, DefaultMaxFileBytes)
		if err != nil {
			if !isNotExist(err) || lastErr == nil {
				lastErr = err
			}
			continue
		}
		fact, reason := parseOSRelease(data)
		if fact == nil {
			c.unknown(model.UnknownOS, p+": "+reason)
			return
		}
		c.facts.OS = fact
		return
	}
	c.unknown(model.UnknownOS, reasonAt("/etc/os-release", lastErr))
}

// parseOSRelease reads the KEY=value lines of os-release(5). It returns nil
// and a reason when ID is missing or malformed.
func parseOSRelease(data []byte) (*model.OSFact, string) {
	vars := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok || !osReleaseKeyRE.MatchString(key) {
			continue
		}
		vars[key] = unquoteShellValue(raw)
	}
	id := strings.ToLower(vars["ID"])
	if id == "" {
		return nil, "no ID field"
	}
	if !osIDRE.MatchString(id) {
		return nil, "ID field is not a plain identifier"
	}
	family := osFamily(id, vars["ID_LIKE"])
	fact := &model.OSFact{ID: previewID(id, vars["NAME"]), Family: family}
	if v := vars["VERSION_ID"]; osVersionRE.MatchString(v) {
		fact.VersionID = v
	}
	fact.PrettyName = printable(vars["PRETTY_NAME"], 256)
	return fact, ""
}

// previewID gives a system that is no release of its distribution an id of its
// own. AlmaLinux Kitten calls itself "almalinux" and "10", and is built from
// CentOS Stream: expat 2.7.3-4.el10 there sorts above 2.7.3-2.el10_3.11, the fix
// of AlmaLinux 10, and nobody says that it has it. With the id of the
// distribution every such build would count as repaired.
func previewID(id, name string) string {
	if id == "almalinux" && strings.Contains(strings.ToLower(name), "kitten") {
		return "almalinux-kitten"
	}
	return id
}

// unquoteShellValue undoes the quoting os-release allows: single quotes,
// double quotes with backslash escapes, or a bare word.
func unquoteShellValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1]
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		body := raw[1 : len(raw)-1]
		var b strings.Builder
		for i := 0; i < len(body); i++ {
			if body[i] == '\\' && i+1 < len(body) && strings.IndexByte("\"\\$`", body[i+1]) >= 0 {
				i++
			}
			b.WriteByte(body[i])
		}
		return b.String()
	}
	return raw
}

// Families by os-release ID. ID_LIKE is consulted for anything not listed.
var osFamilies = map[string]string{
	"debian": "debian", "ubuntu": "debian", "raspbian": "debian", "linuxmint": "debian",
	"kali": "debian", "devuan": "debian", "pop": "debian",
	"rhel": "rhel", "centos": "rhel", "fedora": "rhel", "rocky": "rhel", "almalinux": "rhel",
	"ol": "rhel", "amzn": "rhel", "scientific": "rhel", "cloudlinux": "rhel",
	"alpine": "alpine",
	"sles":   "suse", "sled": "suse", "opensuse": "suse", "opensuse-leap": "suse", "opensuse-tumbleweed": "suse",
}

// osFamily returns "debian", "rhel", "alpine", "suse" or "".
func osFamily(id, idLike string) string {
	if f, ok := osFamilies[id]; ok {
		return f
	}
	for _, like := range strings.Fields(strings.ToLower(idLike)) {
		if f, ok := osFamilies[like]; ok {
			return f
		}
		if like == "suse" {
			return "suse"
		}
	}
	return ""
}
