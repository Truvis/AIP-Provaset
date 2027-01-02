package model

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// What a detection of the part that may only add may have read on a machine (docs/SPEC.md
// section 7.7). No person has looked at it, and the key that signs it may be stolen. A condition
// can take any value that it gets apart letter by letter, so hiding values on a page would not do.
// It gets only files that hold no secret by the manual of their program. A file that is not on
// the list takes a person who reads the detection, or a new version of the engine.

// MaxAddedRequests is how many things one such detection may ask for.
const MaxAddedRequests = 16

// addedFiles are the files whose keys and values it may have read as "kv", in the form of
// path.Match. The settings of sshd, nginx, Samba, PHP and the others have facts of their own,
// where the engine knows which value is a secret.
var addedFiles = []string{
	"/etc/ssh/ssh_config",
	"/etc/cups/cups-browsed.conf", "/etc/cups/cupsd.conf", "/etc/cups/cups-files.conf",
	"/etc/sysctl.conf", "/etc/sysctl.d/*.conf", "/etc/modprobe.d/*.conf",
	"/etc/login.defs", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/selinux/config", "/etc/sudo.conf", "/etc/fuse.conf", "/etc/logrotate.conf",
	"/etc/security/limits.conf", "/etc/security/access.conf", "/etc/security/faillock.conf", "/etc/security/pwquality.conf",
	"/etc/systemd/*.conf", "/usr/lib/systemd/*.conf", "/usr/lib/systemd/system/*", "/lib/systemd/system/*",
	"/etc/default/cups", "/etc/default/grub", "/etc/default/ssh", "/etc/default/ufw", "/etc/default/useradd", "/etc/default/rsync",
	"/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf", "/etc/rsyncd.conf", "/etc/nfs.conf", "/etc/idmapd.conf",
	"/etc/chrony.conf", "/etc/chrony/chrony.conf", "/etc/ntp.conf", "/etc/ntpsec/ntp.conf",
	"/etc/avahi/avahi-daemon.conf", "/etc/bluetooth/main.conf", "/etc/dnsmasq.conf", "/etc/unbound/unbound.conf",
}

// addedConfs are the names of the files that each format is made for. The engine reads them
// for the program that they belong to, returns the named settings alone, and hides those that
// are secrets.
var addedConfs = map[string]*regexp.Regexp{
	IniSamba:           regexp.MustCompile(`^smb\.conf$`),
	IniGrafana:         regexp.MustCompile(`^(grafana|custom|defaults)\.ini$`),
	IniAirflow:         regexp.MustCompile(`^airflow\.cfg$`),
	DirectivesRedis:    regexp.MustCompile(`^(redis|valkey|sentinel)[a-z0-9_-]*\.conf$`),
	DirectivesPostfix:  regexp.MustCompile(`^main\.cf$`),
	DirectivesSquid:    regexp.MustCompile(`^squid\.conf$`),
	DirectivesMiniserv: regexp.MustCompile(`^miniserv\.conf$`),
	XMLTomcatServer:    regexp.MustCompile(`^(server|context)\.xml$`),
	XMLTomcatWeb:       regexp.MustCompile(`^web\.xml$`),
	XMLImageMagick:     regexp.MustCompile(`^policy\.xml$`),
	XMLActiveMQ:        regexp.MustCompile(`^(activemq|jetty)\.xml$`),
	JSONDocker:         regexp.MustCompile(`^daemon\.json$`),
	YAMLMongod:         regexp.MustCompile(`^mongod?\.conf$`),
}

// AddedMayAsk says why a detection of the part that may only add may not ask for something, nil
// when it may.
func AddedMayAsk(r FactRequest) error {
	switch r.Fact {
	case FactKV:
		if strings.HasPrefix(r.Path, "/proc/sys/") || slices.ContainsFunc(addedFiles, func(pattern string) bool { ok, _ := path.Match(pattern, r.Path); return ok }) {
			return nil
		}
		return fmt.Errorf("it reads the content of %s, which is not one of the files that the engine knows to hold no secret. Use the fact of the program, or let a person read the detection", r.Path)
	case FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf:
		if re := addedConfs[r.Format]; re == nil || !re.MatchString(path.Base(r.Path)) {
			return fmt.Errorf("it reads %s as %s, and no such program has a file of this name", r.Path, r.Format)
		}
	}
	return nil
}
