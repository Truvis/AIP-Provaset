package model

import (
	"slices"
	"testing"
)

// A detection that no person has read gets no file with a secret, whatever it is called, and
// still gets what an honest one needs.
func TestWhatAnAddedDetectionMayHaveRead(t *testing.T) {
	kv := func(p string) FactRequest { return FactRequest{Fact: FactKV, Path: p, Format: KVEquals} }
	conf := func(fact, format, p string) FactRequest {
		return FactRequest{Fact: fact, Path: p, Format: format, Keys: Keys("global/x")}
	}
	for _, r := range []FactRequest{
		kv("/etc/ssh/ssh_config"), kv("/etc/cups/cups-browsed.conf"), kv("/etc/sysctl.d/10-net.conf"), kv("/proc/sys/kernel/unprivileged_bpf_disabled"),
		kv("/usr/lib/systemd/system/ssh.service"), conf(FactIni, IniSamba, "/etc/samba/smb.conf"), conf(FactDirectives, DirectivesRedis, "/etc/redis/redis.conf"),
		conf(FactXMLConf, XMLTomcatServer, "/opt/tomcat/conf/server.xml"), conf(FactJSONConf, JSONDocker, "/etc/docker/daemon.json"), {Fact: FactSSHD}, {Fact: FactNginx},
		{Fact: FactFile, Path: "/etc/app/secrets"}, // its owner and size, and nothing of what it holds
	} {
		if err := AddedMayAsk(r); err != nil {
			t.Errorf("%s: %v", r.ID(), err)
		}
	}
	for _, r := range []FactRequest{
		kv("/etc/ipsec.secrets"), kv("/etc/postfix/sasl_passwd"), kv("/etc/ppp/chap-secrets"), kv("/etc/chrony/chrony.keys"), kv("/etc/wireguard/wg0.conf"), kv("/opt/app/env"),
		kv("/etc/davfs2/secrets"), kv("/etc/NetworkManager/system-connections/w.nmconnection"), kv("/etc/passwd"), kv("/etc/ssh/sshd_config"), kv("/etc/systemd/system/app.service"),
		kv("/etc/default/app"), kv("/etc/sysctl.d/x/y.conf"), kv("/etc/ssh/ssh_config.d/x"),
		conf(FactIni, IniSamba, "/etc/NetworkManager/system-connections/w.nmconnection"), conf(FactIni, IniGrafana, "/etc/wpa.conf"), conf(FactDirectives, DirectivesRedis, "/etc/ppp/chap-secrets"),
		conf(FactIni, "new", "/etc/new.ini"),
	} {
		if err := AddedMayAsk(r); err == nil {
			t.Errorf("%s as %s may be read", r.ID(), r.Format)
		}
	}
	// Every format has a name of its own here, and every path is one that a request can have.
	for _, fact := range []string{FactIni, FactDirectives, FactXMLConf, FactJSONConf, FactYAMLConf} {
		for _, format := range FormatsOf(fact) {
			if addedConfs[format] == nil {
				t.Errorf("no file is named for %s", format)
			}
		}
	}
	for _, p := range addedFiles {
		if !slices.ContainsFunc(AllowedPathPrefixes(), func(prefix string) bool { return len(p) > len(prefix) && p[:len(prefix)] == prefix }) {
			t.Errorf("%s can never be asked for", p)
		}
	}
}
