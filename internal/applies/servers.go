package applies

import (
	"fmt"
	"maps"
	"slices"
)

// The servers whose settings a condition can ask for beside sshd. The settings of sshd have the
// names that its file has. The questions to these servers are words of their own, a closed list
// for each: what a flaw takes is mostly no line of a file, such as "a module listens beyond this
// machine". Package collect has one reader for each server.
const (
	ServerRsyslog = "rsyslogd"
	ServerDnsmasq = "dnsmasq"
	ServerAvahi   = "avahi-daemon"
	// ServerMariaDB is MariaDB, and MySQL, which reads its files by the same rules.
	ServerMariaDB = "mariadbd"
)

// Where a server listens.
const (
	// Network is every address but those of this machine alone.
	Network = "network"
	// ThisMachine is an address of the loopback interface.
	ThisMachine = "this machine"
	// Filtered is a socket that is open to the network, and the program drops what does not
	// come from this machine.
	Filtered = "network, dropped"
	// NotListening is a server that takes nothing from a network at all.
	NotListening = "nowhere"
)

// AnotherServer stands beside the values when one more server is there, or may be there, that
// nobody could read. It is in no list, so nothing is shut out by the rest.
const AnotherServer = "another server"

// serverKeys are the questions, by server.
var serverKeys = map[string][]string{
	ServerRsyslog: {
		// used, not used: the module is loaded.
		"module.imuxsock", "module.imklog", "module.imjournal", "module.imfile", "module.imtcp", "module.imptcp", "module.imudp", "module.imrelp", "module.imgssapi", "module.imdtls",
		"module.imhttp", "module.mmanon", "module.omdtls", "module.omhttp", "module.omelasticsearch", "module.omclickhouse", "module.ommongodb", "module.omamqp1",
		// network, this machine, nowhere: where rsyslog takes messages from others. listens is any
		// module, and listens.tcp imtcp or imptcp.
		"listens", "listens.tcp", "listens.imptcp", "listens.imdtls",
		// used, not used.
		"log-socket", "log-socket.pid", "log-socket.annotate", "tls.gtls", "tls.name-check", "tls.expired-certificates", "file-names-from-messages", "messages-to-users",
		"template-escapes", "function.replace", "call", "weekday-names", "repeated-messages",
	},
	ServerDnsmasq: {
		// network, this machine, nowhere, and "network, dropped".
		"dns",
		// used, not used.
		"dnssec", "log-queries", "dhcp4", "dhcp6", "dhcp-relay6", "leasequery", "tftp", "split-dns",
	},
	ServerAvahi: {
		// network, this machine, nowhere.
		"answers",
		// used, not used.
		"ipv6", "wide-area", "dbus", "user-services",
	},
	ServerMariaDB: {
		// network, this machine, nowhere.
		"listens",
		// used, not used.
		"plugin.connect", "plugin.spider", "plugin.query-cache-info", "plugin.mysql-json", "plugin.server-audit", "plugin.caching-sha2", "galera", "performance-schema",
	},
}

// Servers returns the servers with questions of their own, in their order.
func Servers() []string { return slices.Sorted(maps.Keys(serverKeys)) }

// ServerKeys returns the questions to one of them, nil for another server.
func ServerKeys(server string) []string { return slices.Clone(serverKeys[server]) }

// ServerValues returns the values that the answer to a question can have when it was read.
func ServerValues(server, key string) []string {
	if !slices.Contains(serverKeys[server], key) {
		return nil
	}
	switch {
	case server == ServerDnsmasq && key == "dns":
		return []string{Network, Filtered, ThisMachine, NotListening, NoServer, AnotherServer}
	case key == "answers", key == "listens", len(key) > 8 && key[:8] == "listens.":
		return []string{Network, ThisMachine, NotListening, NoServer, AnotherServer}
	}
	return []string{Used, NotUsed, NoServer, AnotherServer}
}

// ofServers reports whether a question is one to a server with a closed list.
func (a Ask) ofServers() bool { return a.Fact == FactInstances && serverKeys[a.Name] != nil }

// checkServer holds the request for a setting of a server against the lists.
func checkServer(server, key string) error {
	if server == "sshd" {
		if slices.Contains(moreOfSSHD, key) || sshdKeyRE.MatchString(key) {
			return nil
		}
		return fmt.Errorf("fact %s does not take %q", FactInstances, clip(key))
	}
	keys, known := serverKeys[server]
	if !known {
		return fmt.Errorf("fact %s is there for sshd and %v only", FactInstances, Servers())
	}
	if !slices.Contains(keys, key) {
		return fmt.Errorf("fact %s does not know %q of %s", FactInstances, clip(key), server)
	}
	return nil
}
