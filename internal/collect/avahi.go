package collect

import (
	"fmt"
	"strings"

	"provaset/internal/applies"
)

// avahi-daemon.conf, by the rules of avahi-daemon/main.c and ini-file-parser.c of Avahi 0.8. They
// are strict: a blank in front of "=" makes another name of it, and one behind it makes "no" of
// "yes". Of two lines with one name the first counts, because Avahi goes through the file from its
// end. It does not start with a name that it does not know.

// avahiKeys are the names that Avahi 0.8 takes in each group.
var avahiKeys = map[string]map[string]bool{
	"server": wordSet("host-name", "domain-name", "browse-domains", "use-ipv4", "use-ipv6", "check-response-ttl", "allow-point-to-point", "use-iff-running", "disallow-other-stacks",
		"host-name-from-machine-id", "enable-dbus", "allow-interfaces", "deny-interfaces", "ratelimit-interval-usec", "ratelimit-burst", "cache-entries-max", "clients-max",
		"objects-per-client-max", "entries-per-entry-group-max"),
	"publish": wordSet("publish-addresses", "publish-hinfo", "publish-workstation", "publish-domain", "publish-resolv-conf-dns-servers", "disable-publishing",
		"disable-user-service-publishing", "add-service-cookie", "publish-dns-servers", "publish-a-on-ipv6", "publish-aaaa-on-ipv4"),
	"wide-area": wordSet("enable-wide-area"),
	"reflector": wordSet("enable-reflector", "reflect-ipv", "reflect-filters"),
	"rlimits":   wordSet("rlimit-as", "rlimit-core", "rlimit-data", "rlimit-fsize", "rlimit-nofile", "rlimit-stack", "rlimit-nproc"),
}

// maxAvahiLine is where Avahi takes a line apart.
const maxAvahiLine = 255

// parseAvahi returns the value of each name, with its group in front.
func parseAvahi(text string) (map[string]string, error) {
	fail := func(why string) (map[string]string, error) { return nil, fmt.Errorf("%s: %w", why, errConfSyntax) }
	if strings.IndexByte(text, 0) >= 0 {
		return fail("it is not a text file")
	}
	out := map[string]string{}
	group := ""
	for line := range strings.Lines(text) {
		if len(line) > maxAvahiLine {
			return fail("a line is longer than Avahi reads in one piece")
		}
		line = strings.TrimLeft(line, " \t")
		if n := strings.IndexAny(line, "\r\n"); n >= 0 {
			line = line[:n]
		}
		if line == "" || line[0] == '#' || line[0] == '%' {
			continue
		}
		if line[0] == '[' {
			name, _, closed := strings.Cut(line[1:], "]")
			group = strings.ToLower(name)
			if !closed || avahiKeys[group] == nil {
				return fail("it has a group that Avahi does not start with")
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.ToLower(name)
		if !ok || group == "" || !avahiKeys[group][name] {
			return fail("it has a line that Avahi does not start with")
		}
		if _, twice := out[group+"."+name]; !twice {
			out[group+"."+name] = value
		}
	}
	return out, nil
}

// readAvahi reads the settings of one avahi-daemon.
func (d *discovery) readAvahi(sp *startPoint) (func(string) told, error) {
	data, err := d.c.readCounted(d.ctx, sp.config[0], DefaultMaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sp.config[0], err)
	}
	if err := d.c.notMountedHere(data); err != nil {
		return nil, fmt.Errorf("%s: %w", sp.config[0], err)
	}
	set, err := parseAvahi(string(data))
	if err != nil {
		return nil, err
	}
	return avahiAnswers(set), nil
}

func avahiAnswers(set map[string]string) func(string) told {
	// yes is is_yes of Avahi: the first letter decides.
	yes := func(name string, without bool) bool {
		v, ok := set[name]
		if !ok {
			return without
		}
		return v != "" && strings.IndexByte("yY1tT", v[0]) >= 0
	}
	return func(key string) told {
		switch key {
		case "answers":
			if !yes("server.use-ipv4", true) && !yes("server.use-ipv6", true) {
				return told{value: applies.NotListening}
			}
			allowed, limited := set["server.allow-interfaces"]
			if !limited {
				return told{value: applies.Network}
			}
			denied := map[string]bool{}
			for n := range strings.SplitSeq(set["server.deny-interfaces"], ",") {
				denied[strings.ToLower(strings.Trim(n, " \t"))] = true
			}
			var names []string
			for n := range strings.SplitSeq(allowed, ",") {
				switch n = strings.ToLower(strings.Trim(n, " \t")); {
				case n == "", denied[n]:
				case n == "lo":
					names = append(names, "::1")
				default:
					names = append(names, "") // whatever its address is
				}
			}
			return told{value: reach(names)}
		case "ipv6":
			return usedIf(yes("server.use-ipv6", true))
		case "wide-area":
			return usedIf(yes("wide-area.enable-wide-area", false))
		case "dbus": // "warn" switches it on as well
			v, ok := set["server.enable-dbus"]
			return usedIf(!ok || v != "" && strings.IndexByte("yYwW", v[0]) >= 0)
		case "user-services":
			if v, ok := set["server.enable-dbus"]; ok && (v == "" || strings.IndexByte("yYwW", v[0]) < 0) {
				return told{value: applies.NotUsed} // only programs on the bus add services
			}
			return usedIf(!yes("publish.disable-publishing", false) && !yes("publish.disable-user-service-publishing", false))
		}
		return unread("this engine has no reader for it")
	}
}
