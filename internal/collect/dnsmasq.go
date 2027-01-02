package collect

import (
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// The settings of dnsmasq, by the rules of src/option.c of dnsmasq 2.85 to 2.91. The options of
// the command line come first. Then the file that it names with -C, or /etc/dnsmasq.conf, which
// need not be there. Every option can stand in a file under its long name. dnsmasq does not start
// with an option that it does not know or a file that it cannot read, and it reads no file twice.

const (
	maxDnsmasqFiles = 300
	// maxDnsmasqLine is where dnsmasq takes a line apart (MAXDNAME).
	maxDnsmasqLine = 1000
)

// dnsmasqLong are the options with a long name. true are those that always have a value.
var dnsmasqLong = func() map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields("version no-hosts no-poll help no-daemon log-queries user group resolv-file cache-size dhcp-leasefile local-service bogus-priv selfmx filterwin2k filter-A filter-AAAA " +
		"pid-file strict-order conf-file no-resolv expand-hosts localmx no-negcache no-round-robin no-0x20-encode do-0x20-encode domain-needed bind-interfaces read-ethers keep-in-foreground " +
		"dhcp-authoritative localise-queries enable-dbus enable-ubus bootp-dynamic no-ping leasefile-ro script-on-renewal clear-on-reload dhcp-ignore-names enable-tftp tftp-secure tftp-no-fail " +
		"tftp-unique-root tftp-lowercase tftp-single-port tftp-no-blocksize log-dhcp log-async dhcp-no-override stop-dns-rebind all-servers dhcp-broadcast dhcp-alternate-port dhcp-fqdn test dhcp-proxy " +
		"dhcp-generate-names rebind-localhost-ok add-mac strip-mac add-subnet strip-subnet proxy-dnssec dhcp-sequential-ip conntrack dhcp-client-update enable-ra bind-dynamic " +
		"connmark-allowlist-enable dnssec dnssec-debug dnssec-check-unsigned dnssec-no-timecheck quiet-dhcp quiet-dhcp6 quiet-ra dns-loop-detect script-arp dhcp-rapid-commit dhcp-ignore-clid " +
		"log-debug umbrella quiet-tftp fast-dns-retry use-stale-cache no-ident") {
		out[n] = false
	}
	for _, n := range strings.Fields("servers-file mx-host mx-target port dhcp-lease dhcp-host dhcp-range dhcp-option dhcp-boot domain domain-suffix interface listen-address bogus-nxdomain ignore-address " +
		"filter-rr server rev-server local address conf-script local-ttl cache-rr addn-hosts hostsdir query-port except-interface no-dhcp-interface no-dhcpv4-interface no-dhcpv6-interface " +
		"dhcp-lease-max alias dhcp-vendorclass dhcp-userclass dhcp-ignore edns-packet-max srv-host txt-record caa-record dns-rr dhcp-mac dhcp-script conf-dir log-facility dns-forward-max " +
		"tftp-root tftp-max tftp-mtu ptr-record naptr-record bridge-interface shared-network dhcp-option-force dhcp-option-pxe dhcp-circuitid dhcp-remoteid dhcp-subscrid dhcp-pxe-vendor " +
		"interface-name dhcp-hostsfile dhcp-optsfile dhcp-hostsdir dhcp-optsdir tftp-port-range rebind-domain-ok dhcp-match dhcp-name-match neg-ttl max-ttl min-cache-ttl max-cache-ttl " +
		"dhcp-scriptuser min-port max-port cname pxe-prompt pxe-service tag-if add-cpe-id dhcp-luascript dhcp-duid host-record auth-zone auth-server auth-ttl auth-soa auth-sec-servers " +
		"auth-peer ipset nftset connmark-allowlist synth-domain trust-anchor dnssec-timestamp dnssec-limits dhcp-relay ra-param dhcp-ttl dhcp-reply-delay dumpfile dumpmask dynamic-host port-limit " +
		"max-tcp-connections") {
		out[n] = true
	}
	return out
}()

// dnsmasqShort are the options with one letter that matter here.
var dnsmasqShort = map[string]string{"p": "port", "i": "interface", "a": "listen-address", "I": "except-interface", "z": "bind-interfaces", "q": "log-queries", "F": "dhcp-range", "S": "server",
	"1": "enable-dbus", "C": "conf-file", "7": "conf-dir", "d": "no-daemon"}

type dnsmasqOption struct{ name, value string }

type dnsmasqParser struct {
	d       *discovery
	options []dnsmasqOption
	read    map[fileID]bool
	files   int
	// servers is true inside of the file of servers-file, which may hold nothing else.
	servers bool
}

// option takes one option, and follows it when it names more files.
func (p *dnsmasqParser) option(o dnsmasqOption) error {
	switch o.name {
	case "conf-script":
		return fmt.Errorf("a program makes a part of its settings: %w", errConfSyntax)
	case "conf-file":
		if o.value == "" {
			return nil
		}
		return p.file(o.value, false)
	case "conf-dir":
		return p.dir(o.value)
	case "servers-file":
		outer := p.servers
		p.servers = true
		err := p.file(o.value, false)
		p.servers = outer
		return err
	}
	p.options = append(p.options, o)
	return nil
}

// dir reads the files of a directory, in the order of their names. Names behind the directory
// are endings that do not count, and with a star in front the only ones that do.
func (p *dnsmasqParser) dir(value string) error {
	parts := strings.Split(value, ",")
	dir := unhide(strings.TrimSpace(parts[0]))
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("the directory %s is relative to one that is not known: %w", printable(dir, 80), errConfSyntax)
	}
	entries, err := p.d.c.readDir(p.d.ctx, cleanAbs(dir))
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	var with, without []string
	for _, end := range parts[1:] {
		switch end = unhide(strings.TrimSpace(end)); {
		case end == "", end == "*":
		case end[0] == '*':
			with = append(with, end[1:])
		default:
			without = append(without, end)
		}
	}
	ends := func(name string, list []string) bool {
		return slices.ContainsFunc(list, func(e string) bool { return len(name) > len(e) && strings.HasSuffix(name, e) })
	}
	var files []string
	for _, e := range entries {
		n := e.Name
		if n == "" || strings.HasSuffix(n, "~") || n[0] == '#' && n[len(n)-1] == '#' || n[0] == '.' || len(with) > 0 && !ends(n, with) || ends(n, without) || e.IsDir {
			continue
		}
		files = append(files, path.Join(dir, n))
	}
	slices.Sort(files)
	p.d.c.look(p.d.ctx, files)
	p.d.c.identify(p.d.ctx, files)
	p.d.c.prefetchSome(p.d.ctx, files)
	for _, f := range files {
		there, isDir, err := p.d.c.exists(p.d.ctx, f)
		if err != nil {
			return err
		}
		if !there {
			return fmt.Errorf("%s leads to nothing: %w", f, errConfSyntax)
		}
		if isDir {
			continue
		}
		if err := p.file(f, false); err != nil {
			return err
		}
	}
	return nil
}

func (p *dnsmasqParser) file(name string, mayBeAbsent bool) error {
	name = unhide(name)
	if !strings.HasPrefix(name, "/") { // "-" is the standard input
		return fmt.Errorf("the file %s is relative to a directory that is not known: %w", printable(name, 80), errConfSyntax)
	}
	name = cleanAbs(name)
	if p.files++; p.files > maxDnsmasqFiles {
		return fmt.Errorf("more than %d files: %w", maxDnsmasqFiles, errConfSyntax)
	}
	if name == "/dev/null" {
		return nil
	}
	there, isDir, err := p.d.c.exists(p.d.ctx, name)
	switch {
	case err != nil:
		return err
	case !there && mayBeAbsent:
		p.d.c.notThere(p.d.ctx, name)
		return nil
	case !there || isDir:
		return fmt.Errorf("%s is no file, and dnsmasq does not start without it: %w", name, errConfSyntax)
	}
	if !p.servers {
		id, known := p.d.c.identify(p.d.ctx, []string{name})[name]
		if !known {
			return fmt.Errorf("%s: which file it is could not be read: %w", name, errConfSyntax)
		}
		if id = (fileID{dev: id.dev, ino: id.ino}); p.read[id] {
			return nil // dnsmasq reads no file twice
		}
		p.read[id] = true
	}
	data, err := p.d.c.readCounted(p.d.ctx, name, DefaultMaxFileBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := p.d.c.notMountedHere(data); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for line := range strings.Lines(string(data)) {
		if len(line) > maxDnsmasqLine {
			return fmt.Errorf("%s: a line is longer than dnsmasq reads in one piece: %w", name, errConfSyntax)
		}
		o, err := dnsmasqLine(line)
		if err != nil {
			return fmt.Errorf("%s: %w: %w", name, err, errConfSyntax)
		}
		if o.name == "" {
			continue
		}
		if p.servers && o.name != "server" && o.name != "rev-server" {
			continue // dnsmasq says "illegal option" and goes on
		}
		if err := p.option(o); err != nil {
			return err
		}
	}
	return nil
}

// A comma that stood in quotes does not divide a value, and a blank there is no blank at its end.
// dnsmasq hides more signs than these, and it makes no difference to what is asked here.
const dnsmasqMeta = ", "

func unhide(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 0 && int(r) <= len(dnsmasqMeta) {
			return rune(dnsmasqMeta[r-1])
		}
		return r
	}, s)
}

// dnsmasqLine reads one line: a name, and "=" with a value.
func dnsmasqLine(line string) (dnsmasqOption, error) {
	if strings.ContainsAny(line, "\x00\x01\x02") {
		return dnsmasqOption{}, fmt.Errorf("a line is no text")
	}
	var out strings.Builder
	white := true
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if ch == '"' {
			closed := false
			for i++; i < len(line); i++ {
				if ch = line[i]; ch == '"' {
					closed = true
					break
				}
				if ch == '\\' && i+1 < len(line) && strings.IndexByte(`"tnebr\`, line[i+1]) >= 0 {
					i++
					switch ch = line[i]; ch {
					case 't':
						ch = '\t'
					case 'n', 'r', 'b', 'e':
						ch = ' '
					}
				}
				if n := strings.IndexByte(dnsmasqMeta, ch); n >= 0 {
					ch = byte(n + 1)
				}
				out.WriteByte(ch)
			}
			if !closed {
				return dnsmasqOption{}, fmt.Errorf("a text in quotes has no end")
			}
			if i++; i >= len(line) {
				break
			}
			ch = line[i]
			if ch == '"' {
				return dnsmasqOption{}, fmt.Errorf("two texts in quotes stand together")
			}
		}
		if strings.IndexByte(" \t\n\v\f\r", ch) >= 0 {
			white = true
			out.WriteByte(' ')
			continue
		}
		if white && ch == '#' {
			break
		}
		white = false
		out.WriteByte(ch)
	}
	text := strings.Trim(out.String(), " ")
	if text == "" {
		return dnsmasqOption{}, nil
	}
	name, value, has := strings.Cut(text, "=")
	return dnsmasqOption{strings.TrimRight(name, " "), strings.TrimLeft(value, " ")}, dnsmasqKnown(strings.TrimRight(name, " "), has)
}

// dnsmasqKnown refuses what dnsmasq would not start with.
func dnsmasqKnown(name string, has bool) error {
	needs, known := dnsmasqLong[name]
	switch {
	case name == "leasequery": // newer than the versions that were read
		return nil
	case !known:
		return fmt.Errorf("it has an option that this engine does not know")
	case needs && !has:
		return fmt.Errorf("the option %s has no value", name)
	}
	return nil
}

// readDnsmasq reads the options and the files of one dnsmasq.
func (d *discovery) readDnsmasq(sp *startPoint) (func(string) told, error) {
	p := &dnsmasqParser{d: d, read: map[fileID]bool{}}
	main := ""
	for _, o := range sp.start.options {
		name := o.name
		if long, ok := dnsmasqShort[name]; ok {
			name = long
		}
		if name == "conf-file" && main == "" {
			main = o.value // it is read when all options are
			continue
		}
		if err := p.option(dnsmasqOption{name, o.value}); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(strings.Join(sp.start.operands, "")) != "" {
		return nil, fmt.Errorf("its command line has a word that dnsmasq does not take: %w", errConfSyntax)
	}
	var err error
	if main != "" {
		err = p.file(main, false)
	} else {
		err = p.file("/etc/dnsmasq.conf", true)
	}
	if err != nil {
		return nil, err
	}
	return dnsmasqAnswers(p.options)
}

// dnsmasqAnswers is what follows from the options.
func dnsmasqAnswers(options []dnsmasqOption) (func(string) told, error) {
	values := map[string][]string{}
	for _, o := range options {
		values[o.name] = append(values[o.name], o.value)
	}
	has := func(name string) bool { return len(values[name]) > 0 }
	list := func(name string) (out []string) {
		for _, v := range values[name] {
			for part := range strings.SplitSeq(v, ",") {
				if part = unhide(strings.TrimSpace(part)); part != "" {
					out = append(out, part)
				}
			}
		}
		return out
	}
	dns := func() told {
		// The last one counts. Port 0 switches it off.
		if ports := values["port"]; len(ports) > 0 && strings.Trim(ports[len(ports)-1], "0 ") == "" && ports[len(ports)-1] != "" {
			return told{value: applies.NotListening}
		}
		interfaces, addresses := list("interface"), list("listen-address")
		hostOnly := slices.Contains(values["local-service"], "host")
		inner := func(names []string, one func(string) bool) bool {
			return !slices.ContainsFunc(names, func(n string) bool { return !one(n) })
		}
		switch {
		case len(interfaces)+len(addresses) == 0 && !hostOnly,
			!inner(interfaces, func(n string) bool { return n == "lo" }), !inner(addresses, ofThisMachine), has("auth-server"):
			return told{value: applies.Network}
		case has("bind-interfaces"), has("bind-dynamic"):
			return told{value: applies.ThisMachine}
		}
		return told{value: applies.Filtered}
	}
	// family says of which kind the first address of a range or a relay is.
	family := func(value string) (six, known bool) {
		for part := range strings.SplitSeq(value, ",") {
			if a, err := netip.ParseAddr(unhide(strings.TrimSpace(part))); err == nil {
				return a.Is6(), true
			}
		}
		return false, false
	}
	byFamily := func(name string, six bool) told {
		for _, v := range values[name] {
			is6, known := family(v)
			if !known {
				return unread("a line with " + name + " has no address that this engine can read")
			}
			if is6 == six {
				return told{value: applies.Used}
			}
		}
		return told{value: applies.NotUsed}
	}
	split := func() told {
		for _, v := range values["rev-server"] {
			if _, at, _ := strings.Cut(v, ","); strings.TrimSpace(at) != "" {
				return told{value: applies.Used}
			}
		}
		for _, v := range slices.Concat(values["server"], values["local"]) { // two names of one option
			if v = strings.TrimSpace(v); !strings.HasPrefix(v, "/") {
				continue
			}
			at := v[strings.LastIndexByte(v, '/')+1:]
			if at != "" && at != "#" { // without an address it asks nobody, and # stands for the usual servers
				return told{value: applies.Used}
			}
		}
		if has("enable-dbus") || has("enable-ubus") {
			return unread("another program can tell it over the bus which servers to ask for which names")
		}
		return told{value: applies.NotUsed}
	}
	return func(key string) told {
		switch key {
		case "dns":
			return dns()
		case "dnssec":
			return usedIf(has("dnssec"))
		case "log-queries":
			return usedIf(has("log-queries"))
		case "dhcp4":
			return byFamily("dhcp-range", false)
		case "dhcp6":
			return byFamily("dhcp-range", true)
		case "dhcp-relay6":
			return byFamily("dhcp-relay", true)
		case "leasequery":
			return usedIf(has("leasequery"))
		case "tftp":
			return usedIf(has("enable-tftp"))
		case "split-dns":
			return split()
		}
		return unread("this engine has no reader for it")
	}, nil
}

// dnsmasqSeen is what the sockets of a running dnsmasq show. Its questions to other servers go
// out from ports of every number, so only the ports of the services count.
func dnsmasqSeen(key string, v *processView) string {
	open := func(proto string, port int) bool {
		return slices.ContainsFunc(v.listeners, func(l model.Listener) bool { return l.Proto == proto && l.Port == port })
	}
	switch key {
	case "dhcp4":
		if open("udp", 67) {
			return applies.Used
		}
	case "dhcp6":
		// A relay listens on the same port.
		if open("udp", 547) && (v.files == nil || v.files("dhcp-relay6").value != applies.Used) {
			return applies.Used
		}
	case "tftp":
		if open("udp", 69) {
			return applies.Used
		}
	}
	return ""
}
