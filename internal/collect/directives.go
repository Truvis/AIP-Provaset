package collect

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"provaset/internal/model"
)

// directives formats: files of lines "name value value". Which of several
// lines with one name counts depends on the program.

const (
	maxDirectiveFiles = 256
	maxDirectiveDepth = 16
)

// --- Redis and Valkey --------------------------------------------------------

var redisProgram = program{
	names: []string{"redis-server", "valkey-server"},
	units: []string{"redis-server.service", "redis.service", "valkey-server.service", "valkey.service"},
	known: []string{"redis-server"},
}

// redisRepeats are the directives that add up. For every other one the last
// line counts.
var redisRepeats = wordSet("rename-command", "user", "loadmodule", "client-output-buffer-limit", "save", "include", "sentinel")

// redisAliases maps the older name of a directive to the one CONFIG GET knows
// first. Both names set the same thing.
func redisName(name string) string {
	name = strings.ToLower(name)
	switch name {
	case "slaveof":
		return "replicaof"
	case "cluster-slave-validity-factor":
		return "cluster-replica-validity-factor"
	case "cluster-slave-no-failover":
		return "cluster-replica-no-failover"
	}
	if rest, ok := strings.CutPrefix(name, "slave-"); ok {
		return "replica-" + rest
	}
	for _, p := range []string{"repl-disable-tcp-nodelay", "latency-tracking"} {
		if name == p {
			return name
		}
	}
	name = strings.ReplaceAll(name, "-slave-", "-replica-")
	return strings.ReplaceAll(name, "ziplist", "listpack")
}

type redisLine struct {
	name string
	args []string
}

// readRedis reads redis.conf with its includes. Options on the command line go
// after the file and so replace it.
//
// One fact describes one server. When a second one runs or is set up, with a
// configuration of its own, the fact is unknown.
func readRedis(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	r := &redisReader{c: c, wanted: map[string]bool{"aclfile": true}}
	for _, key := range keys {
		r.wanted[redisName(key)] = true
	}
	lines, err := r.read(ctx, path)
	if err != nil {
		return nil, err
	}
	launches, err := c.launches(ctx, redisProgram)
	if err != nil {
		return nil, err
	}
	for _, template := range []string{"redis-server@", "redis@", "valkey-server@", "valkey@"} {
		more, err := c.instances(ctx, template)
		if err != nil {
			return nil, err
		}
		if len(more) > 0 {
			return nil, fmt.Errorf("%s is another Redis with a configuration of its own: %w", printable(more[0], 80), errConfSyntax)
		}
	}
	overridden := map[string]string{}
	started := false
	// units holds the commands of the units, once each: redis.service is
	// another name of redis-server.service. hidden counts the servers that do
	// not say how they were started.
	units, hidden := map[string]bool{}, 0
	for _, l := range launches {
		if l.argv == nil {
			if strings.Contains(l.text, "redis-server") && strings.Contains(l.text, " --") && !strings.HasPrefix(l.from, openrcInitDir) {
				return nil, fmt.Errorf("%s starts Redis with options of its own: %w", l.from, errConfSyntax)
			}
			started = started || strings.HasPrefix(l.from, openrcInitDir)
			continue
		}
		args := l.argv[1:]
		if strings.HasPrefix(l.from, "a running ") {
			if len(args) == 0 || !strings.HasPrefix(args[0], "/") && !strings.HasPrefix(args[0], "-") {
				// Redis writes "redis-server 127.0.0.1:6379" over its command
				// line. What started it is then only known from the unit.
				booted, _, err := c.exists(ctx, systemdRunning)
				if !started || err != nil || !booted {
					return nil, fmt.Errorf("the running Redis hides its command line, which may name another file or replace a setting: %w", errConfSyntax)
				}
				if hidden++; hidden > max(len(units), 1) {
					return nil, fmt.Errorf("more Redis servers run than units account for, and they hide their command lines: %w", errConfSyntax)
				}
				continue
			}
		} else {
			started = true
			units[strings.Join(l.argv, "\x00")] = true
		}
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			if !c.sameFile(ctx, args[0], path) {
				return nil, otherFile(l, args[0])
			}
			args = args[1:]
		} else {
			return nil, fmt.Errorf("%s starts Redis without a configuration file: %w", l.from, errConfSyntax)
		}
		for _, a := range args {
			if option, ok := strings.CutPrefix(a, "--"); ok {
				name, _, _ := strings.Cut(option, " ")
				overridden[redisName(name)] = l.from
			}
		}
	}
	return r.settings(ctx, lines, keys, overridden)
}

// settings answers for the keys from the lines of a configuration. overridden
// holds the directives that the command line sets, with who sets them.
func (r *redisReader) settings(ctx context.Context, lines []redisLine, keys []string, overridden map[string]string) (*confAnswer, error) {
	var err error
	acl := ""
	for _, l := range lines {
		if l.name == "aclfile" && len(l.args) == 1 {
			acl = l.args[0]
		}
	}

	out := newConfAnswer()
	for _, key := range keys {
		name := redisName(key)
		if from, ok := overridden[name]; ok {
			out.setUnknown(key, "it is set on the command line of "+from)
			continue
		}
		source := lines
		if name == "user" && acl != "" {
			if source, err = r.read(ctx, cleanAbs(acl)); err != nil {
				out.setUnknown(key, "the file with the access rules cannot be read: "+confReason(err))
				continue
			}
		}
		var places []model.Setting
		for _, l := range source {
			if redisName(l.name) != name {
				continue
			}
			args := redactRedis(name, l.args)
			s := model.Setting{Value: strings.Join(args, " "), Args: args}
			if name == "save" && len(args) == 1 && args[0] == "" {
				places = nil // save "" drops the lines before it
			}
			if redisRepeats[name] {
				places = addPlace(places, s)
			} else {
				places = []model.Setting{s}
			}
		}
		if len(places) == 1 && places[0].Value == "" && len(places[0].Args) <= 1 && !redisRepeats[name] {
			places = nil // an empty value is the same as none: requirepass ""
		}
		if len(places) == 1 && oddSwitch(places[0].Value, func(v string) bool {
			v = strings.ToLower(v)
			return v == "yes" || v == "no" || v == "0" || v == "1"
		}) {
			out.setUnknown(key, "Redis does not accept its value as a switch")
			continue
		}
		out.places[key] = places
	}
	return out, nil
}

// redactRedis removes what is secret inside the arguments of a directive: the
// passwords and hashes of an access rule, the new name of a command that was
// renamed to hide it, the password a sentinel uses for a server, and the
// arguments of a module, which can be anything.
func redactRedis(name string, args []string) []string {
	out := append([]string{}, args...)
	switch name {
	case "user":
		for i, a := range out {
			if i > 0 && a != "" && strings.ContainsRune("><#!", rune(a[0])) {
				out[i] = a[:1] + Redacted
			}
		}
	case "rename-command":
		if len(out) == 2 && out[1] != "" {
			out[1] = Redacted
		}
	case "loadmodule":
		for i := 1; i < len(out); i++ {
			out[i] = Redacted
		}
	case "sentinel":
		if len(out) > 0 && namesSecret(out[0]) { // auth-pass <name> <password>, sentinel-pass <password>
			for i := 1; i < len(out); i++ {
				if i > 1 || len(out) == 2 {
					out[i] = Redacted
				}
			}
		}
	}
	return out
}

// redisReader reads the lines of a file with everything it includes. It keeps
// those that somebody asked for.
type redisReader struct {
	c      *collector
	wanted map[string]bool // by redisName
	files  int
	lines  []redisLine
}

func (r *redisReader) read(ctx context.Context, file string) ([]redisLine, error) {
	r.lines = nil
	err := r.file(ctx, file, 0)
	return r.lines, err
}

func (r *redisReader) file(ctx context.Context, file string, depth int) error {
	if r.files++; r.files > maxDirectiveFiles || depth > maxDirectiveDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	text, err := r.c.readText(ctx, file)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.Trim(line, " \t\r\n")
		if line == "" || line[0] == '#' {
			continue
		}
		args, ok := redisArgs(line)
		if !ok {
			return fmt.Errorf("%s: a line has unbalanced quotes, Redis does not start with it: %w", file, errConfSyntax)
		}
		if len(args) == 0 {
			continue
		}
		name := strings.ToLower(args[0])
		if name != "include" {
			if main := redisName(name); r.wanted[main] {
				if len(r.lines) > maxSettingPlaces*4 {
					return fmt.Errorf("%s: more lines than this engine reads: %w", file, ErrTooLarge)
				}
				r.lines = append(r.lines, redisLine{name, args[1:]})
			}
			continue
		}
		if len(args) != 2 || !strings.HasPrefix(args[1], "/") {
			return fmt.Errorf("%s includes a file by a relative name: %w", file, errConfSyntax)
		}
		included := []string{cleanAbs(args[1])}
		if hasGlobMeta(args[1]) {
			if included, err = r.c.glob(ctx, cleanAbs(args[1])); err != nil {
				return fmt.Errorf("%s: include: %w", file, err)
			}
		}
		for _, f := range included {
			if err := r.file(ctx, f, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// redisArgs splits a line the way sdssplitargs does: double quotes with
// backslash escapes, single quotes, and a closing quote only before a space.
func redisArgs(line string) ([]string, bool) {
	out := []string{}
	isSpace := func(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f' }
	i := 0
	for {
		for i < len(line) && isSpace(line[i]) {
			i++
		}
		if i >= len(line) {
			return out, true
		}
		var cur strings.Builder
		quote := byte(0)
		for ; ; i++ {
			if i >= len(line) {
				if quote != 0 {
					return nil, false
				}
				break
			}
			ch := line[i]
			if quote == '"' && ch == '\\' && i+1 < len(line) {
				if line[i+1] == 'x' && i+3 < len(line) && isHex(line[i+2]) && isHex(line[i+3]) {
					cur.WriteByte(unhex(line[i+2])<<4 | unhex(line[i+3]))
					i += 3
					continue
				}
				i++
				if at := strings.IndexByte("nrtba", line[i]); at >= 0 {
					cur.WriteByte("\n\r\t\b\a"[at])
				} else {
					cur.WriteByte(line[i])
				}
				continue
			}
			if quote == '\'' && ch == '\\' && i+1 < len(line) && line[i+1] == '\'' {
				i++
				cur.WriteByte('\'')
				continue
			}
			if quote != 0 {
				if ch == quote {
					if i+1 < len(line) && !isSpace(line[i+1]) {
						return nil, false
					}
					i++
					break
				}
				cur.WriteByte(ch)
				continue
			}
			if isSpace(ch) {
				break
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				continue
			}
			cur.WriteByte(ch)
		}
		out = append(out, cur.String())
	}
}

func isHex(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' }

func unhex(b byte) byte {
	switch {
	case b >= 'a':
		return b - 'a' + 10
	case b >= 'A':
		return b - 'A' + 10
	}
	return b - '0'
}

// --- Postfix -----------------------------------------------------------------

// readPostfix reads main.cf, and from master.cf in the same directory the "-o"
// options that replace a parameter for one service. The context of such a
// place is the service, for example "submission/inet".
func readPostfix(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	text, err := c.readText(ctx, path)
	if err != nil {
		return nil, err
	}
	params := map[string]string{}
	for _, line := range postfixLines(text) {
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("%s: a line does not set a parameter: %w", path, errConfSyntax)
		}
		params[name] = strings.TrimSpace(value)
	}
	dir := path[:strings.LastIndexByte(path, '/')]
	master, err := c.readText(ctx, dir+"/master.cf")
	if err != nil {
		return nil, err
	}
	services, err := postfixServices(master)
	if err != nil {
		return nil, fmt.Errorf("%s/master.cf: %w", dir, err)
	}
	out := newConfAnswer()
	for _, key := range keys {
		add := func(value, context string, block int, own map[string]string) {
			x := postfixExpansion{params: params, own: own}
			expanded := x.expand(value, 0)
			if x.why == "" {
				if err := c.countMade(len(expanded)); err != nil {
					x.why = "the values of its parameters are too long"
				}
			}
			if x.why != "" {
				out.setUnknown(key, x.why)
				return
			}
			if oddSwitch(expanded, func(v string) bool { v = strings.ToLower(v); return v == "yes" || v == "no" || v == "0" || v == "1" }) {
				out.setUnknown(key, "Postfix does not accept its value as a switch")
				return
			}
			out.add(key, model.Setting{Value: expanded, Context: context, Block: block})
		}
		if value, set := params[key]; set {
			add(value, "", 0, nil)
		}
		for i, s := range services {
			if value, set := s.set[key]; set {
				add(value, s.name, i+1, s.set)
			}
		}
	}
	return out, nil
}

// postfixLines returns the logical lines of main.cf or master.cf. A line that
// starts with white space continues the one before. Empty lines and comments
// do not end it.
func postfixLines(text string) []string {
	var out []string
	var current []byte
	for line := range strings.SplitSeq(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if current != nil { // else Postfix warns and drops the line
				current = append(append(current, ' '), trimmed...)
			}
			continue
		}
		if current != nil {
			out = append(out, string(current))
		}
		current = append(current[:0], trimmed...)
	}
	if current != nil {
		out = append(out, string(current))
	}
	return out
}

// postfixServices returns the services of master.cf with the parameters they
// set for themselves.
func postfixServices(text string) ([]iniSection, error) {
	var out []iniSection
	for _, line := range postfixLines(text) {
		words, ok := postfixWords(line)
		if !ok || len(words) < 8 {
			return nil, fmt.Errorf("a line is not a service: %w", errConfSyntax)
		}
		s := iniSection{name: words[0] + "/" + words[1], set: map[string]string{}}
		for i := 8; i < len(words); i++ {
			option := ""
			switch {
			case words[i] == "-o" && i+1 < len(words):
				i++
				option = words[i]
			case strings.HasPrefix(words[i], "-o"):
				option = words[i][2:]
			default:
				continue
			}
			name, value, ok := strings.Cut(option, "=")
			if !ok {
				return nil, fmt.Errorf("an option of %s sets nothing: %w", printable(s.name, 60), errConfSyntax)
			}
			s.set[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
		out = append(out, s)
	}
	return out, nil
}

// postfixWords splits a line of master.cf at white space. Braces keep an
// argument with white space together: "{ name = value }".
func postfixWords(line string) ([]string, bool) {
	var out []string
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		if line[i] == '{' {
			depth, end := 0, -1
			for j := i; j < len(line); j++ {
				if line[j] == '{' {
					depth++
				} else if line[j] == '}' {
					if depth--; depth == 0 {
						end = j
						break
					}
				}
			}
			if end < 0 {
				return nil, false
			}
			out = append(out, strings.TrimSpace(line[i+1:end]))
			i = end + 1
			continue
		}
		end := strings.IndexAny(line[i:], " \t")
		if end < 0 {
			end = len(line) - i
		}
		out = append(out, line[i:i+end])
		i += end
	}
	return out, true
}

var postfixVarRE = regexp.MustCompile(`\$(?:([A-Za-z0-9_]+)|\{([A-Za-z0-9_]+)\}|\(([A-Za-z0-9_]+)\)|(.?))`)

const (
	postfixNotSet  = "its value refers to a parameter that main.cf does not set"
	postfixTooLong = "its value refers to a parameter that refers to too many others"
	// maxPostfixSteps bounds the parameters that go into one value. Each can
	// refer to others, so a few lines can ask for any number of them.
	maxPostfixSteps = 1000
)

// postfixExpansion puts parameters into one value.
type postfixExpansion struct {
	params, own map[string]string
	steps       int
	why         string // why the value is not known
}

// expand replaces $name, ${name} and $(name) by the value main.cf gives it. A
// name that main.cf does not set has a default this engine does not know, and
// the conditional forms are not followed: both are not known. The value of a
// parameter whose name says that it holds a secret is not put in, because the
// name of the setting it ends up in would not show that.
func (x *postfixExpansion) expand(value string, depth int) string {
	if depth > 10 || len(value) > maxSettingLen {
		x.why = postfixTooLong
	}
	if x.why != "" {
		return ""
	}
	total := len(value)
	return postfixVarRE.ReplaceAllStringFunc(value, func(m string) string {
		if x.why != "" {
			return ""
		}
		if m == "$$" {
			return "$"
		}
		name := strings.Trim(m, "${}()")
		v, set := x.own[name]
		if !set {
			v, set = x.params[name]
		}
		if !set || strings.HasPrefix(m, "${") && !strings.HasSuffix(m, "}") {
			x.why = postfixNotSet
			return ""
		}
		if namesSecret(name) && v != "" {
			return Redacted
		}
		if x.steps++; x.steps > maxPostfixSteps {
			x.why = postfixTooLong
			return ""
		}
		v = x.expand(v, depth+1)
		if total += len(v); total > maxSettingLen {
			x.why = postfixTooLong
		}
		return v
	})
}

// --- Squid -------------------------------------------------------------------

// squidSwitches are the directives that take "on" or "off", from the
// documented configuration of Squid 5.7. The last line counts for them. The
// other directives are returned with every line, in order: many of them add
// up.
var squidSwitches = wordSet(
	"acl_uses_indirect_client", "adaptation_send_client_ip", "adaptation_send_username",
	"adaptation_uses_indirect_client", "allow_underscore", "buffered_logs", "cache_miss_revalidate",
	"check_hostnames", "client_db", "client_dst_passthru", "client_persistent_connections",
	"collapsed_forwarding", "delay_pool_uses_indirect_client", "detect_broken_pconn", "digest_generation",
	"dns_defnames", "dns_multicast_local", "ecap_enable", "email_err_data", "eui_lookup", "ftp_eprt",
	"ftp_epsv_all", "ftp_passive", "ftp_sanitycheck", "ftp_telnet_protocol", "global_internal_static",
	"half_closed_clients", "host_verify_strict", "http_accel_surrogate_remote", "httpd_suppress_version_string",
	"icap_206_enable", "icap_client_username_encode", "icap_enable", "icap_persistent_connections",
	"icap_preview_enable", "icp_hit_stale", "ignore_unknown_nameservers", "log_icp_queries", "log_mime_hdrs",
	"log_uses_indirect_client", "memory_cache_shared", "memory_pools", "nonhierarchical_direct", "offline_mode",
	"persistent_connection_after_error", "pinger_enable", "prefer_direct", "query_icmp", "refresh_all_ims",
	"reload_into_ims", "request_entities", "retry_on_error", "server_persistent_connections",
	"shared_memory_locking", "short_icon_urls", "ssl_unclean_shutdown", "store_id_bypass", "strip_query_terms",
	"test_reachability", "tproxy_uses_indirect_client", "url_rewrite_bypass", "url_rewrite_host_header",
	"vary_ignore_expire", "via", "wccp2_rebuild_wait", "windows_ipaddrchangemonitor",
)

// squidNames maps the other names of a directive to its first one. Squid takes
// all of them. The pairs are the lines "NAME:" of src/cf.data.pre of Squid 5.7
// without those of directives that it ignores.
var squidNames = map[string]string{
	"http_access2": "adapted_http_access", "ascii_port": "http_port", "tcp_outgoing_ds": "tcp_outgoing_tos",
	"tcp_outgoing_dscp": "tcp_outgoing_tos", "clientside_mark": "mark_client_packet", "cache_access_log": "access_log",
	"cache_swap_log": "cache_swap_state", "redirect_program": "url_rewrite_program", "redirect_children": "url_rewrite_children",
	"redirect_rewrites_host_header": "url_rewrite_host_header", "redirector_access": "url_rewrite_access",
	"redirector_bypass": "url_rewrite_bypass", "storeurl_rewrite_program": "store_id_program",
	"storeurl_rewrite_children": "store_id_children", "storeurl_rewrite_access": "store_id_access",
	"storeurl_rewrite_bypass": "store_id_bypass", "no_cache": "cache", "icap_uses_indirect_client": "adaptation_uses_indirect_client",
	"header_replace": "request_header_replace", "collapsed_forwarding_shared_entries_limit": "shared_transient_entries_limit",
	"persistent_request_timeout": "client_idle_pconn_timeout", "pconn_timeout": "server_idle_pconn_timeout",
	"udp_port": "icp_port", "incoming_icp_average": "incoming_udp_average", "incoming_http_average": "incoming_tcp_average",
	"min_icp_poll_cnt": "min_udp_poll_cnt", "min_http_poll_cnt": "min_tcp_poll_cnt", "icap_send_client_ip": "adaptation_send_client_ip",
	"icap_send_client_username": "adaptation_send_username", "max_filedesc": "max_filedescriptors",
}

func squidName(name string) string {
	if main, ok := squidNames[name]; ok {
		return main
	}
	return name
}

// squidHeaders are the directives that set a header: "name value".
var squidHeaders = wordSet("request_header_add", "reply_header_add", "request_header_replace", "reply_header_replace")

// redactSquid removes credentials that only the meaning of the directive
// shows.
func redactSquid(name string, args []string) []string {
	from := len(args)
	switch {
	case squidHeaders[name] && len(args) > 0 && namesSecret(args[0]):
		from = 1
	case name == "acl" && len(args) > 1 && args[1] == "snmp_community":
		from = 2
	}
	out := append([]string{}, args...)
	for i := from; i < len(out); i++ {
		out[i] = Redacted
	}
	return out
}

var squidProgram = program{names: []string{"squid", "squid3"}, units: []string{"squid.service", "squid3.service"}, known: []string{"squid"}}

// readSquid reads squid.conf with its includes, continuation lines and
// conditional blocks.
func readSquid(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	launches, err := c.launches(ctx, squidProgram)
	if err != nil {
		return nil, err
	}
	for _, l := range launches {
		for i, a := range l.argv {
			if file, ok := strings.CutPrefix(a, "-f"); ok && i > 0 {
				if file == "" && i+1 < len(l.argv) {
					file = l.argv[i+1]
				}
				if !c.sameFile(ctx, file, path) {
					return nil, otherFile(l, file)
				}
			}
		}
	}
	return squidSettings(ctx, c, path, keys)
}

// squidSettings reads one squid.conf.
func squidSettings(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	p := &squidParser{c: c, wanted: map[string]bool{}, seen: map[string][]model.Setting{}, doubtful: map[string]bool{}}
	for _, key := range keys {
		p.wanted[squidName(key)] = true
	}
	if err := p.file(ctx, path, 0); err != nil {
		return nil, err
	}
	out := newConfAnswer()
	for _, key := range keys {
		name := squidName(key) // Squid knows its directives in lower case only
		places := p.seen[name]
		if squidSwitches[name] && len(places) > 1 && len(places) <= maxSettingPlaces {
			places = places[len(places)-1:]
		}
		switch {
		case p.doubtful[name]:
			out.setUnknown(key, "it is set inside a conditional block, or with a macro, whose value depends on the process")
		case squidSwitches[name] && len(places) == 1 && places[0].Value != "on" && places[0].Value != "off":
			out.setUnknown(key, "Squid does not accept its value as a switch")
		default:
			out.places[key] = places
		}
	}
	return out, nil
}

type squidParser struct {
	c        *collector
	wanted   map[string]bool // by first name
	seen     map[string][]model.Setting
	doubtful map[string]bool
	files    int
	depth    int // open conditional blocks
}

func (p *squidParser) file(ctx context.Context, file string, depth int) error {
	if p.files++; p.files > maxDirectiveFiles || depth > maxDirectiveDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	text, err := p.c.readText(ctx, file)
	if err != nil {
		return err
	}
	// Squid leaves out comments and empty lines before it joins a line with the
	// next one. A backslash at the end of a comment joins nothing.
	lines := slices.DeleteFunc(strings.Split(text, "\n"), func(l string) bool {
		l = strings.TrimLeft(l, " \t\v\f\r")
		return l == "" || l[0] == '#'
	})
	for i := 0; i < len(lines); i++ {
		line, last, open := joinContinued(lines, i, strings.TrimRight(lines[i], "\r"), strings.TrimSpace)
		if i = last; open {
			line += "\\"
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		name := line
		if i := strings.IndexFunc(line, unicode.IsSpace); i > 0 {
			name = line[:i]
		}
		switch name {
		case "if":
			p.depth++
			continue
		case "else":
			continue
		case "endif":
			p.depth--
			continue
		case "configuration_includes_quoted_values":
			return fmt.Errorf("%s changes how quotes are read: %w", file, errConfSyntax)
		case "include":
			if p.depth > 0 {
				return fmt.Errorf("%s includes a file inside a conditional block: %w", file, errConfSyntax)
			}
			for _, pattern := range squidWords(line)[1:] {
				if !strings.HasPrefix(pattern, "/") || strings.Contains(pattern, "${") {
					return fmt.Errorf("%s includes a file by a relative name or a macro: %w", file, errConfSyntax)
				}
				included, err := p.c.glob(ctx, cleanAbs(pattern))
				if err != nil {
					return fmt.Errorf("%s: include: %w", file, err)
				}
				if len(included) == 0 && !hasGlobMeta(pattern) {
					return fmt.Errorf("%s includes %s, which is not there: %w", file, printable(pattern, 80), errConfSyntax)
				}
				for _, f := range included {
					if err := p.file(ctx, f, depth+1); err != nil {
						return err
					}
				}
			}
			continue
		}
		if name = squidName(name); !p.wanted[name] {
			continue
		}
		if p.depth > 0 || strings.Contains(line, "${") {
			p.doubtful[name] = true
		}
		if len(p.seen[name]) > maxSettingPlaces {
			continue // more places than are returned
		}
		args := redactSquid(name, squidWords(line)[1:])
		p.seen[name] = addPlace(p.seen[name], model.Setting{Value: strings.Join(args, " "), Args: args})
	}
	return nil
}

// squidWords splits a line at white space. "#" starts a comment at the start
// of a word.
func squidWords(line string) []string {
	var out []string
	for _, w := range strings.Fields(line) {
		if strings.HasPrefix(w, "#") {
			break
		}
		out = append(out, w)
	}
	return out
}
