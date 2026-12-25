package collect

import (
	"context"
	"fmt"
	"regexp"
	"strings"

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
func readRedis(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	var lines []redisLine
	files := 0
	if err := redisFile(ctx, c, path, &lines, &files, 0); err != nil {
		return nil, err
	}
	launches, err := c.launches(ctx, redisProgram)
	if err != nil {
		return nil, err
	}
	overridden := map[string]string{}
	started := false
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
				continue
			}
		} else {
			started = true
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
			source = nil
			if err := redisFile(ctx, c, cleanAbs(acl), &source, &files, maxDirectiveDepth); err != nil {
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
				places = append(places, s)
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
// passwords and hashes of an access rule, and the new name of a command that
// was renamed to hide it.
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
	}
	return out
}

func redisFile(ctx context.Context, c *collector, file string, lines *[]redisLine, files *int, depth int) error {
	if *files++; *files > maxDirectiveFiles || depth > maxDirectiveDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	text, err := c.readText(ctx, file)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(text, "\n") {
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
			*lines = append(*lines, redisLine{name, args[1:]})
			continue
		}
		if len(args) != 2 || !strings.HasPrefix(args[1], "/") {
			return fmt.Errorf("%s includes a file by a relative name: %w", file, errConfSyntax)
		}
		included := []string{cleanAbs(args[1])}
		if hasGlobMeta(args[1]) {
			if included, err = c.glob(ctx, cleanAbs(args[1])); err != nil {
				return fmt.Errorf("%s: include: %w", file, err)
			}
		}
		for _, f := range included {
			if err := redisFile(ctx, c, f, lines, files, depth+1); err != nil {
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
			expanded, ok := expandPostfix(value, params, own, 0)
			if !ok {
				out.setUnknown(key, "its value refers to a parameter that main.cf does not set")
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
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(out) > 0 { // else Postfix warns and drops the line
				out[len(out)-1] += " " + trimmed
			}
			continue
		}
		out = append(out, trimmed)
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

// expandPostfix replaces $name, ${name} and $(name) by the value main.cf gives
// it. A name that main.cf does not set has a default this engine does not
// know, and the conditional forms are not followed: both are not known.
func expandPostfix(value string, params, own map[string]string, depth int) (string, bool) {
	if depth > 10 || len(value) > maxSettingLen {
		return "", false
	}
	ok := true
	out := postfixVarRE.ReplaceAllStringFunc(value, func(m string) string {
		if m == "$$" {
			return "$"
		}
		name := strings.Trim(m, "${}()")
		v, set := own[name]
		if !set {
			v, set = params[name]
		}
		if !set || strings.HasPrefix(m, "${") && !strings.HasSuffix(m, "}") {
			ok = false
			return ""
		}
		expanded, good := expandPostfix(v, params, own, depth+1)
		ok = ok && good
		return expanded
	})
	return out, ok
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

var squidProgram = program{names: []string{"squid", "squid3"}, units: []string{"squid.service", "squid3.service"}}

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
	p := &squidParser{c: c, seen: map[string][]model.Setting{}, doubtful: map[string]bool{}}
	if err := p.file(ctx, path, 0); err != nil {
		return nil, err
	}
	out := newConfAnswer()
	for _, key := range keys {
		name := key // Squid knows its directives in lower case only
		places := p.seen[name]
		if squidSwitches[name] && len(places) > 1 {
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
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + strings.TrimSpace(lines[i])
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		words := squidWords(line)
		name := words[0]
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
			for _, pattern := range words[1:] {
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
		if p.depth > 0 || strings.Contains(line, "${") {
			p.doubtful[name] = true
		}
		args := words[1:]
		p.seen[name] = append(p.seen[name], model.Setting{Value: strings.Join(args, " "), Args: args})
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
