package collect

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// This file connects an instance to the reader of its configuration: the
// readers of the facts sshd, nginx, httpd, ini, directives and yamlconf, each
// with the configuration file, the options and the variables of this instance
// and of no other one.

// nginxBuild returns what a build of nginx has compiled in. Only the program
// that the shell would find, and the one in the default place of a source
// build, are asked.
func (d *discovery) nginxBuild(exe string) (*nginxBuild, error) {
	if b, ok := d.builds[exe]; ok {
		return b, d.buildErr[exe]
	}
	b, err := func() (*nginxBuild, error) {
		if d.c.live {
			for _, name := range nginxBinaries {
				if d.program(name) != exe {
					continue
				}
				res, err := d.c.run(d.ctx, name, "-V")
				if err != nil {
					return nil, fmt.Errorf("nginx -V: %w", err)
				}
				if res.ExitCode != 0 {
					return nil, fmt.Errorf("nginx -V exited with code %d", res.ExitCode)
				}
				return parseNginxBuild(string(res.Stderr) + "\n" + string(res.Stdout)), nil
			}
		}
		switch exe {
		case "/usr/sbin/nginx":
			// Every distribution builds it with this file. The prefix differs.
			return &nginxBuild{confPath: "/etc/nginx/nginx.conf", confArg: "/etc/nginx/nginx.conf"}, nil
		case "/usr/local/nginx/sbin/nginx":
			return &nginxBuild{prefix: "/usr/local/nginx", confPath: "/usr/local/nginx/conf/nginx.conf"}, nil
		}
		return &nginxBuild{}, nil
	}()
	if err == nil && b.confPath == "" && b.prefix == "" && b.confArg == "" {
		// nginxConfigPath takes "conf/nginx.conf" below the prefix then, and
		// says that the prefix is not known.
		b = &nginxBuild{}
	}
	d.builds[exe], d.buildErr[exe] = b, err
	return b, err
}

// httpdConfig returns the main configuration file of an Apache.
func (d *discovery) httpdConfig(exe, dir string, start serverStart, env map[string]string) ([]string, error) {
	layout, err := d.httpdLayout(exe, dir, start, env)
	if err != nil {
		return nil, err
	}
	return []string{layout.config}, nil
}

// httpdDefaults are the server root and the configuration file that the builds
// of the distributions have compiled in, by program file.
var httpdDefaults = []struct{ exe, root, config string }{
	{"/usr/sbin/apache2", "/etc/apache2", "/etc/apache2/apache2.conf"},
	{"/usr/sbin/httpd", "/etc/httpd", "/etc/httpd/conf/httpd.conf"},
	{"/usr/sbin/httpd", "/var/www", "/etc/apache2/httpd.conf"}, // Alpine
	{"/usr/local/apache2/bin/httpd", "/usr/local/apache2", "/usr/local/apache2/conf/httpd.conf"},
}

func (d *discovery) httpdLayout(exe, dir string, start serverStart, env map[string]string) (*httpdLayout, error) {
	var layout *httpdLayout
	root := ""
	for _, def := range httpdDefaults {
		if def.exe != exe {
			continue
		}
		have, isDir, err := d.c.exists(d.ctx, def.config)
		if err != nil {
			return nil, err
		}
		if !have || isDir {
			continue
		}
		for _, l := range httpdLayouts {
			if l.config == def.config {
				layout, root = &l, def.root
			}
		}
		break
	}
	file, named := start.last("f")
	given, moved := start.last("d")
	if layout == nil {
		if !named || !strings.HasPrefix(file, "/") && !(moved && strings.HasPrefix(given, "/")) {
			return nil, fmt.Errorf("the configuration file that %s reads without an option is not known", printable(exe, 100))
		}
		layout = &httpdLayout{root: "/nonexistent"}
		root = "/nonexistent"
	}
	out := *layout
	out.root = root
	if moved {
		if !strings.HasPrefix(given, "/") {
			if dir == "" {
				return nil, fmt.Errorf("the server root is relative to a directory that is not known")
			}
			given = dir + "/" + given
		}
		out.root = cleanAbs(given)
	}
	switch {
	case named && strings.HasPrefix(file, "/"):
		out.config = cleanAbs(file)
	case named:
		out.config = cleanAbs(out.root + "/" + file)
	case moved && strings.HasPrefix(layout.config, root+"/"):
		// The file is compiled in relative to the server root.
		out.config = out.root + strings.TrimPrefix(layout.config, root)
	}
	if out.envvars != "" {
		if conf := env["APACHE_CONFDIR"]; conf != "" {
			out.envvars = cleanAbs(conf + "/envvars")
		}
		if file := env["APACHE_ENVVARS"]; file != "" {
			out.envvars = cleanAbs(file)
		}
	}
	return &out, nil
}

// readSettings fills in the settings of an instance.
func (d *discovery) readSettings(s *server, sp *startPoint, keys []string) {
	fail := func(why string) { sp.settings = settingsAnswer{why: why} }
	for _, why := range []string{sp.argsWhy, sp.envWhy, sp.confWhy} {
		if why != "" {
			fail(why)
			return
		}
	}
	d.c.spent = spending{}
	outer := d.c.traced
	d.c.traced = map[string]bool{}
	answer, err := d.settingsOf(s, sp, keys)
	traced := d.c.traced
	d.c.traced = outer
	if err != nil {
		fail(confReason(err))
		return
	}
	sp.settings = settingsAnswer{places: answer.places, single: answer.unknown}
	if len(sp.procs) == 0 {
		return
	}
	paths := sortedKeys(traced)
	if why := d.sameView(sp.procs, paths); why != "" {
		fail(why)
		return
	}
	if why := d.changed(sp, paths); why != "" {
		fail(why)
	}
}

func (d *discovery) settingsOf(s *server, sp *startPoint, keys []string) (*confAnswer, error) {
	file := ""
	if len(sp.config) > 0 {
		file = sp.config[0]
	}
	onLine := "the command line of " + printable(sp.name, 100)
	switch s.Fact {
	case model.FactSSHD:
		return d.sshdSettings(sp, file, keys)
	case model.FactNginx:
		return d.nginxSettings(sp, file, keys)
	case model.FactHTTPD:
		return d.httpdSettings(sp, keys)
	case model.FactIni:
		overridden := map[string]string{}
		for _, o := range sp.start.options {
			if o.name == "option" {
				name, _, _ := strings.Cut(o.value, "=")
				param, _ := sambaParam(name)
				overridden[param] = onLine
			}
			if o.name == "p" || o.name == "port" {
				overridden["smbports"] = onLine
			}
		}
		return sambaSettings(d.ctx, d.c, file, keys, overridden)
	case model.FactYAMLConf:
		overridden := map[string]string{}
		for _, o := range sp.start.options {
			if key, ok := mongodFlags[o.name]; ok {
				overridden[key] = onLine
			}
			if o.name == "v" || o.name == "verbose" {
				overridden["systemLog.verbosity"] = onLine
			}
		}
		return mongodSettings(d.ctx, d.c, file, keys, overridden)
	}
	switch s.Format {
	case model.DirectivesPostfix:
		return readPostfix(d.ctx, d.c, file, keys)
	case model.DirectivesMiniserv:
		return readMiniserv(d.ctx, d.c, file, keys)
	case model.DirectivesSquid:
		answer, err := squidSettings(d.ctx, d.c, file, keys)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			for option, name := range map[string]string{"a": "http_port", "u": "icp_port"} {
				if _, set := sp.start.last(option); set && squidName(key) == name {
					answer.setUnknown(key, "it is set on "+onLine)
				}
			}
		}
		return answer, nil
	case model.DirectivesRedis:
		return d.redisSettings(sp, file, keys)
	}
	return nil, fmt.Errorf("no fact reads the configuration of %s: %w", s.Name, errConfSyntax)
}

// redisSettings reads a configuration with the options of the command line,
// which Redis reads as more lines at its end.
func (d *discovery) redisSettings(sp *startPoint, file string, keys []string) (*confAnswer, error) {
	r := &redisReader{c: d.c, wanted: map[string]bool{"aclfile": true}}
	for _, key := range keys {
		r.wanted[redisName(key)] = true
	}
	var lines []redisLine
	if file != "" {
		var err error
		if lines, err = r.read(d.ctx, file); err != nil {
			return nil, err
		}
	}
	for _, o := range sp.start.options {
		if o.name == "-" {
			return nil, fmt.Errorf("it reads settings from its standard input: %w", errConfSyntax)
		}
		args, ok := redisArgs(o.value)
		if !ok {
			return nil, fmt.Errorf("an option on its command line has unbalanced quotes: %w", errConfSyntax)
		}
		if o.name == "include" {
			return nil, fmt.Errorf("its command line includes a file: %w", errConfSyntax)
		}
		if r.wanted[redisName(o.name)] {
			lines = append(lines, redisLine{o.name, args})
		}
	}
	return r.settings(d.ctx, lines, keys, nil)
}

// directiveSettings makes settings of nginx directives.
func directiveSettings(directives []model.NginxDirective, keys []string) *confAnswer {
	out := newConfAnswer()
	wanted := wordSet(keys...)
	for _, dir := range directives {
		if !wanted[dir.Name] {
			continue
		}
		p := model.Setting{Value: strings.Join(dir.Args, " "), Args: slices.Clone(dir.Args), Block: dir.Block, Blocks: dir.Blocks, At: dir.At}
		if dir.Context != "main" {
			p.Context = dir.Context
		}
		out.add(dir.Name, p)
	}
	return out
}

func (d *discovery) nginxSettings(sp *startPoint, file string, keys []string) (*confAnswer, error) {
	parser := &nginxParser{c: d.c, confDir: path.Dir(file)}
	for _, o := range sp.start.options {
		if o.name != "g" {
			continue
		}
		// The text of -g counts as if it stood in front of the file.
		if err := parser.parseText(d.ctx, "the option -g", o.value, nil, 0); err != nil {
			return nil, err
		}
	}
	if err := parser.parseFile(d.ctx, file, nil, 0); err != nil {
		return nil, err
	}
	return directiveSettings(parser.out, keys), nil
}

func (d *discovery) httpdSettings(sp *startPoint, keys []string) (*confAnswer, error) {
	layout, err := d.httpdLayout(sp.build, sp.dir, sp.start, sp.env)
	if err != nil {
		return nil, err
	}
	asked := false
	for _, name := range httpdBinaries {
		if file := d.program(name); file != "" {
			asked = file == sp.build
			break
		}
	}
	one := launch{from: sp.name, argv: append([]string{sp.exe}, sp.args...), env: sp.env}
	fact, unknown, err := d.c.readHTTPDLayout(d.ctx, []launch{one}, layout, keys, asked)
	if err != nil {
		return nil, err
	}
	out := newConfAnswer()
	for key, places := range fact.Directives {
		out.places[key] = places
	}
	for _, key := range keys {
		if why, ok := unknown[model.UnknownHTTPDDirective(key)]; ok {
			out.setUnknown(key, why)
		}
	}
	return out, nil
}

// readMiniserv reads miniserv.conf of Webmin the way miniserv.pl does: a name,
// "=" and a value on each line. Names keep their case, the last line counts,
// and a line that starts with "#" is a comment.
func readMiniserv(ctx context.Context, c *collector, file string, keys []string) (*confAnswer, error) {
	data, err := c.readCounted(ctx, file, DefaultMaxFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return nil, fmt.Errorf("%s is not a text file: %w", file, errConfSyntax)
	}
	// What Perl takes for white space in a line of bytes.
	const blank = " \t\f\v"
	set := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.ReplaceAll(line, "\r", "")
		if strings.HasPrefix(line, "#") || strings.Trim(line, blank) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || name == "" {
			continue
		}
		set[strings.Trim(name, blank)] = strings.Trim(value, blank)
	}
	out := newConfAnswer()
	for _, key := range keys {
		if value, ok := set[key]; ok {
			out.add(key, model.Setting{Value: value})
		}
	}
	return out, nil
}

// changed returns why the configuration on disk may not be the one that a
// running instance has read, "" when it is.
//
// Only the start of the main process and a reload that systemd did count. A new
// worker proves nothing: nginx starts one for each that has died, and Apache does
// it all the time. The new one gets the old settings.
func (d *discovery) changed(sp *startPoint, paths []string) string {
	since := int64(0)
	for _, p := range sp.procs {
		if p.start == 0 {
			return ""
		}
		read := p.start
		if d.sd != nil && d.sd.loaded != nil && sp.unit != "" {
			if mem := d.sd.loaded[sp.unit]; mem != nil {
				read = max(read, mem.reloaded)
			}
		}
		if since == 0 || read < since {
			since = read
		}
	}
	for file, id := range d.c.identify(d.ctx, paths) {
		if id.changed() > since+changedSlack && !strings.HasPrefix(file, "/proc/") {
			return printable(file, 120) + " was changed after the program was started, and nothing shows that it has read the file since. A reload shows only when systemd does it"
		}
	}
	return ""
}

// mountEntry is one line of /proc/<pid>/mountinfo.
type mountEntry struct {
	id, parent int
	dev, root  string
	at         string
}

func parseMounts(text string) []mountEntry {
	var out []mountEntry
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		m := mountEntry{dev: f[2], root: unescape.Replace(f[3]), at: unescape.Replace(f[4])}
		m.id, _ = strconv.Atoi(f[0])
		m.parent, _ = strconv.Atoi(f[1])
		out = append(out, m)
	}
	return out
}

// locate returns the file system and the place in it that a path stands for,
// "" when the mounts do not show it, as in a changed root directory. It goes
// from the root down and enters every mount on the way, so one that another
// one covers does not count.
func locate(mounts []mountEntry, p string) string {
	below := func(at string) bool { return at == "/" || p == at || strings.HasPrefix(p, at+"/") }
	ids := map[int]bool{}
	for _, m := range mounts {
		ids[m.id] = true
	}
	var cur *mountEntry
	for i, m := range mounts {
		if m.at == "/" && !ids[m.parent] {
			cur = &mounts[i]
		}
	}
	if cur == nil {
		return ""
	}
	for range len(mounts) {
		var next *mountEntry
		for i, m := range mounts {
			if m.parent == cur.id && m.id != cur.id && below(m.at) && (next == nil || len(m.at) <= len(next.at)) {
				next = &mounts[i]
			}
		}
		if next == nil {
			break
		}
		cur = next
	}
	rest := strings.TrimPrefix(p, cur.at)
	return cur.dev + ":" + cleanAbs(cur.root+"/"+rest)
}

// beforeChroot returns what avahi-daemon saw when it read its settings. It goes into another root
// directory afterwards, and then the kernel shows no mount of it. A child of it opens files for it,
// and stays outside.
func (d *discovery) beforeChroot(p *procEntry) []mountEntry {
	for _, pid := range d.table.pids {
		if c := d.table.byPID[pid]; c.ppid == p.pid && c.comm == p.comm && !c.zombie {
			return parseMounts(string(d.procFile(strconv.Itoa(pid), "mountinfo")))
		}
	}
	return nil
}

// sameView returns why processes may see other files at the given paths than
// this engine does, "" when they see the same.
func (d *discovery) sameView(procs []*procEntry, paths []string) string {
	if len(paths) == 0 || len(procs) == 0 {
		return "" // nothing runs that could see something else
	}
	if d.mounts == nil {
		if d.mounts = parseMounts(string(d.procFile("self", "mountinfo"))); d.mounts == nil {
			return "the mounted file systems cannot be read"
		}
	}
	// One command for all of them, where the target takes that.
	targets := map[string]string{}
	bulk, many := d.c.t.(interface {
		resolveMany(ctx context.Context, paths []string) map[string]string
	})
	if many {
		targets = bulk.resolveMany(d.ctx, slices.DeleteFunc(slices.Clone(paths), func(p string) bool { // one that leads nowhere costs more commands
			known, ok := d.c.memo.stats[p]
			return ok && isNotExist(known.err)
		}))
	}
	for _, p := range procs {
		mounts := parseMounts(string(d.procFile(strconv.Itoa(p.pid), "mountinfo")))
		if mounts == nil && p.comm == applies.ServerAvahi {
			mounts = d.beforeChroot(p)
		}
		if mounts == nil {
			return "which file systems the program sees is not known"
		}
		for _, file := range paths {
			names := []string{file}
			real := targets[file]
			if real == "" && !many {
				real, _ = resolveVia(d.ctx, d.c.t, file)
			}
			if real != "" && real != file {
				names = append(names, real)
			}
			for _, name := range names {
				if a, b := locate(mounts, name), locate(d.mounts, name); a == "" || a != b {
					return "the program sees another file at " + printable(name, 120) + " than everybody else"
				}
			}
		}
	}
	return ""
}
