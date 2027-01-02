package collect

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// The settings of MariaDB, and of MySQL where it is the same, by the rules of mysys/my_default.c
// and my_getopt.c of MariaDB 10.5 to 11.8 and MySQL 8.0. The files come first, in a fixed order,
// and then the command line. Of each name the last one counts. A name can be cut short as long as
// it stands for one option only, "_" is the same as "-", and capital letters do not count.
//
// The files hold passwords. Only the options that are asked for are kept, and no answer has a
// value of a file in it.

const (
	maxMariaFiles = 300
	// maxMariaDepth is the depth at which MariaDB itself leaves out what is included.
	maxMariaDepth = 10
	maxMariaLine  = 4000
)

// mariaOptions are the options that an answer is made of.
var mariaOptions = []string{"bind-address", "skip-networking", "plugin-load", "plugin-load-add", "wsrep-on", "wsrep-provider", "performance-schema", "admin-address", "mysqlx", "mysqlx-bind-address", "datadir"}

// mariaPlugins are the libraries of the plugins that can be asked for.
var mariaPlugins = map[string][]string{
	"plugin.connect": {"ha_connect"}, "plugin.spider": {"ha_spider"}, "plugin.query-cache-info": {"query_cache_info"}, "plugin.mysql-json": {"type_mysql_json"},
	"plugin.server-audit": {"server_audit", "server_audit2"}, "plugin.caching-sha2": {"auth_mysql_sha2", "caching_sha2_password"},
}

var galeraLibraries = []string{"libgalera_smm.so", "libgalera_enterprise_smm.so"}

// mariaOption returns the option that a name stands for, and the value when the name alone says
// it: skip-performance-schema. The option is "" when it is none that an answer is made of.
func mariaOption(name string) (option, value string, err error) {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	name = strings.TrimPrefix(name, "loose-")
	find := func(name string) (string, error) {
		if slices.Contains(mariaOptions, name) {
			return name, nil
		}
		found := ""
		for _, o := range mariaOptions {
			if len(name) > 2 && strings.HasPrefix(o, name) {
				if found != "" {
					return "", fmt.Errorf("the name of an option is cut so short that it can stand for two: %w", errConfSyntax)
				}
				found = o
			}
		}
		return found, nil
	}
	if option, err = find(name); option != "" || err != nil {
		return option, "", err
	}
	for prefix, v := range map[string]string{"skip-": "0", "disable-": "0", "enable-": "1"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			option, err = find(rest)
			return option, v, err
		}
	}
	return "", "", nil
}

// mariaOff reports whether the value of a switch is off.
func mariaOff(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "0" || v == "off" || v == "false" || v == "no"
}

// mariaStartOptions say which files are read. They count at the beginning of the command line alone.
var mariaStartOptions = []string{"no-defaults", "defaults-file", "defaults-extra-file", "defaults-group-suffix", "print-defaults"}

// parseMariaArgs takes a command line apart. Of an option that no answer is made of the name alone
// is kept: its value can be a password.
func parseMariaArgs(args []string) (serverStart, error) {
	var out serverStart
	first := true
	for i := 0; i < len(args); i++ {
		arg := args[i]
		long, isLong := strings.CutPrefix(arg, "--")
		name, value, joined := strings.Cut(long, "=")
		lower := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		switch {
		case arg == "-?" || arg == "-V" || isLong && slices.Contains([]string{"help", "version", "print-defaults", "initialize", "initialize-insecure", "bootstrap", "wsrep-recover"}, lower):
			out.idle = true
		case !isLong:
			continue // -u mysql, or the value of an option that is not asked for
		case slices.Contains(mariaStartOptions, lower):
			if !first {
				return out, fmt.Errorf("the option --%s stands behind another one, and MariaDB does not take it there", lower)
			}
			out.options = append(out.options, option{lower, value})
			continue
		}
		first = false
		if option_, fixed, err := mariaOption(name); err != nil {
			return out, err
		} else if option_ != "" {
			if fixed != "" {
				value = fixed
			} else if !joined {
				value = ""
				if (option_ == "bind-address" || option_ == "datadir" || strings.HasPrefix(option_, "plugin-load") || option_ == "wsrep-provider") && i+1 < len(args) {
					i++
					value = args[i]
				}
			}
			out.options = append(out.options, option{option_, value})
		}
	}
	return out, nil
}

// mariaFiles reads the files with options.
type mariaFiles struct {
	d      *discovery
	groups map[string]bool
	// others are groups for one version, when nobody knows which one runs.
	others  *regexp.Regexp
	options []option
	files   int
	// doubt is why an option may or may not count.
	doubt string
}

// mariaFlavor says which groups the program reads: those of MariaDB or those of MySQL.
func (d *discovery) mariaFlavor(sp *startPoint) (groups []string, maria bool, err error) {
	names := []string{"mariadb-server", "MariaDB-server", "mariadb-server-core"}
	maria = strings.HasPrefix(path.Base(sp.exe), "mariadbd")
	if !maria {
		names = []string{"mysql-server", "mysql-community-server", "percona-server-server", "mysql-server-core"}
	}
	version := ""
	for name, p := range d.c.facts.Pkg {
		other := strings.HasPrefix(name, "mariadb-server") || strings.HasPrefix(name, "MariaDB-server")
		if !maria && other {
			return nil, false, fmt.Errorf("whether %s is MariaDB or MySQL is not known: %w", printable(sp.exe, 80), errConfSyntax)
		}
		if slices.ContainsFunc(names, func(n string) bool { return name == n || strings.HasPrefix(name, n+"-") }) {
			v := mariaVersionRE.FindString(strings.TrimPrefix(p.Version[strings.IndexByte(p.Version, ':')+1:], "v"))
			if version != "" && v != version {
				version = "?"
			} else if version == "" {
				version = v
			}
		}
	}
	if !maria && version == "" {
		return nil, false, fmt.Errorf("whether %s is MariaDB or MySQL is not known: %w", printable(sp.exe, 80), errConfSyntax)
	}
	groups = []string{"mysqld", "server"}
	if maria {
		groups = append(groups, "mariadb", "mariadbd", "client-server", "galera")
	}
	if version != "" && version != "?" {
		for _, g := range []string{"mysqld", "mariadb", "mariadbd"} {
			if g == "mysqld" || maria {
				groups = append(groups, g+"-"+version)
			}
		}
	}
	return groups, maria, nil
}

var (
	mariaVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+`)
	mariaGroupRE   = regexp.MustCompile(`^(mysqld|mariadb|mariadbd)-[0-9]+\.[0-9]+`)
)

// readMariaDB reads the options of one server.
func (d *discovery) readMariaDB(sp *startPoint) (func(string) told, error) {
	groups, maria, err := d.mariaFlavor(sp)
	if err != nil {
		return nil, err
	}
	m := &mariaFiles{d: d, groups: map[string]bool{}}
	suffix, only, extra, none := "", "", "", false
	for _, name := range []string{"MYSQL_GROUP_SUFFIX", "MARIADB_GROUP_SUFFIX"} {
		if v := sp.env[name]; v != "" {
			suffix = v
		}
	}
	for _, o := range sp.start.options {
		switch o.name {
		case "defaults-group-suffix":
			suffix = o.value
		case "defaults-file":
			only = o.value
		case "defaults-extra-file":
			extra = o.value
		case "no-defaults":
			none = true
		}
	}
	known := map[string]bool{}
	for _, g := range groups {
		m.groups[g], known[g] = true, true
		if suffix != "" {
			m.groups[g+suffix] = true
		}
	}
	must := func(file, what string) error {
		if !strings.HasPrefix(file, "/") {
			return fmt.Errorf("the file of %s is relative to a directory that is not known: %w", what, errConfSyntax)
		}
		there, err := m.file(cleanAbs(file), 0)
		if err == nil && !there {
			err = fmt.Errorf("the file of %s is not there: %w", what, errConfSyntax)
		}
		return err
	}
	switch {
	case none:
	case only != "":
		if err := must(only, "--defaults-file"); err != nil {
			return nil, err
		}
	case !model.PackagedFile(sp.exe):
		return nil, fmt.Errorf("where %s looks for its files is not known: %w", printable(sp.exe, 100), errConfSyntax)
	default:
		if err := m.usual(sp, maria, extra, must); err != nil {
			return nil, err
		}
	}
	if m.doubt != "" {
		return nil, errors.Join(fmt.Errorf("%s", m.doubt), errConfSyntax)
	}
	for _, o := range sp.start.options {
		if slices.Contains(mariaOptions, o.name) {
			m.options = append(m.options, o)
		}
	}
	if !maria {
		if err := m.persisted(); err != nil {
			return nil, err
		}
	}
	return mariaAnswers(m.options, maria, sp.handed), nil
}

// persisted looks at what SET PERSIST of MySQL 8 writes into the data. Those settings come last.
func (m *mariaFiles) persisted() error {
	dir := "/var/lib/mysql"
	for _, o := range m.options {
		if o.name == "datadir" && o.value != "" {
			dir = o.value
		}
	}
	if !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("where its data is, is not known: %w", errConfSyntax)
	}
	file := cleanAbs(dir + "/mysqld-auto.cnf")
	there, _, err := m.d.c.exists(m.d.ctx, file)
	if err != nil {
		return fmt.Errorf("the settings that MySQL keeps in its data could not be read: %w", errConfSyntax)
	}
	if !there {
		return nil
	}
	data, err := m.d.c.readCounted(m.d.ctx, file, DefaultMaxFileBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, o := range mariaOptions {
		if strings.Contains(string(data), strings.ReplaceAll(o, "-", "_")) {
			return fmt.Errorf("a setting was changed with SET PERSIST: %w", errConfSyntax)
		}
	}
	return nil
}

// usual reads the files that a packaged server looks for.
func (m *mariaFiles) usual(sp *startPoint, maria bool, extra string, must func(file, what string) error) error {
	// The packages of Red Hat leave /etc/mysql out, and builds of MySQL have one more place.
	places := []string{"/etc/my.cnf"}
	_, debian := m.d.c.facts.Pkg["dpkg"]
	if debian {
		places = append(places, "/etc/mysql/my.cnf")
	}
	for _, name := range []string{"/etc/mysql/my.cnf", "/usr/etc/my.cnf"} {
		if slices.Contains(places, name) {
			continue
		}
		if there, _, err := m.d.c.exists(m.d.ctx, name); err != nil || there {
			return fmt.Errorf("whether this build reads %s is not known: %w", name, errConfSyntax)
		}
	}
	if dir := sp.env["MARIADB_HOME"]; dir != "" && maria {
		places = append(places, strings.TrimSuffix(dir, "/")+"/my.cnf")
	} else if dir := sp.env["MYSQL_HOME"]; dir != "" {
		places = append(places, strings.TrimSuffix(dir, "/")+"/my.cnf")
	}
	for _, file := range places {
		if !strings.HasPrefix(file, "/") {
			return fmt.Errorf("a variable names a directory that is not known: %w", errConfSyntax)
		}
		there, err := m.file(cleanAbs(file), 0)
		if err != nil {
			return err
		}
		if !there && (file != "/etc/my.cnf" || !debian) { // the packages of Debian do not bring that one
			m.d.c.notThere(m.d.ctx, file)
		}
	}
	if extra != "" {
		if err := must(extra, "--defaults-extra-file"); err != nil {
			return err
		}
	}
	// A file in the home directory of the account counts too. systemd tells the program which
	// one that is, and the files of its unit do not.
	homes := m.homes(sp)
	for _, home := range homes {
		if !strings.HasPrefix(home, "/") {
			continue
		}
		before := len(m.options)
		if _, err := m.file(cleanAbs(home+"/.my.cnf"), 0); err != nil {
			return err
		}
		if len(homes) > 1 && len(m.options) > before {
			return fmt.Errorf("whether the server reads %s/.my.cnf is not known: %w", home, errConfSyntax)
		}
	}
	return nil
}

// homes returns the directory that the server takes for its home, or those that it may be.
func (m *mariaFiles) homes(sp *startPoint) []string {
	if home := sp.env["HOME"]; home != "" {
		return []string{home}
	}
	for _, p := range sp.procs {
		file := fmt.Sprintf("/proc/%d/environ", p.pid)
		data, ok := m.d.c.readProcs(m.d.ctx, []string{file}, maxLaunchBytes)[file]
		if !ok {
			continue
		}
		for _, v := range splitNUL(data) {
			if home, ok := strings.CutPrefix(v, "HOME="); ok {
				return []string{home}
			}
		}
		return nil // without the variable it looks nowhere
	}
	// systemd gives a service with an account the home directory of that account.
	if m.d.sd != nil && m.d.sd.units[sp.unit] != nil {
		if user := m.d.sd.units[sp.unit].last("Service", "User"); user != "" && !strings.Contains(user, "%") {
			data, err := m.d.c.t.ReadFile(m.d.ctx, "/etc/passwd", DefaultMaxOutputBytes)
			if err == nil {
				for line := range strings.Lines(string(data)) {
					if f := strings.Split(strings.TrimSpace(line), ":"); len(f) == 7 && f[0] == user {
						return []string{f[5]}
					}
				}
			}
		}
	}
	return []string{"/var/lib/mysql", "/root"}
}

// file reads one file with all that it includes. there is false when it is not there, and MariaDB
// goes on without it.
func (m *mariaFiles) file(name string, depth int) (there bool, err error) {
	if m.files++; m.files > maxMariaFiles {
		return false, fmt.Errorf("more than %d files: %w", maxMariaFiles, errConfSyntax)
	}
	c := m.d.c
	info, err := c.stat(m.d.ctx, name)
	if isNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	if info.IsDir || name == "/dev/null" {
		return true, nil // it can be opened and has no line
	}
	data, err := c.readCounted(m.d.ctx, name, DefaultMaxFileBytes)
	if err != nil {
		return true, fmt.Errorf("%s: %w", name, err)
	}
	if err := c.notMountedHere(data); err != nil {
		return true, fmt.Errorf("%s: %w", name, err)
	}
	if info.Mode.Perm()&0o002 != 0 {
		// MariaDB leaves out a file that everybody may write, but not on a disk that is read only.
		// When nothing in it counts both are the same.
		before := len(m.options)
		if err := m.text(name, string(data), depth); err != nil {
			return true, err
		}
		if len(m.options) != before {
			m.doubt = name + " can be written by everybody, and whether the server reads it is not known"
		}
		return true, nil
	}
	return true, m.text(name, string(data), depth)
}

func (m *mariaFiles) text(name, text string, depth int) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: %s: %w", name, fmt.Sprintf(format, args...), errConfSyntax)
	}
	if strings.IndexByte(text, 0) >= 0 {
		return fail("it is not a text file")
	}
	const blank = " \t\n\v\f\r"
	group, read := "", false
	for line := range strings.Lines(text) {
		if len(line) > maxMariaLine {
			return fail("a line is longer than MariaDB reads in one piece")
		}
		line = strings.Trim(line, blank)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '!' {
			if depth >= maxMariaDepth {
				continue // MariaDB says so and goes on
			}
			if err := m.include(name, strings.TrimLeft(line[1:], blank), depth); err != nil {
				return err
			}
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				return fail("a group has no end, and the server does not start with it")
			}
			group = strings.TrimRight(line[1:end], blank)
			read = m.groups[group]
			continue
		}
		if group == "" {
			return fail("an option stands in front of every group, and the server does not start with it")
		}
		maybe := !read && mariaGroupRE.MatchString(group) && !m.versioned()
		if !read && !maybe {
			continue
		}
		line = mariaComment(line)
		key, value, has := strings.Cut(line, "=")
		o, fixed, err := mariaOption(strings.TrimRight(key, blank))
		if err != nil {
			return err
		}
		if o == "" {
			continue
		}
		if maybe {
			return fail("a group is for one version, and which one runs is not known")
		}
		if fixed != "" {
			value = fixed
		} else if !has {
			value = ""
		}
		value = strings.Trim(value, blank)
		if n := len(value); n > 1 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
			value = value[1 : n-1]
		}
		m.options = append(m.options, option{o, value})
	}
	return nil
}

// versioned reports whether the version of the server is known, so that the group of another
// version is one that does not count.
func (m *mariaFiles) versioned() bool {
	for g := range m.groups {
		if mariaGroupRE.MatchString(g) {
			return true
		}
	}
	return false
}

// mariaComment cuts a comment off. In quotes # is a sign like others.
func mariaComment(s string) string {
	quote, escaped := byte(0), false
	for i := 0; i < len(s); i++ {
		if (s[i] == '\'' || s[i] == '"') && !escaped {
			if quote == 0 {
				quote = s[i]
			} else if quote == s[i] {
				quote = 0
			}
		}
		if quote == 0 && s[i] == '#' {
			return s[:i]
		}
		escaped = quote != 0 && s[i] == '\\' && !escaped
	}
	return s
}

// include follows !include and !includedir. Of a directory the files that end in .cnf count, in
// the order of their names. An included file that is not there is left out.
func (m *mariaFiles) include(from, directive string, depth int) error {
	word, arg := directive, ""
	if n := strings.IndexAny(directive, " \t\v\f\r"); n >= 0 {
		word, arg = directive[:n], strings.Trim(directive[n:], " \t\v\f\r")
	}
	if word != "include" && word != "includedir" {
		return nil // MariaDB leaves it out
	}
	if !strings.HasPrefix(arg, "/") {
		return fmt.Errorf("%s: it includes a file by a name that is relative to a directory that is not known: %w", from, errConfSyntax)
	}
	arg = cleanAbs(arg)
	if word == "include" {
		there, err := m.file(arg, depth+1)
		if !there {
			m.d.c.notThere(m.d.ctx, arg)
		}
		return err
	}
	entries, err := m.d.c.readDir(m.d.ctx, arg)
	if err != nil {
		if isNotExist(err) {
			return fmt.Errorf("%s: it includes the directory %s, which is not there, and the server does not start with it: %w", from, arg, errConfSyntax)
		}
		return fmt.Errorf("%s: %w", arg, err)
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name, ".cnf") {
			files = append(files, arg+"/"+e.Name)
		}
	}
	slices.Sort(files)
	m.d.c.look(m.d.ctx, files)
	m.d.c.prefetchSome(m.d.ctx, files)
	for _, f := range files {
		if _, err := m.file(f, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// mariaAnswers is what follows from the options.
func mariaAnswers(options []option, maria, handed bool) func(string) told {
	last := func(name string) (string, bool) {
		for _, o := range slices.Backward(options) {
			if o.name == name {
				return o.value, true
			}
		}
		return "", false
	}
	on := func(name string) bool {
		v, ok := last(name)
		return ok && !mariaOff(v)
	}
	listens := func() told {
		if handed {
			return unread("systemd opens its sockets, and where they listen was not read")
		}
		if on("skip-networking") {
			return told{value: applies.NotListening}
		}
		var at []string
		add := func(name string) {
			v, ok := last(name)
			if !ok {
				at = append(at, "")
				return
			}
			for a := range strings.SplitSeq(v, ",") {
				at = append(at, strings.TrimSpace(a))
			}
		}
		add("bind-address")
		if !maria { // the second protocol of MySQL has a port of its own, on unless somebody says no
			if v, ok := last("mysqlx"); !ok || !mariaOff(v) {
				add("mysqlx-bind-address")
			}
			if _, ok := last("admin-address"); ok {
				add("admin-address")
			}
		}
		return told{value: reach(at)}
	}
	return func(key string) told {
		if libraries := mariaPlugins[key]; libraries != nil {
			return usedIf(slices.ContainsFunc(options, func(o option) bool {
				return strings.HasPrefix(o.name, "plugin-load") && slices.ContainsFunc(libraries, func(l string) bool { return strings.Contains(o.value, l) })
			}))
		}
		switch key {
		case "listens":
			return listens()
		case "galera":
			provider, ok := last("wsrep-provider")
			return usedIf(on("wsrep-on") || ok && provider != "" && !strings.EqualFold(provider, "none"))
		case "performance-schema":
			if _, ok := last("performance-schema"); !ok {
				return usedIf(!maria) // MySQL has it on, and MariaDB off
			}
			return usedIf(on("performance-schema"))
		}
		return unread("this engine has no reader for it")
	}
}

// mariaSeen is what a running server shows: every plugin that is not a part of the program is a
// library, and so is Galera.
func mariaSeen(key string, v *processView) string {
	for _, l := range mariaPlugins[key] {
		if v.has(l + ".so") {
			return applies.Used
		}
	}
	switch key {
	case "galera":
		if v.has(galeraLibraries...) {
			return applies.Used
		}
	case "listens":
		if slices.ContainsFunc(v.listeners, func(l model.Listener) bool { return l.Proto == "tcp" && !ofThisMachine(l.Address) }) {
			return applies.Network
		}
	}
	return ""
}

// mariaInside are the questions that the files alone do not answer: INSTALL PLUGIN writes into a
// table, and Galera can be switched on while the server runs.
func mariaInside(key string) bool { return strings.HasPrefix(key, "plugin.") || key == "galera" }
