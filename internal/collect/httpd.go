package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// httpdLayout is one way distributions install the Apache HTTP Server.
type httpdLayout struct {
	config string
	root   string // the compiled-in ServerRoot
	// envvars is a shell file with the environment of the server, "" when
	// the layout has none.
	envvars string
	// static are the modules compiled into the packages of this layout. Nil
	// when it is not known: then only a live target tells.
	static []string
}

// httpdLayouts are looked for in this order. The static modules were read with
// "apache2 -l" and "httpd -l" on Debian 12 and Rocky Linux 9.
var httpdLayouts = []httpdLayout{
	{"/etc/apache2/apache2.conf", "/etc/apache2", "/etc/apache2/envvars",
		[]string{"core.c", "mod_so.c", "mod_watchdog.c", "http_core.c", "mod_log_config.c", "mod_logio.c", "mod_version.c", "mod_unixd.c"}},
	{"/etc/httpd/conf/httpd.conf", "/etc/httpd", "", []string{"core.c", "mod_so.c", "http_core.c"}},
	{"/usr/local/apache2/conf/httpd.conf", "/usr/local/apache2", "", nil},
	{"/etc/apache2/httpd.conf", "/etc/apache2", "", nil}, // Alpine
}

var httpdProgram = program{
	names: []string{"httpd", "apache2", "apachectl", "apache2ctl"},
	units: []string{"httpd.service", "apache2.service"},
	known: []string{"httpd"},
	// The first one is for apachectl of Debian. The others tell the PHP inside
	// the server where its files are.
	vars: []string{"APACHE_ARGUMENTS", "PHPRC", "PHP_INI_SCAN_DIR"},
}

// httpdBinaries are tried in order for "-v" and "-l", which print the version
// and the static modules without reading a configuration.
var httpdBinaries = []string{"httpd", "apache2", "/usr/local/apache2/bin/httpd"}

// httpdPackages are package names whose version is the version of the server.
var httpdPackages = []string{"apache2", "apache2-bin", "httpd", "httpd-core"}

const (
	maxHTTPDFiles   = 2000
	maxHTTPDDepth   = 128
	maxHTTPDBytes   = 16 << 20
	maxHTTPDNesting = 32
)

// collectHTTPD fills facts.HTTPD: version, loaded modules and the directives
// that were asked for, from the configuration files with everything they
// include.
//
// The conditions that the server decides while it reads its files are decided
// here too: IfModule, IfDefine, IfVersion and IfFile. When one cannot be
// decided, every directive asked for that stands inside becomes unknown.
// Conditions that depend on a request (If) are blocks like any other.
//
// The collector never runs the server with its configuration. Files named
// .htaccess are not read: whether they count is what AllowOverride says.
func (c *collector) collectHTTPD(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactHTTPD); err != nil {
		return err
	}
	fact, unknown, err := c.readHTTPD(ctx, r.Keys.List())
	if err != nil {
		c.unknown(model.UnknownHTTPD, confReason(err))
		return nil
	}
	if why := c.otherServer(ctx, httpdProgram.known, fact.Config, nil); why != "" {
		c.unknown(model.UnknownHTTPD, why)
		return nil
	}
	for path, reason := range unknown {
		c.unknown(path, reason)
	}
	c.facts.HTTPD = fact
	return nil
}

func (c *collector) readHTTPD(ctx context.Context, keys []string) (*model.HTTPDFact, map[string]string, error) {
	launches, err := c.httpdStarts(ctx)
	if err != nil {
		return nil, nil, err
	}
	layout, err := c.httpdLayout(ctx, launches)
	if err != nil {
		return nil, nil, err
	}
	return c.readHTTPDLayout(ctx, launches, layout, keys, true)
}

// readHTTPDLayout reads the configuration of one layout for a server that is
// started in the given ways. asked says whether the server that httpdBinaries
// finds is the one in question, so that it can be asked for its version.
func (c *collector) readHTTPDLayout(ctx context.Context, launches []launch, layout *httpdLayout, keys []string, asked bool) (*model.HTTPDFact, map[string]string, error) {
	p := &httpdParser{
		c: c, root: layout.root, wanted: map[string]bool{}, places: map[string][]model.Setting{},
		doubtful: map[string]string{}, modules: map[string]string{}, sources: map[string]bool{},
		vars: map[string]string{}, maybe: map[string]bool{}, envKnown: layout.envvars != "",
	}
	for _, key := range keys {
		p.wanted[key] = true
	}
	fact := &model.HTTPDFact{Config: layout.config}
	unknown := map[string]string{}

	// Version and static modules.
	version, reason := "", "the version of this build is not known"
	if asked {
		version, reason = c.httpdVersion(ctx)
	}
	if version == "" {
		unknown[model.UnknownHTTPDVersion] = reason
	}
	fact.Version, p.version = version, version
	static := layout.static
	if c.live && asked {
		if list, err := c.httpdStatic(ctx); err == nil {
			static = list
		} else if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
	}
	p.staticKnown = static != nil
	for _, source := range static {
		p.sources[source] = true
		p.modules[staticIdentifier(source)] = source
	}

	// Environment and options.
	if layout.envvars != "" {
		text, err := c.readText(ctx, layout.envvars)
		if err != nil && !isNotExist(err) {
			return nil, nil, err
		}
		if p.vars, err = c.parseEnvvars(text); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", layout.envvars, err)
		}
	}
	before, after, err := p.options(launches, layout)
	if err != nil {
		return nil, nil, err
	}
	for _, line := range before {
		if err := p.parseText(ctx, "the command line", line, 0); err != nil {
			return nil, nil, err
		}
	}
	if err := p.parseFile(ctx, layout.config, 0); err != nil {
		return nil, nil, err
	}
	for _, line := range after {
		if err := p.parseText(ctx, "the command line", line, 0); err != nil {
			return nil, nil, err
		}
	}

	fact.Directives = model.Settings{}
	for _, key := range keys {
		places, reason := cleanPlaces(key, p.places[key])
		if why, ok := p.doubtful[key]; ok {
			reason = why
		}
		if reason != "" {
			unknown[model.UnknownHTTPDDirective(key)] = reason
			continue
		}
		fact.Directives[key] = places
	}
	switch {
	case !p.staticKnown:
		unknown[model.UnknownHTTPDModules] = "the modules compiled into this build are not known"
	case p.modulesDoubt != "":
		unknown[model.UnknownHTTPDModules] = p.modulesDoubt
	default:
		fact.Modules = make([]string, 0, len(p.modules))
		for id := range p.modules {
			fact.Modules = append(fact.Modules, id)
		}
		sort.Strings(fact.Modules)
	}
	return fact, unknown, nil
}

// httpdStarts returns the ways the server is started that count: the running
// server when there is one and systemd does not run, as in a container whose
// image has a unit that nothing uses. Else the units count too.
func (c *collector) httpdStarts(ctx context.Context) ([]launch, error) {
	list, err := c.starts(ctx, httpdProgram)
	if err != nil {
		return nil, err
	}
	var running []launch
	for _, l := range list {
		if l.running() {
			running = append(running, l)
		}
	}
	if len(running) == 0 || !c.anchored(ctx, running) {
		return list, nil
	}
	booted, _, err := c.exists(ctx, systemdRunning)
	if err != nil {
		return nil, err
	}
	if booted {
		return list, nil
	}
	return running, nil
}

// httpdLayout finds the main configuration file: the one the server is started
// with, or the only one of the known places that is there. A server that is
// started without the options -f and -d reads the second one. So two ways to
// start it with different files leave open which one counts.
func (c *collector) httpdLayout(ctx context.Context, launches []launch) (*httpdLayout, error) {
	var found []httpdLayout
	for _, l := range httpdLayouts {
		have, isDir, err := c.exists(ctx, l.config)
		if err != nil {
			return nil, err
		}
		if have && !isDir {
			found = append(found, l)
		}
	}
	type start struct{ file, root string } // empty for the default
	starts := map[start]bool{}
	for _, l := range launches {
		if len(l.argv) == 0 {
			continue // a script. Its text is looked at for options later
		}
		var this start
		for i := 1; i < len(l.argv); i++ {
			for _, option := range []string{"-f", "-d"} {
				value, ok := strings.CutPrefix(l.argv[i], option)
				if !ok {
					continue
				}
				if value == "" && i+1 < len(l.argv) {
					value = l.argv[i+1]
				}
				if option == "-f" {
					this.file = value
				} else {
					this.root = value
				}
			}
		}
		if this.root == "" && this.file != "" && len(found) == 1 && c.sameFile(ctx, found[0].config, this.file) {
			this.file = "" // the default one, by name
		}
		starts[this] = true
	}
	if len(starts) > 1 {
		return nil, fmt.Errorf("the server is started with two different configurations: %w", errConfSyntax)
	}
	named, root := "", ""
	for s := range starts {
		named, root = s.file, s.root
	}
	if named != "" || root != "" {
		if named == "" || !strings.HasPrefix(named, "/") {
			if !strings.HasPrefix(root, "/") {
				return nil, fmt.Errorf("the server is started with a configuration file that is relative to an unknown directory: %w", errConfSyntax)
			}
			if named == "" {
				return nil, fmt.Errorf("the server is started with the root directory %s: %w", printable(root, 100), errConfSyntax)
			}
			named = root + "/" + named
		}
		for _, l := range httpdLayouts {
			if c.sameFile(ctx, l.config, named) {
				if root != "" {
					l.root = root
				}
				return &l, nil
			}
		}
		if root == "" {
			// A relative Include is relative to a compiled-in directory. A
			// ServerRoot line in the file replaces it.
			root = "/nonexistent"
		}
		return &httpdLayout{config: cleanAbs(named), root: root}, nil
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("no configuration of the Apache HTTP Server in the known locations: %w", errConfSyntax)
	case 1:
		return &found[0], nil
	}
	return nil, fmt.Errorf("there are two configurations of the Apache HTTP Server, %s and %s: %w", found[0].config, found[1].config, errConfSyntax)
}

// httpdVersion returns the version of the server.
func (c *collector) httpdVersion(ctx context.Context) (version, reason string) {
	if c.live {
		for _, bin := range httpdBinaries {
			res, err := c.run(ctx, bin, "-v")
			if errors.Is(err, ErrCommandNotFound) {
				continue
			}
			if err != nil {
				return "", bin + " -v: " + why(err)
			}
			if m := productProbes[model.ProductHTTPD].version.FindStringSubmatch(string(res.Stdout) + "\n" + string(res.Stderr)); m != nil {
				return m[1], ""
			}
			return "", bin + " -v printed no version this engine recognises"
		}
	}
	for _, name := range httpdPackages {
		if p, ok := c.facts.Pkg[name]; ok {
			if v := upstreamVersion(p.Version); productVerRE.MatchString(v) {
				return v, ""
			}
		}
	}
	return "", "no command and no package tells the version"
}

// httpdStatic returns the source names of the modules compiled in.
func (c *collector) httpdStatic(ctx context.Context) ([]string, error) {
	for _, bin := range httpdBinaries {
		res, err := c.run(ctx, bin, "-l")
		if errors.Is(err, ErrCommandNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		list := parseHTTPDStatic(string(res.Stdout))
		if list == nil {
			return nil, errConfSyntax
		}
		return list, nil
	}
	return nil, ErrCommandNotFound
}

// parseHTTPDStatic reads "httpd -l": a heading and one source name per line.
func parseHTTPDStatic(out string) []string {
	var list []string
	for _, line := range strings.Split(out, "\n") {
		if name := strings.TrimSpace(line); strings.HasSuffix(name, ".c") && !strings.Contains(name, " ") {
			list = append(list, name)
		}
	}
	for _, name := range list {
		if name == "core.c" {
			return list
		}
	}
	return nil
}

// upstreamVersion cuts epoch and packaging revision from a package version:
// "2.4.62-1~deb12u2" gives "2.4.62".
func upstreamVersion(v string) string {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexAny(v, "+~"); i >= 0 {
		v = v[:i]
	}
	return v
}

// mpmSources are modules whose source name does not follow from the name of
// the file. "mod_x.so" comes from "mod_x.c" for all others that start with
// "mod_".
var mpmSources = map[string]string{
	"mod_mpm_event.so": "event.c", "mod_mpm_worker.so": "worker.c", "mod_mpm_prefork.so": "prefork.c",
	"mod_ldap.so": "util_ldap.c", "libphp7.so": "mod_php7.c", "libphp5.so": "mod_php5.c", "libphp.so": "mod_php.c",
}

var phpModuleRE = regexp.MustCompile(`^libphp([0-9])\.[0-9]\.so$`)

// moduleSource returns the source name of a loadable module, "" when it
// cannot be told from the name of the file.
func moduleSource(file string) string {
	base := path.Base(file)
	if s, ok := mpmSources[base]; ok {
		return s
	}
	if m := phpModuleRE.FindStringSubmatch(base); m != nil {
		if m[1] >= "8" {
			return "mod_php.c"
		}
		return "mod_php" + m[1] + ".c"
	}
	if strings.HasPrefix(base, "mod_") && strings.HasSuffix(base, ".so") {
		return strings.TrimSuffix(base, ".so") + ".c"
	}
	return ""
}

// staticIdentifier returns the identifier of a compiled-in module, the way
// "httpd -M" prints it: "mod_log_config.c" is "log_config_module".
func staticIdentifier(source string) string {
	switch source {
	case "core.c":
		return "core_module"
	case "http_core.c":
		return "http_module"
	case "event.c", "worker.c", "prefork.c":
		return "mpm_" + strings.TrimSuffix(source, ".c") + "_module"
	}
	return strings.TrimSuffix(strings.TrimPrefix(source, "mod_"), ".c") + "_module"
}

var (
	envExportRE  = regexp.MustCompile(`^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	envDefaultRE = regexp.MustCompile(`^:\s+"?\$\{([A-Za-z_][A-Za-z0-9_]*):?=([^}]*)\}"?$`)
)

// parseEnvvars reads the assignments of Debian's envvars file. It is a shell
// script. Only plain assignments are followed, with the variables set before
// and $SUFFIX empty, as for the first instance.
//
// Each value can hold others, so a few lines can stand for any amount of
// text. The error says that there is too much of it.
func (c *collector) parseEnvvars(text string) (map[string]string, error) {
	vars := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		var name, value string
		if m := envDefaultRE.FindStringSubmatch(line); m != nil {
			name, value = m[1], m[2]
		} else if m := envExportRE.FindStringSubmatch(line); m != nil {
			name, value = m[1], m[2]
		} else {
			continue
		}
		if strings.Contains(value, "`") || strings.Contains(value, "$(") {
			delete(vars, name)
			continue
		}
		quoted := strings.HasPrefix(value, "'")
		value = unquoteEnv(value)
		if !quoted {
			var err error
			value = shellVarRE.ReplaceAllStringFunc(value, func(m string) string {
				v := vars[strings.Trim(m, "${}")]
				if err == nil {
					err = c.countMade(len(v))
				}
				if err != nil {
					return ""
				}
				return v
			})
			if err != nil {
				return nil, err
			}
		}
		vars[name] = value
	}
	return vars, nil
}

var shellVarRE = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}`)

// httpdParser reads the configuration in the order the server does.
type httpdParser struct {
	c       *collector
	root    string // ServerRoot
	version string

	wanted   map[string]bool
	places   map[string][]model.Setting
	doubtful map[string]string // wanted directive -> why it is unknown

	modules      map[string]string // identifier -> source name, "" when not known
	sources      map[string]bool   // source names of all modules
	staticKnown  bool
	modulesDoubt string // why the module list is not complete

	// vars holds Define and the environment. A name in maybe may or may not
	// be defined, or has a value that is not known.
	vars     map[string]string
	defined  map[string]bool // -D and Define
	maybe    map[string]bool
	optional bool // the options of the server are not known
	envKnown bool

	blocks  []httpdBlock
	numbers int
	files   int
	bytes   int
	// failed is the reason to give up that a function without an error found:
	// variables that make too much text.
	failed error
	doubt  string // why the lines being read may not count, "" when they do
}

type httpdBlock struct {
	name   string // lower case
	number int
}

// options takes -D, -C and -c from the ways the server is started.
func (p *httpdParser) options(launches []launch, layout *httpdLayout) (before, after []string, err error) {
	p.defined = map[string]bool{}
	starts, count := 0, map[string]int{}
	for _, l := range launches {
		argv := l.argv
		if argv == nil {
			if strings.Contains(l.text, "-D") || strings.Contains(l.text, "-f ") || strings.Contains(l.text, "-c ") {
				p.optional = true
			}
			continue
		}
		if base := path.Base(argv[0]); base == "apachectl" || base == "apache2ctl" {
			// The script reads envvars, so what that file sets goes before the
			// environment the script is started with.
			more, set := p.vars["APACHE_ARGUMENTS"]
			if !set {
				more = l.env["APACHE_ARGUMENTS"]
			}
			argv = append(append([]string{}, argv...), systemdWords(more)...)
		}
		starts++
		mine := map[string]bool{}
		for i := 1; i < len(argv); i++ {
			for _, option := range []string{"-D", "-C", "-c"} {
				value, ok := strings.CutPrefix(argv[i], option)
				if !ok {
					continue
				}
				if value == "" && i+1 < len(argv) {
					i++
					value = argv[i]
				}
				switch option {
				case "-D":
					mine[value] = true
				case "-C":
					before = append(before, value)
				case "-c":
					after = append(after, value)
				}
				break
			}
		}
		for name := range mine {
			count[name]++
		}
	}
	if starts == 0 {
		p.optional = true
	}
	for name, n := range count {
		if n == starts {
			p.defined[name] = true
		} else {
			p.maybe[name] = true
		}
	}
	if (len(before) > 0 || len(after) > 0) && starts > 1 {
		return nil, nil, fmt.Errorf("the server is started in two ways, with directives on the command line: %w", errConfSyntax)
	}
	return before, after, nil
}

func (p *httpdParser) parseFile(ctx context.Context, file string, depth int) error {
	if p.files++; p.files > maxHTTPDFiles || depth > maxHTTPDDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	data, err := p.c.readCounted(ctx, file, DefaultMaxFileBytes)
	if err == nil {
		err = p.c.notMountedHere(data)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if p.bytes += len(data); p.bytes > maxHTTPDBytes {
		return fmt.Errorf("more than %d bytes of configuration: %w", maxHTTPDBytes, ErrTooLarge)
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return fmt.Errorf("%s is not a text file: %w", file, errConfSyntax)
	}
	return p.parseText(ctx, file, string(data), depth)
}

// httpdLines returns the logical lines: a backslash at the end continues a
// line, also a comment, and whatever stands before the backslash. "C:\\dir\\"
// at the end of a comment makes the next line a part of it.
func httpdLines(text string) []string {
	var out []string
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line, last, open := joinContinued(lines, i, withoutCR(lines[i]), withoutCR)
		if i = last; open {
			line += "\\"
		}
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			out = append(out, line)
		}
	}
	return out
}

func (p *httpdParser) parseText(ctx context.Context, file, text string, depth int) error {
	base := len(p.blocks)
	// conditions are the open conditional sections of this file.
	type condition struct {
		name  string
		doubt string // of the lines around it
	}
	var open []any // condition or nil for a block
	lines := httpdLines(text)
	for i := 0; i < len(lines); i++ {
		if p.failed != nil {
			return fmt.Errorf("%s: %w", file, p.failed)
		}
		name, rest := httpdWord(lines[i])
		lower := strings.ToLower(name)
		if !strings.HasPrefix(name, "<") {
			if err := p.directive(ctx, lower, rest, file, depth); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(name, "</") {
			closing := strings.TrimSuffix(lower[2:], ">")
			if len(open) == 0 {
				return fmt.Errorf("%s: </%s> closes nothing: %w", file, printable(closing, 60), errConfSyntax)
			}
			last := open[len(open)-1]
			open = open[:len(open)-1]
			if cond, ok := last.(condition); ok {
				if cond.name != closing {
					return fmt.Errorf("%s: </%s> closes <%s>: %w", file, printable(closing, 60), cond.name, errConfSyntax)
				}
				p.doubt = cond.doubt
				continue
			}
			if block := p.blocks[len(p.blocks)-1]; block.name != closing {
				return fmt.Errorf("%s: </%s> closes <%s>: %w", file, printable(closing, 60), block.name, errConfSyntax)
			}
			p.blocks = p.blocks[:len(p.blocks)-1]
			continue
		}
		section := strings.TrimSuffix(lower[1:], ">")
		end := strings.LastIndexByte(rest, '>')
		switch {
		case end >= 0:
			rest = rest[:end]
		case !strings.HasSuffix(name, ">"):
			return fmt.Errorf("%s: <%s has no closing bracket: %w", file, printable(section, 60), errConfSyntax)
		}
		if len(open) >= maxHTTPDNesting {
			return fmt.Errorf("%s: sections are nested too deep: %w", file, errConfSyntax)
		}
		if section == "perl" {
			return fmt.Errorf("%s holds a <Perl> section, which builds the configuration with a program: %w", file, errConfSyntax)
		}
		if section == "macro" {
			// What a macro holds counts where it is used, with its
			// parameters filled in.
			body, next, err := httpdSkip(lines, i+1, "macro")
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			for _, line := range body {
				p.mark(line, "it stands in a macro")
			}
			i = next
			continue
		}
		if known, holds, reason := p.condition(ctx, section, rest); known {
			switch holds {
			case isYes:
				open = append(open, condition{section, p.doubt})
			case isNo:
				_, next, err := httpdSkip(lines, i+1, section)
				if err != nil {
					return fmt.Errorf("%s: %w", file, err)
				}
				i = next
			default:
				open = append(open, condition{section, p.doubt})
				if p.doubt == "" {
					p.doubt = reason
				}
			}
			continue
		}
		p.numbers++
		p.blocks = append(p.blocks, httpdBlock{section, p.numbers})
		open = append(open, nil)
		p.record(section, p.args(rest), true)
	}
	if p.failed != nil {
		return fmt.Errorf("%s: %w", file, p.failed)
	}
	// The server takes the end of a file for the end of a condition.
	for len(open) > 0 {
		cond, ok := open[len(open)-1].(condition)
		if !ok {
			break
		}
		p.doubt = cond.doubt
		open = open[:len(open)-1]
	}
	if len(open) != 0 || len(p.blocks) != base {
		return fmt.Errorf("%s: a section is not closed: %w", file, errConfSyntax)
	}
	return nil
}

// httpdSkip returns the lines up to the one that closes a section, and its
// index.
func httpdSkip(lines []string, i int, section string) (body []string, end int, err error) {
	stack := []string{section}
	for ; i < len(lines); i++ {
		name, _ := httpdWord(lines[i])
		name = strings.TrimSuffix(strings.ToLower(name), ">")
		switch {
		case strings.HasPrefix(name, "</"):
			if stack[len(stack)-1] != name[2:] {
				return nil, 0, fmt.Errorf("<%s> is not closed: %w", stack[len(stack)-1], errConfSyntax)
			}
			if stack = stack[:len(stack)-1]; len(stack) == 0 {
				return body, i, nil
			}
		case strings.HasPrefix(name, "<"):
			stack = append(stack, name[1:])
		}
		body = append(body, lines[i])
	}
	return nil, 0, fmt.Errorf("<%s> is not closed: %w", section, errConfSyntax)
}

// mark makes a directive unknown when it was asked for.
func (p *httpdParser) mark(line, reason string) {
	name, _ := httpdWord(line)
	name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(name), "<"), ">")
	if p.wanted[name] {
		if _, ok := p.doubtful[name]; !ok {
			p.doubtful[name] = reason
		}
	}
	if name == "loadmodule" {
		p.modulesDoubt = "a LoadModule line " + strings.TrimPrefix(reason, "it ")
	}
}

type answer3 int

const (
	isNo answer3 = iota
	isYes
	isMaybe
)

func answerOf(b bool) answer3 {
	if b {
		return isYes
	}
	return isNo
}

func (a answer3) not() answer3 {
	switch a {
	case isYes:
		return isNo
	case isNo:
		return isYes
	}
	return a
}

// condition decides a section that the server decides while it reads the
// file. known is false for every other section.
func (p *httpdParser) condition(ctx context.Context, section, rest string) (known bool, holds answer3, reason string) {
	words := p.args(rest)
	arg := ""
	if len(words) > 0 {
		arg = words[0]
	}
	negated := false
	negate := func() {
		if section != "ifversion" && strings.HasPrefix(arg, "!") {
			negated, arg = true, arg[1:]
		}
	}
	switch section {
	case "ifmodule":
		negate()
		holds = p.hasModule(arg)
		reason = "it stands in a section for the module " + printable(arg, 60) + ", and whether that module is loaded is not known"
	case "ifdefine":
		negate()
		switch {
		case p.defined[arg]:
			holds = isYes
		case p.maybe[arg] || p.optional:
			holds = isMaybe
		}
		reason = "it stands in a section that depends on the option -D " + printable(arg, 60) + " of the server"
	case "ifversion":
		holds = httpdVersionMatches(p.version, rest)
		reason = "it stands in a section for a version of the server"
	case "iffile":
		negate()
		if !strings.HasPrefix(arg, "/") {
			arg = p.root + "/" + arg
		}
		have, _, err := p.c.exists(ctx, cleanAbs(arg))
		holds = answerOf(have)
		if err != nil {
			holds = isMaybe
		}
		reason = "it stands in a section that depends on a file that cannot be looked at"
	case "ifdirective", "ifsection":
		holds = isMaybe
		reason = "it stands in a section that depends on what the build supports"
	default:
		return false, isNo, ""
	}
	if negated {
		holds = holds.not()
	}
	return true, holds, reason
}

// hasModule answers <IfModule name>, where name is the identifier or the name
// of the source file.
func (p *httpdParser) hasModule(name string) answer3 {
	if _, ok := p.modules[name]; ok || p.sources[name] {
		if p.maybe["module "+name] {
			return isMaybe
		}
		return isYes
	}
	if p.maybe["module "+name] || !p.staticKnown {
		return isMaybe
	}
	if strings.HasSuffix(name, ".c") {
		for _, source := range p.modules {
			if source == "" {
				return isMaybe // one of the modules has a source name that is not known
			}
		}
	}
	return isNo
}

// httpdVersionMatches answers <IfVersion [[!]operator] version>.
func httpdVersionMatches(version, rest string) answer3 {
	if version == "" {
		return isMaybe
	}
	rest = strings.TrimSpace(rest)
	negated := strings.HasPrefix(rest, "!")
	rest = strings.TrimPrefix(rest, "!")
	op := rest[:len(rest)-len(strings.TrimLeft(rest, "=<>~"))]
	want := strings.TrimSpace(rest[len(op):])
	want = strings.Trim(want, `"'`)
	if strings.HasPrefix(want, "/") || op == "~" {
		pattern := strings.TrimSuffix(strings.TrimPrefix(want, "/"), "/")
		re, err := regexp.Compile(pattern)
		if err != nil {
			return isMaybe
		}
		holds := answerOf(re.MatchString(version))
		if negated {
			return holds.not()
		}
		return holds
	}
	a, ok1 := versionNumbers(version)
	b, ok2 := versionNumbers(want)
	if !ok1 || !ok2 {
		return isMaybe
	}
	diff := 0
	for i := range a {
		if a[i] != b[i] {
			diff = 1
			if a[i] < b[i] {
				diff = -1
			}
			break
		}
	}
	var holds answer3
	switch op {
	case "", "=", "==":
		holds = answerOf(diff == 0)
	case ">":
		holds = answerOf(diff > 0)
	case ">=":
		holds = answerOf(diff >= 0)
	case "<":
		holds = answerOf(diff < 0)
	case "<=":
		holds = answerOf(diff <= 0)
	default:
		return isMaybe
	}
	if negated {
		return holds.not()
	}
	return holds
}

func versionNumbers(s string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > 3 {
		return out, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// directive handles one line that is not a section.
func (p *httpdParser) directive(ctx context.Context, name, rest, file string, depth int) error {
	args := p.args(rest)
	switch name {
	case "loadmodule":
		if len(args) == 2 {
			source := moduleSource(args[1])
			if p.doubt != "" {
				p.modulesDoubt = "a LoadModule line stands in a section whose condition is not known"
				p.maybe["module "+args[0]] = true
				p.maybe["module "+source] = true
			} else {
				p.modules[args[0]] = source
				if source != "" {
					p.sources[source] = true
				}
			}
		}
	case "define":
		if len(args) > 0 {
			if p.doubt != "" || len(args) > 1 && strings.Contains(args[1], "${") {
				p.maybe[args[0]] = true
			} else {
				p.defined[args[0]] = true
				delete(p.maybe, args[0])
				if len(args) > 1 {
					p.vars[args[0]] = args[1]
				}
			}
		}
	case "undefine":
		if len(args) > 0 {
			if p.doubt != "" {
				p.maybe[args[0]] = true
			} else {
				delete(p.defined, args[0])
				delete(p.maybe, args[0])
				delete(p.vars, args[0])
			}
		}
	case "serverroot":
		if len(args) == 1 && len(p.blocks) == 0 {
			if p.doubt != "" || strings.Contains(args[0], "${") {
				return fmt.Errorf("%s: ServerRoot is not known: %w", file, errConfSyntax)
			}
			p.root = strings.TrimRight(args[0], "/")
		}
	case "include", "includeoptional":
		if len(args) != 1 {
			return fmt.Errorf("%s: %s takes one argument: %w", file, name, errConfSyntax)
		}
		if err := p.include(ctx, args[0], name == "include", file, depth); err != nil {
			return err
		}
	}
	p.record(name, args, false)
	return nil
}

// include reads the files of an Include line: a file, a directory with
// everything below it, or a pattern.
func (p *httpdParser) include(ctx context.Context, pattern string, must bool, file string, depth int) error {
	if strings.Contains(pattern, "${") {
		return fmt.Errorf("%s includes files by a variable that is not known: %w", file, errConfSyntax)
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = p.root + "/" + pattern
	}
	pattern = cleanAbs(pattern)
	files := []string{pattern}
	if hasGlobMeta(pattern) {
		var err error
		if files, err = p.c.glob(ctx, pattern); err != nil {
			return fmt.Errorf("%s: %s: %w", file, printable(pattern, 100), err)
		}
	}
	p.c.prefetch(ctx, files)
	found := false
	for _, f := range files {
		have, isDir, err := p.c.exists(ctx, f)
		if err != nil {
			return err
		}
		if !have {
			continue
		}
		found = true
		if !isDir {
			if err := p.parseFile(ctx, f, depth+1); err != nil {
				return err
			}
			continue
		}
		entries, err := p.c.readDir(ctx, f)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		if depth >= maxHTTPDDepth {
			return fmt.Errorf("%s: directories are nested too deep: %w", f, errConfSyntax)
		}
		for _, e := range entries {
			if err := p.include(ctx, f+"/"+escapeGlob(e.Name), true, file, depth+1); err != nil {
				return err
			}
		}
	}
	if !found && must {
		if p.doubt != "" {
			return nil
		}
		return fmt.Errorf("%s includes %s, which is not there: %w", file, printable(pattern, 100), errConfSyntax)
	}
	return nil
}

func escapeGlob(name string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(name)
}

// record keeps a directive that was asked for. opens is true for a section,
// whose block is already the last one.
func (p *httpdParser) record(name string, args []string, opens bool) {
	if !p.wanted[name] {
		return
	}
	if p.doubt != "" {
		if _, ok := p.doubtful[name]; !ok {
			p.doubtful[name] = p.doubt
		}
		return
	}
	for _, a := range args {
		if m := httpdVarRE.FindStringSubmatch(a); m != nil && (p.maybe[m[1]] || !p.envKnown) {
			if _, ok := p.doubtful[name]; !ok {
				p.doubtful[name] = "it uses the variable " + printable(m[1], 60) + ", whose value is not known"
			}
			return
		}
	}
	args = redactHTTPD(name, args)
	s := model.Setting{Value: strings.Join(args, " "), Args: args}
	var names []string
	for i, b := range p.blocks {
		// A section stands in the blocks around it and opens its own.
		if !opens || i < len(p.blocks)-1 {
			names = append(names, b.name)
		}
		s.Blocks = append(s.Blocks, b.number)
		s.Block = b.number
	}
	s.Context = strings.Join(names, "/")
	p.places[name] = addPlace(p.places[name], s)
}

// httpdVarRE matches ${NAME}. A name with a colon is a map lookup of
// mod_rewrite.
var httpdVarRE = regexp.MustCompile(`\$\{([^}:]+)\}`)

// args splits the arguments of a directive and puts variables into them.
// A variable that is not defined stays as written, as in the server. One whose
// name says that it holds a secret is not put in, because the directive it
// stands in would not show that.
func (p *httpdParser) args(rest string) []string {
	out := []string{}
	for {
		rest = strings.TrimLeft(rest, " \t\v\f\r")
		if rest == "" {
			return out
		}
		var word string
		word, rest = httpdWord(rest)
		word = httpdVarRE.ReplaceAllStringFunc(word, func(m string) string {
			name := m[2 : len(m)-1]
			v, ok := p.vars[name]
			if !ok || p.maybe[name] || p.failed != nil {
				return m
			}
			if namesSecret(name) && v != "" {
				return Redacted
			}
			if p.failed = p.c.countMade(len(v)); p.failed != nil {
				return ""
			}
			return v
		})
		out = append(out, word)
	}
}

// httpdWord takes the first word of a line the way ap_getword_conf does. A
// quote at the start ends at the same quote. A backslash keeps a backslash,
// and inside quotes the quote. Everywhere else it stays.
func httpdWord(line string) (word, rest string) {
	line = strings.TrimLeft(line, " \t\v\f\r")
	if line == "" {
		return "", ""
	}
	quote := line[0]
	if quote == '"' || quote == '\'' {
		var b strings.Builder
		i := 1
		for ; i < len(line) && line[i] != quote; i++ {
			if line[i] == '\\' && i+1 < len(line) && (line[i+1] == '\\' || line[i+1] == quote) {
				i++
			}
			b.WriteByte(line[i])
		}
		if i < len(line) {
			i++
		}
		return b.String(), line[i:]
	}
	end := strings.IndexAny(line, " \t\v\f\r")
	if end < 0 {
		end = len(line)
	}
	return strings.ReplaceAll(line[:end], `\\`, `\`), line[end:]
}

// httpdNameValue are directives that set a variable or a header: the value
// after a name that holds a credential is removed.
var httpdNameValue = map[string]bool{
	"setenv": true, "header": true, "requestheader": true, "define": true, "php_value": true, "php_admin_value": true,
	"setenvif": true, "setenvifnocase": true, "browsermatch": true, "authnzfcgidefineprovider": true, "sessionheader": true,
}

var (
	// httpdNameRE matches what an expression reads: %{HTTP:X-Api-Key} and
	// req('X-Api-Key').
	httpdNameRE = regexp.MustCompile(`%\{([^}]*)\}|\b(?:http|req|req_novary|reqenv|env|osenv|note|resp)\s*\(\s*['"]?([^'")]*)['"]?\s*\)`)
	// httpdLiteralRE matches the text an expression compares with.
	httpdLiteralRE = regexp.MustCompile(`'[^']*'|"[^"]*"|((?:[=!]=|[=!]~|<=|>=|[<>]|-(?:eq|ne|lt|le|gt|ge|in|strmatch|strcmatch|ipmatch|fnmatch))\s*)[^\s'"%]\S*`)
)

// comparesSecret reports whether an expression reads a header or a variable
// whose name says that it holds a secret.
func comparesSecret(s string) bool {
	for _, m := range httpdNameRE.FindAllStringSubmatch(s, -1) {
		if namesSecret(m[1] + m[2]) {
			return true
		}
	}
	return false
}

// redactHTTPD removes credentials from the arguments of a directive.
func redactHTTPD(name string, args []string) []string {
	out := append([]string{}, args...)
	for i, a := range out {
		a = scrubPairs(a)
		// A program that the server starts, with its options.
		for _, prefix := range []string{"exec:", "prg:", "|", "cmd="} {
			if command, ok := strings.CutPrefix(a, prefix); ok {
				program, options, _ := strings.Cut(strings.TrimLeft(command, " "), " ")
				if a = prefix + program; strings.TrimSpace(options) != "" {
					a += " " + Redacted
				}
			}
		}
		if comparesSecret(a) && name != "rewritecond" {
			a = httpdLiteralRE.ReplaceAllString(a, "${1}"+Redacted)
		}
		out[i] = a
	}
	from := len(out)
	switch {
	case httpdNameValue[name]:
		for i, a := range out {
			if namesSecret(a) {
				from = i + 1
				break
			}
		}
	case name == "dbdparams" && len(out) > 0 && !strings.Contains(out[0], "="):
		from = 0 // host, name, password and more, told apart by their places
	case name == "authbasicfake":
		from = 1 // user and password
	case name == "rewritecond" && len(out) > 1 && comparesSecret(out[0]):
		out[1] = Redacted // what the header is compared with
	}
	for i := from; i < len(out); i++ {
		out[i] = Redacted
	}
	return out
}
