package collect

import (
	"context"
	"fmt"
	"strings"

	"provaset/internal/model"
)

// ini formats. A key of a request is "section/key", or "*/key" for the key in
// every section.

// iniLimits keep a hostile file from exhausting the scanner.
const (
	maxIniSections = 5000
	maxIniFiles    = 64
	maxIniDepth    = 16
)

// iniSection is one section with the keys it sets.
type iniSection struct {
	name string
	set  map[string]string
}

// --- Samba -------------------------------------------------------------------

var sambaProgram = program{
	names: []string{"smbd", "samba", "nmbd", "winbindd"},
	units: []string{"smbd.service", "smb.service", "samba.service", "samba-ad-dc.service"},
}

// sambaSynonyms maps other names of a parameter to the one testparm prints.
// Every pair was checked with testparm.
var sambaSynonyms = map[string]string{
	"allowhosts": "hostsallow", "browsable": "browseable", "casesignames": "casesensitive", "createmode": "createmask",
	"default": "defaultservice", "denyhosts": "hostsdeny", "directory": "path", "directorymode": "directorymask",
	"exec": "preexec", "group": "forcegroup", "ldappasswordsync": "ldappasswdsync", "lockdir": "lockdirectory",
	"maxprotocol": "servermaxprotocol", "minprotocol": "serverminprotocol", "onlyguest": "guestonly",
	"preferedmaster": "preferredmaster", "printcap": "printcapname", "printer": "printername", "printok": "printable",
	"privatedirectory": "privatedir", "protocol": "servermaxprotocol", "public": "guestok", "root": "rootdirectory",
	"rootdir": "rootdirectory", "socketaddress": "nbtclientsocketaddress", "vfsobject": "vfsobjects",
}

// sambaInverse are other names whose value has the opposite sense.
var sambaInverse = map[string]string{
	"writable": "readonly", "writeable": "readonly", "writeok": "readonly", "enablespoolss": "disablespoolss",
}

// sambaSwitch are the words Samba reads as a boolean, in any case.
var sambaSwitch = wordSet("yes", "no", "true", "false", "on", "off", "1", "0")

func isSambaSwitch(v string) bool { return sambaSwitch[strings.ToLower(v)] }

// sambaName writes a parameter name without white space and in lower case,
// which is how Samba compares names.
func sambaName(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }

// sambaParam returns the main name of a parameter and whether the given name
// has the opposite sense.
func sambaParam(name string) (string, bool) {
	name = sambaName(name)
	if main, ok := sambaInverse[name]; ok {
		return main, true
	}
	if main, ok := sambaSynonyms[name]; ok {
		return main, false
	}
	return name, false
}

func isSambaGlobal(name string) bool { return name == "global" || name == "globals" }

// sambaService is one section of smb.conf.
type sambaService struct {
	name     string // as written, white space joined
	explicit map[string]string
	defaults map[string]string // what [global] had set when the section began
	copies   bool              // a "copy" line came before a parameter was looked up
}

// sambaParser reads smb.conf the way loadparm.c does. The rules were checked
// with testparm, see testdata/oracle.
type sambaParser struct {
	c        *collector
	services []*sambaService // the first one is [global]
	current  *sambaService
	files    int
	opaque   string // why settings may come from somewhere else
	shares   string // why there may be more shares than the file has
}

// readSamba reads smb.conf.
//
// The value in a share is the one the share sets, else the one [global] set
// before the share began. A later [global] section does not reach back,
// except for parameters with a colon ("fruit:metadata"), which are looked up
// when they are used. A section that appears twice is one section.
func readSamba(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	launches, err := c.launches(ctx, sambaProgram)
	if err != nil {
		return nil, err
	}
	overridden := map[string]string{} // parameter -> who sets it
	for _, l := range launches {
		if l.argv == nil {
			if strings.Contains(l.text, "--option") || strings.Contains(l.text, "configfile") || strings.Contains(l.text, " -s") {
				return nil, fmt.Errorf("%s starts Samba with options of its own: %w", l.from, errConfSyntax)
			}
			continue
		}
		for i := 1; i < len(l.argv); i++ {
			arg, next := l.argv[i], ""
			if i+1 < len(l.argv) {
				next = l.argv[i+1]
			}
			file := ""
			switch {
			case arg == "-s" || arg == "--configfile":
				file, i = next, i+1
			case strings.HasPrefix(arg, "--configfile="):
				file = strings.TrimPrefix(arg, "--configfile=")
			case strings.HasPrefix(arg, "-s"):
				file = strings.TrimPrefix(arg, "-s")
			case strings.HasPrefix(arg, "--option"):
				option := strings.TrimPrefix(strings.TrimPrefix(arg, "--option"), "=")
				if option == "" {
					option, i = next, i+1
				}
				name, _, _ := strings.Cut(option, "=")
				param, _ := sambaParam(name)
				overridden[param] = l.from
			}
			if file != "" && !c.sameFile(ctx, file, path) {
				return nil, otherFile(l, file)
			}
		}
	}

	global := &sambaService{name: "global", explicit: map[string]string{}}
	p := &sambaParser{c: c, services: []*sambaService{global}, current: global}
	if err := p.parseFile(ctx, path, 0); err != nil {
		return nil, err
	}
	if p.opaque != "" {
		return nil, fmt.Errorf("%s: %w", p.opaque, errConfSyntax)
	}

	out := newConfAnswer()
	for _, key := range keys {
		section, name, _ := strings.Cut(key, "/")
		param, inverse := sambaParam(name)
		if from, ok := overridden[param]; ok {
			out.setUnknown(key, "it is set on the command line of "+from)
			continue
		}
		if section == "*" && p.shares != "" {
			out.setUnknown(key, p.shares)
			continue
		}
		wanted := strings.ToLower(strings.Join(strings.Fields(section), " "))
		for i, s := range p.services {
			isGlobal := i == 0
			if section != "*" && !(strings.ToLower(strings.TrimSpace(s.name)) == wanted || isGlobal && isSambaGlobal(wanted)) {
				continue
			}
			value, set := s.explicit[param]
			if !set && !isGlobal {
				if strings.Contains(param, ":") {
					value, set = global.explicit[param]
				} else {
					value, set = s.defaults[param]
				}
			}
			if s.copies {
				out.setUnknown(key, "the section ["+printable(s.name, 80)+"] copies another one")
				break
			}
			if !set {
				continue
			}
			if oddSwitch(value, isSambaSwitch) {
				out.setUnknown(key, "Samba does not accept its value as a switch")
				break
			}
			if inverse {
				if value, set = invertSwitch(value); !set {
					out.setUnknown(key, "its value is not a switch")
					break
				}
			}
			out.add(key, model.Setting{Value: value, Args: sambaList(value), Context: strings.TrimSpace(s.name), Block: i + 1})
		}
	}
	return out, nil
}

// invertSwitch returns the opposite of a boolean word.
func invertSwitch(v string) (string, bool) {
	switch strings.ToLower(v) {
	case "yes", "true", "on", "1":
		return "no", true
	case "no", "false", "off", "0":
		return "yes", true
	}
	return "", false
}

// sambaList splits a value the way Samba splits a list: at white space, commas
// and semicolons, with double quotes around a part.
func sambaList(value string) []string {
	out := []string{}
	var cur strings.Builder
	quoted, started := false, false
	for _, r := range value {
		switch {
		case r == '"':
			quoted, started = !quoted, true
		case !quoted && strings.ContainsRune(" \t,;\r\n", r):
			if started && cur.Len() > 0 {
				out = append(out, cur.String())
			}
			cur.Reset()
			started = false
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func (p *sambaParser) parseFile(ctx context.Context, file string, depth int) error {
	if p.files++; p.files > maxIniFiles || depth > maxIniDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	text, err := p.c.readText(ctx, file)
	if err != nil {
		if depth > 0 && isNotExist(err) {
			return nil // Samba warns and goes on
		}
		return err
	}
	lines, err := sambaLines(text)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	for _, line := range lines {
		if line[0] == '[' {
			name, _, closed := strings.Cut(line[1:], "]")
			name = strings.Join(strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '\t' }), " ")
			if !closed || name == "" {
				return fmt.Errorf("%s: a section has no name or no end, Samba does not load such a file: %w", file, errConfSyntax)
			}
			if err := p.section(name); err != nil {
				return err
			}
			continue
		}
		name, value, assigns := strings.Cut(line, "=")
		if !assigns {
			continue // Samba skips a line without "="
		}
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%s: a line has no parameter name, Samba does not load such a file: %w", file, errConfSyntax)
		}
		if err := p.parameter(ctx, name, strings.TrimSpace(value), depth); err != nil {
			return err
		}
	}
	return nil
}

// sambaLines returns the lines that say something. A backslash at the end
// joins the next line, and white space at the start of a line does not count.
// A comment is not continued.
func sambaLines(text string) ([]string, error) {
	var out []string
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimLeft(strings.TrimRight(lines[i], "\r"), " \t\v\f")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		for strings.HasSuffix(line, "\\") {
			line = strings.TrimSuffix(line, "\\")
			if i++; i >= len(lines) {
				return nil, fmt.Errorf("the last line is not complete, Samba does not load such a file: %w", errConfSyntax)
			}
			line += strings.TrimRight(lines[i], "\r")
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, nil
}

func (p *sambaParser) section(name string) error {
	lower := strings.ToLower(name)
	if isSambaGlobal(lower) {
		p.current = p.services[0]
		return nil
	}
	for _, s := range p.services[1:] {
		if strings.ToLower(s.name) == lower {
			// Samba forgets the parameters with a colon when a section is
			// opened again, and keeps all others.
			for param := range s.explicit {
				if strings.Contains(param, ":") {
					delete(s.explicit, param)
				}
			}
			p.current = s
			return nil
		}
	}
	if len(p.services) > maxIniSections {
		return fmt.Errorf("more than %d sections: %w", maxIniSections, ErrTooLarge)
	}
	defaults := make(map[string]string, len(p.services[0].explicit))
	for k, v := range p.services[0].explicit {
		defaults[k] = v
	}
	p.current = &sambaService{name: name, explicit: map[string]string{}, defaults: defaults}
	p.services = append(p.services, p.current)
	return nil
}

func (p *sambaParser) parameter(ctx context.Context, name, value string, depth int) error {
	param, inverse := sambaParam(name)
	if inverse {
		v, ok := invertSwitch(value)
		if !ok {
			return fmt.Errorf("the value of %q is not a switch, Samba does not load such a file: %w", printable(name, 60), errConfSyntax)
		}
		value = v
	}
	switch param {
	case "include":
		switch {
		case strings.EqualFold(value, "registry"):
			p.opaque = "smb.conf includes the registry, which this engine does not read"
		case strings.Contains(value, "%"):
			p.opaque = "smb.conf includes a file whose name depends on the client"
		case !strings.HasPrefix(value, "/"):
			p.opaque = "smb.conf includes a file by a relative name"
		default:
			return p.parseFile(ctx, cleanAbs(value), depth+1)
		}
		return nil
	case "configfile":
		p.opaque = "smb.conf names another configuration file"
		return nil
	case "configbackend":
		if !strings.EqualFold(value, "file") {
			p.opaque = "the configuration is kept in the registry, which this engine does not read"
		}
		return nil
	case "copy":
		p.current.copies = true
		return nil
	case "registryshares":
		if v, ok := invertSwitch(value); !ok || v == "no" {
			p.shares = "more shares are kept in the registry, which this engine does not read"
		} else {
			p.shares = ""
		}
	}
	p.current.explicit[param] = value
	return nil
}

// --- Grafana -----------------------------------------------------------------

var grafanaProgram = program{
	names: []string{"grafana-server", "grafana"},
	units: []string{"grafana-server.service"},
	env:   "GF_",
}

// grafanaSwitch are the words that go-ini reads as a boolean, in this case
// only. For any other word Grafana uses the default of the setting.
var grafanaSwitch = wordSet("1", "t", "T", "true", "TRUE", "True", "YES", "yes", "Yes", "y", "ON", "on", "On",
	"0", "f", "F", "false", "FALSE", "False", "NO", "no", "No", "n", "OFF", "off", "Off")

// readGrafana reads grafana.ini. An environment variable GF_SECTION_KEY goes
// before the file, and "cfg:section.key=value" on the command line goes before
// both. A key with an empty value counts as not set, as in Grafana.
func readGrafana(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	text, err := c.readText(ctx, path)
	if err != nil {
		return nil, err
	}
	sections, err := parseGoIni(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	launches, err := c.launches(ctx, grafanaProgram)
	if err != nil {
		return nil, err
	}
	type override struct{ values, defaults, env map[string]string }
	var starts []override
	for _, l := range launches {
		if l.argv == nil {
			for _, word := range []string{"cfg:", "GF_", "-config", "configOverrides"} {
				if strings.Contains(l.text, word) && !strings.Contains(l.text, path) {
					return nil, fmt.Errorf("%s starts Grafana with options of its own: %w", l.from, errConfSyntax)
				}
			}
			continue
		}
		if l.envErr != "" {
			return nil, fmt.Errorf("%s: %w", l.envErr, errConfSyntax)
		}
		o := override{map[string]string{}, map[string]string{}, l.env}
		words := l.argv[1:]
		for i := 0; i < len(words); i++ {
			word := words[i]
			option, value, joined := strings.Cut(strings.TrimLeft(word, "-"), "=")
			switch {
			case strings.HasPrefix(word, "-") && option == "config":
				if !joined && i+1 < len(words) {
					i++
					value = words[i]
				}
				if value != "" && !c.sameFile(ctx, value, path) {
					return nil, otherFile(l, value)
				}
			case strings.HasPrefix(word, "-") && option == "configOverrides":
				if !joined && i+1 < len(words) {
					i++
					value = words[i]
				}
				words = append(words[:i+1:i+1], append(strings.Fields(value), words[i+1:]...)...)
			case strings.HasPrefix(word, "cfg:"):
				name, value, ok := strings.Cut(strings.TrimPrefix(word, "cfg:"), "=")
				if !ok {
					continue
				}
				if rest, isDefault := strings.CutPrefix(name, "default."); isDefault {
					o.defaults[rest] = value
				} else {
					o.values[name] = value
				}
			}
		}
		starts = append(starts, o)
	}
	if len(starts) == 0 {
		starts = []override{{}}
	}

	out := newConfAnswer()
	for _, key := range keys {
		section, name, _ := strings.Cut(key, "/")
		if section == "*" {
			// Only sections of the file are seen. The environment can set a
			// key in a section that the file does not have.
			for _, o := range starts {
				for env := range o.env {
					if strings.HasSuffix(env, "_"+grafanaEnv(name)) {
						out.setUnknown(key, "it may be set by the environment variable "+printable(env, 100))
					}
				}
			}
		}
		for i, s := range sections {
			if section != "*" && s.name != section {
				continue
			}
			first, set, same := "", false, true
			for n, o := range starts {
				value := o.values[s.name+"."+name]
				if value == "" {
					value = o.env["GF_"+grafanaEnv(s.name)+"_"+grafanaEnv(name)]
				}
				if value == "" {
					value = s.set[name]
				}
				if value == "" {
					value = o.defaults[s.name+"."+name]
				}
				if n > 0 && value != first {
					same = false
				}
				first, set = value, value != ""
			}
			switch {
			case !same:
				out.setUnknown(key, "Grafana is started in more than one way, with different values")
			case !set:
			case strings.Contains(first, "${") || strings.Contains(first, "$__") || strings.Contains(first, "%("):
				out.setUnknown(key, "its value is taken from somewhere else when Grafana starts")
			case oddSwitch(first, func(v string) bool { return grafanaSwitch[v] }):
				out.setUnknown(key, "Grafana does not accept its value as a switch and uses the default")
			default:
				out.add(key, model.Setting{Value: first, Context: s.name, Block: i + 1})
			}
		}
		if section != "*" && !hasSection(sections, section) {
			// The section is not in the file, but the start may set the key.
			for _, o := range starts {
				if o.values[section+"."+name]+o.env["GF_"+grafanaEnv(section)+"_"+grafanaEnv(name)]+o.defaults[section+"."+name] != "" {
					value := o.values[section+"."+name]
					if value == "" {
						value = o.env["GF_"+grafanaEnv(section)+"_"+grafanaEnv(name)]
					}
					if value == "" {
						value = o.defaults[section+"."+name]
					}
					if len(starts) > 1 || strings.Contains(value, "$") || oddSwitch(value, func(v string) bool { return grafanaSwitch[v] }) {
						out.setUnknown(key, "it is set when Grafana is started")
						break
					}
					out.add(key, model.Setting{Value: value, Context: section, Block: len(sections) + 1})
				}
			}
		}
	}
	return out, nil
}

func hasSection(sections []iniSection, name string) bool {
	for _, s := range sections {
		if s.name == name {
			return true
		}
	}
	return false
}

// grafanaEnv writes a section or key the way it stands in the name of an
// environment variable.
func grafanaEnv(s string) string {
	return strings.NewReplacer(".", "_", "-", "_").Replace(strings.ToUpper(s))
}

// parseGoIni reads an ini file the way the library go-ini does, which Grafana
// uses: "=" or ":" ends a key, "#" and ";" start a comment anywhere in a
// value that is not quoted, a backslash at the end continues a value, """ and
// ` hold text of several lines. Names of sections and keys keep their case.
// The keys before the first section are in the section "DEFAULT".
func parseGoIni(text string) ([]iniSection, error) {
	sections := []iniSection{{name: "DEFAULT", set: map[string]string{}}}
	current := 0
	lines := strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimLeft(lines[i], " \t\r\v\f\u0085\u00a0")
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.LastIndexByte(line, ']')
			if end < 0 {
				return nil, fmt.Errorf("a section has no end: %w", errConfSyntax)
			}
			name := line[1:end]
			if name == "" {
				return nil, fmt.Errorf("a section has no name: %w", errConfSyntax)
			}
			current = -1
			for n, s := range sections {
				if s.name == name {
					current = n
				}
			}
			if current < 0 {
				if len(sections) > maxIniSections {
					return nil, fmt.Errorf("more than %d sections: %w", maxIniSections, ErrTooLarge)
				}
				sections = append(sections, iniSection{name: name, set: map[string]string{}})
				current = len(sections) - 1
			}
			continue
		}
		if line[0] == '"' || line[0] == '`' {
			return nil, fmt.Errorf("a key in quotes: %w", errConfSyntax)
		}
		end := strings.IndexAny(line, "=:")
		if end <= 0 {
			return nil, fmt.Errorf("a line is not a comment, a section or a key with a value: %w", errConfSyntax)
		}
		key := strings.TrimSpace(line[:end])
		value := strings.TrimLeft(line[end+1:], " \t\r\v\f")
		switch {
		case len(value) > 3 && strings.HasPrefix(value, `"""`), strings.HasPrefix(value, "`"):
			quote := "`"
			if value[0] == '"' {
				quote = `"""`
			}
			rest := value[len(quote):]
			for !strings.Contains(rest, quote) {
				if i++; i >= len(lines) {
					return nil, fmt.Errorf("a quoted value has no end: %w", errConfSyntax)
				}
				rest += "\n" + lines[i]
			}
			value = rest[:strings.LastIndex(rest, quote)]
		default:
			value = strings.TrimSpace(value)
			if body, more := strings.CutSuffix(value, "\\"); more {
				value = body
				for {
					if i++; i >= len(lines) {
						break
					}
					next := strings.TrimSpace(lines[i])
					if next == "" {
						break
					}
					value += next
					if body, more = strings.CutSuffix(value, "\\"); !more {
						break
					}
					value = body
				}
				break // go-ini looks for no comment and no quotes here
			}
			if c := strings.IndexAny(value, "#;"); c >= 0 {
				value = strings.TrimSpace(value[:c])
			}
			for _, q := range []byte{'\'', '"'} {
				if len(value) >= 2 && value[0] == q && strings.IndexByte(value[1:], q) == len(value)-2 {
					value = value[1 : len(value)-1]
					break
				}
			}
		}
		sections[current].set[key] = value
	}
	return sections, nil
}

// --- Airflow -----------------------------------------------------------------

var airflowProgram = program{
	names: []string{"airflow", "gunicorn"},
	units: []string{"airflow-webserver.service", "airflow-scheduler.service", "airflow.service"},
	env:   "AIRFLOW__",
}

// airflowSwitch are the words Airflow reads as a boolean, in any case.
var airflowSwitch = wordSet("t", "true", "1", "f", "false", "0")

// readAirflow reads airflow.cfg. An environment variable
// AIRFLOW__SECTION__KEY goes before the file.
func readAirflow(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error) {
	text, err := c.readText(ctx, path)
	if err != nil {
		return nil, err
	}
	sections, defaults, err := parsePythonIni(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	launches, err := c.launches(ctx, airflowProgram)
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, l := range launches {
		if l.envErr != "" {
			return nil, fmt.Errorf("%s: %w", l.envErr, errConfSyntax)
		}
		if l.argv == nil && strings.Contains(l.text, "AIRFLOW__") {
			return nil, fmt.Errorf("%s sets options of Airflow: %w", l.from, errConfSyntax)
		}
		for k, v := range l.env {
			if old, seen := env[k]; seen && old != v {
				v = "\x00" // two processes with different values
			}
			env[k] = v
		}
	}
	out := newConfAnswer()
	for _, key := range keys {
		section, name, _ := strings.Cut(key, "/")
		name = strings.ToLower(name)
		if section == "*" {
			for k := range env {
				if strings.HasSuffix(k, "__"+strings.ToUpper(name)) {
					out.setUnknown(key, "it may be set by the environment variable "+printable(k, 100))
				}
			}
		}
		variable := "AIRFLOW__" + strings.ToUpper(strings.ReplaceAll(section, ".", "_")) + "__" + strings.ToUpper(name)
		envValue, byEnv := env[variable]
		_, byCommand := env[variable+"_CMD"]
		_, bySecret := env[variable+"_SECRET"]
		if byCommand || bySecret || envValue == "\x00" {
			out.setUnknown(key, "its value is taken from somewhere else when Airflow starts")
			continue
		}
		add := func(value, section string, block int) {
			switch {
			case strings.Contains(value, "%(") || strings.Contains(value, "$"):
				out.setUnknown(key, "its value is put together when Airflow starts")
			case oddSwitch(value, func(v string) bool { return airflowSwitch[strings.ToLower(v)] }):
				out.setUnknown(key, "Airflow does not accept its value as a switch")
			default:
				out.add(key, model.Setting{Value: strings.ReplaceAll(value, "%%", "%"), Context: section, Block: block})
			}
		}
		if byEnv {
			add(envValue, section, len(sections)+1)
			continue
		}
		for i, s := range sections {
			if section != "*" && s.name != section {
				continue
			}
			value, set := s.set[name]
			if !set {
				value, set = defaults[name]
			}
			_, command := s.set[name+"_cmd"]
			_, secret := s.set[name+"_secret"]
			if !set && (command || secret) {
				out.setUnknown(key, "its value is taken from somewhere else when Airflow starts")
			} else if set {
				add(value, s.name, i+1)
			}
		}
	}
	return out, nil
}

// parsePythonIni reads an ini file the way Python's configparser does: "=" or
// ":" ends a key, only whole lines are comments, and a line that is indented
// deeper than its key continues the value. Keys are in lower case, sections
// keep their case. A key or a section that appears twice is an error, and so
// is a line that is none of these. The keys of [DEFAULT] are returned apart:
// every section has them.
func parsePythonIni(text string) (sections []iniSection, defaults map[string]string, err error) {
	defaults = map[string]string{}
	var set map[string]string
	key, indent := "", 0
	values := map[string][]string{}
	flush := func() {
		for k, v := range values {
			set[k] = strings.TrimRight(strings.Join(v, "\n"), " \t\r\n\v\f")
		}
		values = map[string][]string{}
	}
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		value := strings.TrimSpace(line)
		comment := strings.HasPrefix(value, "#") || strings.HasPrefix(value, ";")
		if value == "" || comment {
			if !comment && key != "" {
				values[key] = append(values[key], "")
			}
			continue
		}
		depth := len(line) - len(strings.TrimLeft(line, " \t\r\v\f"))
		if set != nil && key != "" && depth > indent {
			values[key] = append(values[key], value)
			continue
		}
		indent = depth
		if value[0] == '[' {
			end := strings.LastIndexByte(value, ']')
			if first := strings.IndexByte(value, ']'); end != first {
				return nil, nil, fmt.Errorf("a section line with two closing brackets: %w", errConfSyntax)
			}
			if end > 1 {
				name := value[1:end]
				if set != nil {
					flush()
				}
				key = ""
				if name == "DEFAULT" {
					set = defaults
					continue
				}
				if hasSection(sections, name) {
					return nil, nil, fmt.Errorf("the section [%s] appears twice: %w", printable(name, 80), errConfSyntax)
				}
				if len(sections) >= maxIniSections {
					return nil, nil, fmt.Errorf("more than %d sections: %w", maxIniSections, ErrTooLarge)
				}
				set = map[string]string{}
				sections = append(sections, iniSection{name: name, set: set})
				continue
			}
		}
		end := strings.IndexAny(value, "=:")
		if set == nil || end <= 0 {
			return nil, nil, fmt.Errorf("a line is not a comment, a section or a key with a value: %w", errConfSyntax)
		}
		key = strings.ToLower(strings.TrimSpace(value[:end]))
		if _, twice := values[key]; twice {
			return nil, nil, fmt.Errorf("the key %q appears twice in a section: %w", printable(key, 80), errConfSyntax)
		}
		values[key] = []string{strings.TrimSpace(value[end+1:])}
	}
	if set != nil {
		flush()
	}
	return sections, defaults, nil
}
