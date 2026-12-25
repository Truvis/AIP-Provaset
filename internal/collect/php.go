package collect

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"provaset/internal/model"
)

// Names of the PHP server interfaces, as PHP_SAPI.
const (
	sapiApache = "apache2handler"
	sapiFPM    = "fpm-fcgi"
	sapiCGI    = "cgi-fcgi"
	sapiCLI    = "cli"
)

// phpInstall is one way PHP is laid out on a target.
type phpInstall struct {
	name    string
	version string // "8.2" when the directory names it
	ini     string // directory of php.ini
	scan    string // directory of further *.ini files
	files   []string
	fpm     string // main configuration of FPM
}

// phpInterface is one interface of one installation, found by its program or
// module.
type phpInterface struct {
	phpInstall
	units []string
}

// phpInterfaces finds the interfaces that are installed: Debian and Ubuntu,
// Red Hat and its rebuilds, Alpine, and the official container images. A
// PHP anywhere else is not seen.
func (c *collector) phpInterfaces(ctx context.Context) ([]phpInterface, error) {
	var out []phpInterface
	add := func(i phpInterface) error {
		for _, pattern := range i.files {
			found, err := c.glob(ctx, pattern)
			if err != nil {
				return err
			}
			if len(found) > 0 {
				out = append(out, i)
				return nil
			}
		}
		return nil
	}
	debian, err := c.glob(ctx, "/etc/php/[0-9]*")
	if err != nil {
		return nil, err
	}
	for _, dir := range debian {
		v := path.Base(dir)
		for _, i := range []phpInterface{
			{phpInstall{sapiApache, v, dir + "/apache2", dir + "/apache2/conf.d", []string{"/usr/lib/apache2/modules/libphp" + v + ".so"}, ""}, nil},
			{phpInstall{sapiCGI, v, dir + "/cgi", dir + "/cgi/conf.d", []string{"/usr/bin/php-cgi" + v}, ""}, nil},
			{phpInstall{sapiCLI, v, dir + "/cli", dir + "/cli/conf.d", []string{"/usr/bin/php" + v}, ""}, nil},
			{phpInstall{sapiFPM, v, dir + "/fpm", dir + "/fpm/conf.d", []string{"/usr/sbin/php-fpm" + v}, dir + "/fpm/php-fpm.conf"}, []string{"php" + v + "-fpm.service"}},
		} {
			if err := add(i); err != nil {
				return nil, err
			}
		}
	}
	alpine, err := c.glob(ctx, "/etc/php[0-9]*")
	if err != nil {
		return nil, err
	}
	for _, dir := range alpine {
		suffix := strings.TrimPrefix(path.Base(dir), "php")
		v := suffix
		if len(suffix) > 1 {
			v = suffix[:1] + "." + suffix[1:]
		}
		for _, i := range []phpInterface{
			{phpInstall{sapiApache, v, dir, dir + "/conf.d", []string{"/usr/lib/apache2/mod_php" + suffix + ".so"}, ""}, nil},
			{phpInstall{sapiCGI, v, dir, dir + "/conf.d", []string{"/usr/bin/php-cgi" + suffix}, ""}, nil},
			{phpInstall{sapiCLI, v, dir, dir + "/conf.d", []string{"/usr/bin/php" + suffix}, ""}, nil},
			{phpInstall{sapiFPM, v, dir, dir + "/conf.d", []string{"/usr/sbin/php-fpm" + suffix}, dir + "/php-fpm.conf"}, []string{"php-fpm" + suffix + ".service"}},
		} {
			if err := add(i); err != nil {
				return nil, err
			}
		}
	}
	if have, _, err := c.exists(ctx, "/etc/php.d"); err != nil {
		return nil, err
	} else if have {
		v := ""
		for _, name := range []string{"php-common", "php-cli", "php-fpm", "php"} {
			if p, ok := c.facts.Pkg[name]; ok {
				if parts := strings.SplitN(upstreamVersion(p.Version), ".", 3); len(parts) == 3 {
					v = parts[0] + "." + parts[1]
				}
				break
			}
		}
		for _, i := range []phpInterface{
			{phpInstall{sapiApache, v, "/etc", "/etc/php.d", []string{"/usr/lib64/httpd/modules/libphp*.so", "/usr/lib/httpd/modules/libphp*.so"}, ""}, nil},
			{phpInstall{sapiCGI, v, "/etc", "/etc/php.d", []string{"/usr/bin/php-cgi"}, ""}, nil},
			{phpInstall{sapiCLI, v, "/etc", "/etc/php.d", []string{"/usr/bin/php"}, ""}, nil},
			{phpInstall{sapiFPM, v, "/etc", "/etc/php.d", []string{"/usr/sbin/php-fpm"}, "/etc/php-fpm.conf"}, []string{"php-fpm.service"}},
		} {
			if err := add(i); err != nil {
				return nil, err
			}
		}
	}
	// Below /usr/local are the official container images, with their files in
	// /usr/local/etc/php, and PHP built from source, which reads
	// /usr/local/lib/php.ini when nobody chose another place. The program would
	// tell which one it is, but nothing runs PHP here.
	const image, source = "/usr/local/etc/php", "/usr/local/lib"
	haveImage, _, err := c.exists(ctx, image)
	if err != nil {
		return nil, err
	}
	haveSource, _, err := c.exists(ctx, source+"/php.ini")
	if err != nil {
		return nil, err
	}
	dir, scan := image, image+"/conf.d"
	if haveSource {
		dir, scan = source, ""
	}
	before := len(out)
	for _, i := range []phpInterface{
		{phpInstall{sapiApache, "", dir, scan, []string{"/usr/lib/apache2/modules/libphp.so", "/usr/lib/apache2/modules/libphp[57].so"}, ""}, nil},
		{phpInstall{sapiCGI, "", dir, scan, []string{"/usr/local/bin/php-cgi"}, ""}, nil},
		{phpInstall{sapiCLI, "", dir, scan, []string{"/usr/local/bin/php"}, ""}, nil},
		{phpInstall{sapiFPM, "", dir, scan, []string{"/usr/local/sbin/php-fpm"}, "/usr/local/etc/php-fpm.conf"}, nil},
	} {
		if err := add(i); err != nil {
			return nil, err
		}
	}
	if len(out) > before && haveImage == haveSource {
		return nil, fmt.Errorf("it is not clear where the PHP in /usr/local has its php.ini, in %s or in %s: %w", image, source, errConfSyntax)
	}
	return out, nil
}

// phpOtherRE matches packages that serve PHP through an interface, or from a
// place, that phpInterfaces does not know.
var phpOtherRE = regexp.MustCompile(`^(php[0-9.]*-(litespeed|embedded|zts)|libphp[0-9.]*-embed|uwsgi-plugin-php.*|lsphp.*|php[0-9]+-php(-.*)?|frankenphp.*)$`)

// collectPHP fills facts.PHP with the settings every interface starts with:
// php.ini, the files of its scan directory in the order of their names, and
// for FPM the settings of each pool.
//
// What an application changes later is not seen: ini_set(), a .user.ini or an
// .htaccess file in its directory. A setting that nothing sets has an empty
// list, and PHP uses its built-in default.
//
// One doubtful setting of one interface makes the whole fact unknown.
func (c *collector) collectPHP(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactPHP); err != nil {
		return err
	}
	interfaces, err := c.phpInterfaces(ctx)
	if err != nil {
		c.unknown(model.UnknownPHP, confReason(err))
		return nil
	}
	if len(interfaces) == 0 {
		// The conditions of a detection are read when PHP is installed. "No
		// interface" would then mean "not exposed".
		c.unknown(model.UnknownPHP, "no PHP in the places this engine knows")
		return nil
	}
	for name := range c.facts.Pkg {
		if phpOtherRE.MatchString(name) {
			c.unknown(model.UnknownPHP, "the package "+printable(name, 80)+" runs PHP in a way this engine does not read")
			return nil
		}
	}
	keys := r.Keys.List()
	fact := &model.PHPFact{SAPIs: []model.PHPSAPI{}}
	for _, i := range interfaces {
		sapis, err := c.phpSettings(ctx, i, keys)
		if err != nil {
			c.unknown(model.UnknownPHP, i.name+" "+i.version+": "+confReason(err))
			return nil
		}
		fact.SAPIs = append(fact.SAPIs, sapis...)
	}
	c.facts.PHP = fact
	return nil
}

// phpFPMTitleRE matches what a running FPM writes over its command line. The
// title of the master names the file it has read.
var phpFPMTitleRE = regexp.MustCompile(`^php-fpm: (?:master process \((.+)\)|.*)$`)

// phpFPMStart finds the main configuration file of FPM and the settings on its
// command line. As for any server, a start without the option reads the
// default file, and two starts with different files leave open which counts.
func (c *collector) phpFPMStart(ctx context.Context, i phpInterface) (file string, fixed map[string]string, err error) {
	p := program{names: []string{"php-fpm", path.Base(i.files[0])}, units: i.units, vars: phpPlaces}
	launches, err := c.starts(ctx, p)
	if err != nil {
		return "", nil, err
	}
	files := map[string]bool{}
	fixed = map[string]string{}
	for _, l := range launches {
		if err := phpElsewhere(l); err != nil {
			return "", nil, err
		}
		if len(l.argv) == 0 {
			continue
		}
		if title := phpFPMTitleRE.FindStringSubmatch(l.argv[0]); title != nil {
			if title[1] != "" {
				files[cleanAbs(title[1])] = true
			}
			continue // a pool process, whose master is in the list
		}
		mine := i.fpm
		for n := 1; n < len(l.argv); n++ {
			option, value := l.argv[n], ""
			if n+1 < len(l.argv) {
				value = l.argv[n+1]
			}
			switch {
			case option == "-y" || option == "--fpm-config":
				mine = value
			case strings.HasPrefix(option, "--fpm-config="):
				mine = strings.TrimPrefix(option, "--fpm-config=")
			case strings.HasPrefix(option, "-c"), option == "-n", strings.HasPrefix(option, "--php-ini"):
				return "", nil, fmt.Errorf("%s is started with a php.ini of its own: %w", l.from, errConfSyntax)
			case strings.HasPrefix(option, "-d"):
				define := strings.TrimPrefix(option, "-d")
				if define == "" {
					define = value
				}
				name, v, _ := strings.Cut(define, "=")
				fixed[name] = v
			}
		}
		files[cleanAbs(mine)] = true
	}
	names := sortedKeys(files)
	if len(names) == 0 {
		return i.fpm, fixed, nil
	}
	for _, other := range names[1:] {
		if !c.sameFile(ctx, names[0], other) {
			return "", nil, fmt.Errorf("FPM is started with two different configurations, %s and %s: %w", printable(names[0], 100), printable(other, 100), errConfSyntax)
		}
	}
	return names[0], fixed, nil
}

// phpPlaces are the variables that make PHP read its settings from other
// places than the ones built in.
var phpPlaces = []string{"PHPRC", "PHP_INI_SCAN_DIR"}

func phpElsewhere(l launch) error {
	if l.envErr != "" {
		return fmt.Errorf("%s: %w", l.envErr, errConfSyntax)
	}
	for _, name := range phpPlaces {
		if l.env[name] != "" {
			return fmt.Errorf("%s reads its php.ini files from another place (%s): %w", l.from, name, errConfSyntax)
		}
	}
	return nil
}

func (c *collector) phpSettings(ctx context.Context, i phpInterface, keys []string) ([]model.PHPSAPI, error) {
	wanted := wordSet(keys...)
	base := model.PHPSAPI{Name: i.name, Version: i.version}
	fpm := i.fpm
	var fixed map[string]string // -d on the command line
	if i.name == sapiFPM {
		var err error
		if fpm, fixed, err = c.phpFPMStart(ctx, i); err != nil {
			return nil, err
		}
	}

	set := map[string][]string{}
	// php-SAPI.ini goes before php.ini. PHP starts without either.
	for _, file := range []string{i.ini + "/php-" + i.name + ".ini", i.ini + "/php.ini"} {
		have, _, err := c.exists(ctx, file)
		if err != nil {
			return nil, err
		}
		if have {
			if err := c.phpFile(ctx, file, wanted, set); err != nil {
				return nil, err
			}
			base.Config = file
			break
		}
	}
	var files []string
	if i.scan != "" {
		for _, pattern := range []string{"/*.ini", "/.*.ini"} { // PHP reads hidden files too
			found, err := c.glob(ctx, i.scan+pattern)
			if err != nil {
				return nil, err
			}
			files = append(files, found...)
		}
	}
	sort.Strings(files)
	c.prefetch(ctx, files)
	for _, file := range files {
		if err := c.phpFile(ctx, file, wanted, set); err != nil {
			return nil, err
		}
	}
	for name := range fixed {
		if wanted[name] {
			return nil, fmt.Errorf("%s is set on the command line: %w", printable(name, 80), errConfSyntax)
		}
	}
	if i.name == sapiApache {
		if err := c.phpInApache(ctx, wanted); err != nil {
			return nil, err
		}
	}
	if i.name != sapiFPM {
		var err error
		base.Settings, err = phpResult(keys, set, nil)
		return []model.PHPSAPI{base}, err
	}
	base.Config = fpm
	pools, err := c.phpPools(ctx, fpm, wanted)
	if err != nil {
		return nil, err
	}
	var out []model.PHPSAPI
	for _, name := range sortedKeys(pools) {
		s := base
		s.Pool = name
		if s.Settings, err = phpResult(keys, set, pools[name]); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// phpRepeats are the settings that add up. For every other one the last line
// counts.
var phpRepeats = wordSet("extension", "zend_extension")

// phpSwitch are the words PHP reads as a switch, in any case. Every other
// word, also "enabled", "y" and "t", is off.
var phpSwitch = wordSet("1", "0", "on", "off", "yes", "no", "true", "false")

func phpResult(keys []string, set, pool map[string][]string) (model.Settings, error) {
	out := model.Settings{}
	for _, key := range keys {
		values := set[key]
		if v, ok := pool[key]; ok {
			if phpRepeats[key] {
				values = append(values[:len(values):len(values)], v...)
			} else {
				values = v
			}
		}
		if len(values) > 1 && !phpRepeats[key] {
			values = values[len(values)-1:]
		}
		var places []model.Setting
		for _, v := range values {
			if v == phpDoubt {
				return nil, fmt.Errorf("the value of %s is worked out when PHP starts: %w", printable(key, 80), errConfSyntax)
			}
			if oddSwitch(v, func(v string) bool { return phpSwitch[strings.ToLower(v)] }) {
				return nil, fmt.Errorf("PHP does not read the value of %s as a switch would be read: %w", printable(key, 80), errConfSyntax)
			}
			places = append(places, model.Setting{Value: v})
		}
		clean, reason := cleanPlaces(key, places)
		if reason != "" {
			return nil, fmt.Errorf("%s: %s: %w", printable(key, 80), reason, errConfSyntax)
		}
		out[key] = clean
	}
	return out, nil
}

// phpInApache fails when the configuration of Apache sets one of the wanted
// settings, because the value then depends on the directory.
//
// It also fails when a variable makes the PHP inside the server read other
// files. The variable can be in the unit, in the running server and, on
// Debian, in envvars.
func (c *collector) phpInApache(ctx context.Context, wanted map[string]bool) error {
	launches, err := c.httpdStarts(ctx)
	if err != nil {
		return err
	}
	for _, layout := range httpdLayouts {
		if layout.envvars == "" {
			continue
		}
		text, err := c.readText(ctx, layout.envvars)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		vars, err := c.parseEnvvars(text)
		if err != nil {
			return fmt.Errorf("%s: %w", layout.envvars, err)
		}
		launches = append(launches, launch{from: layout.envvars, env: vars})
	}
	for _, l := range launches {
		if err := phpElsewhere(l); err != nil {
			return err
		}
	}
	names := []string{"php_value", "php_flag", "php_admin_value", "php_admin_flag", "phpinidir"}
	fact, unknown, err := c.readHTTPD(ctx, names)
	if err != nil {
		return err
	}
	for _, name := range names {
		if reason, doubtful := unknown[model.UnknownHTTPDDirective(name)]; doubtful {
			return fmt.Errorf("%s in the configuration of Apache: %s: %w", name, reason, errConfSyntax)
		}
		for _, s := range fact.Directives[name] {
			if name == "phpinidir" {
				return fmt.Errorf("Apache names another directory for php.ini: %w", errConfSyntax)
			}
			if len(s.Args) > 0 && wanted[s.Args[0]] {
				return fmt.Errorf("the configuration of Apache sets %s: %w", printable(s.Args[0], 80), errConfSyntax)
			}
		}
	}
	return nil
}

func (c *collector) phpFile(ctx context.Context, file string, wanted map[string]bool, set map[string][]string) error {
	text, err := c.readText(ctx, file)
	if err != nil {
		return err
	}
	entries, err := parsePHPIni(text)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	special := false
	for _, e := range entries {
		// A section [PATH=...] or [HOST=...] holds settings for requests
		// below that path or to that host only, and so does everything after
		// it in the file: another section does not end it.
		name := strings.ToUpper(e.section)
		special = special || strings.HasPrefix(name, "PATH=") || strings.HasPrefix(name, "HOST=")
		if special {
			if wanted[e.key] {
				return fmt.Errorf("%s sets %s for one path or host only: %w", file, printable(e.key, 80), errConfSyntax)
			}
			continue
		}
		if wanted[e.key] {
			set[e.key] = append(set[e.key], e.value)
		}
	}
	return nil
}

var phpPoolKeyRE = regexp.MustCompile(`^php_(?:admin_)?(value|flag)\[([^\]]+)\]$`)

// maxPHPPools bounds the pools of one FPM.
const maxPHPPools = 1000

// phpPools returns the settings every pool of FPM makes, by pool name. The
// main file includes the pool files.
//
// php_admin_value and php_admin_flag go before php_value and php_flag,
// whatever the order. Among lines of the same kind the first one counts, the
// opposite of php.ini: a line that is added below an older one changes
// nothing. Extensions are the exception, all of them are loaded.
func (c *collector) phpPools(ctx context.Context, file string, wanted map[string]bool) (map[string]map[string][]string, error) {
	type pool struct{ admin, plain map[string][]string }
	pools := map[string]*pool{}
	section := ""
	files := 0
	var read func(file string, depth int) error
	read = func(file string, depth int) error {
		if files++; files > maxIniFiles*4 || depth > 4 {
			return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
		}
		text, err := c.readText(ctx, file)
		if err != nil {
			return err
		}
		entries, err := parsePHPIni(text)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, e := range entries {
			if e.section != "" {
				section = e.section
			}
			if e.key == "" {
				if section != "global" && pools[section] == nil {
					if len(pools) >= maxPHPPools {
						return fmt.Errorf("more than %d pools: %w", maxPHPPools, ErrTooLarge)
					}
					pools[section] = &pool{map[string][]string{}, map[string][]string{}}
				}
				continue
			}
			if e.key == "include" {
				if !strings.HasPrefix(e.value, "/") {
					return fmt.Errorf("%s includes files by a relative name: %w", file, errConfSyntax)
				}
				found, err := c.glob(ctx, cleanAbs(e.value))
				if err != nil {
					return fmt.Errorf("%s: include: %w", file, err)
				}
				for _, f := range found {
					if err := read(f, depth+1); err != nil {
						return err
					}
				}
				continue
			}
			m := phpPoolKeyRE.FindStringSubmatch(e.key)
			if m == nil || !wanted[m[2]] || pools[section] == nil {
				continue
			}
			value := e.value
			if m[1] == "flag" && value != phpDoubt {
				switch strings.ToLower(value) {
				case "1", "on", "yes", "true":
					value = "1"
				case "0", "off", "no", "false", "":
					value = "0"
				default:
					value = phpDoubt // FPM does not start with it
				}
			}
			set := pools[section].plain
			if strings.HasPrefix(e.key, "php_admin_") {
				set = pools[section].admin
			}
			if _, have := set[m[2]]; !have || phpRepeats[m[2]] {
				set[m[2]] = append(set[m[2]], value)
			}
		}
		return nil
	}
	if err := read(file, 0); err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		return nil, fmt.Errorf("%s defines no pool: %w", file, errConfSyntax)
	}
	out := make(map[string]map[string][]string, len(pools))
	for name, p := range pools {
		out[name] = p.plain
		for key, values := range p.admin {
			if phpRepeats[key] {
				values = append(values, p.plain[key]...)
			}
			p.plain[key] = values
		}
	}
	return out, nil
}

// phpDoubt marks a value that PHP works out when it starts: a constant, an
// expression or a variable.
const phpDoubt = "\x00"

type phpEntry struct{ section, key, value string }

var (
	phpKeyRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_. -]*(\[[A-Za-z0-9_.\\/-]*\])?$`)
	// A switch word in front of other text is not text to PHP.
	phpWordFirstRE  = regexp.MustCompile(`(?i)^(on|off|yes|no|true|false|none|null)\s`)
	phpExpressionRE = regexp.MustCompile(`^[A-Z0-9_ ()|&^~!]+$`) // E_ALL & ~E_NOTICE
	phpConstantRE   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]+$`)
)

// parsePHPIni reads a file the way PHP reads php.ini. A section line gives an
// entry without a key. The words on, yes and true become "1", and off, no,
// false and none become "0"; PHP itself has an empty text for the latter.
//
// PHP stops at a line it cannot read and drops the rest of the file. Such a
// line is an error here.
func parsePHPIni(text string) ([]phpEntry, error) {
	var out []phpEntry
	section := ""
	bad := func(what string) error { return fmt.Errorf("%s: %w", what, errConfSyntax) }
	lines := strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				return nil, bad("a section has no end")
			}
			section = strings.Trim(strings.TrimSpace(line[1:end]), `"'`)
			out = append(out, phpEntry{section: section})
			continue
		}
		key, value, assigns := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !phpKeyRE.MatchString(key) {
			return nil, bad("a line does not set anything")
		}
		if !assigns {
			continue // a name alone sets nothing
		}
		value = strings.TrimSpace(value)
		if value != "" && (value[0] == '"' || value[0] == '\'') {
			// The text goes on for several lines when the quote is not
			// closed. A backslash at the end of a line keeps the line break,
			// so every line can be searched on its own.
			quote := value[0]
			parts := []string{value[1:]}
			for {
				last := parts[len(parts)-1]
				if end := phpQuoteEnd(last, quote); end >= 0 {
					if rest := strings.TrimSpace(last[end+1:]); rest != "" && rest[0] != ';' {
						return nil, bad("text after a closing quote")
					}
					parts[len(parts)-1] = last[:end]
					break
				}
				if i++; i >= len(lines) {
					return nil, bad("a quote is not closed")
				}
				parts = append(parts, lines[i])
			}
			body := strings.Join(parts, "\n")
			if quote == '"' {
				if strings.Contains(body, "${") {
					body = phpDoubt
				}
				body = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(body)
			}
			out = append(out, phpEntry{section, key, body})
			continue
		}
		if c := strings.IndexByte(value, ';'); c >= 0 {
			value = strings.TrimSpace(value[:c])
		}
		switch lower := strings.ToLower(value); {
		case lower == "on" || lower == "yes" || lower == "true":
			value = "1"
		case lower == "off" || lower == "no" || lower == "false" || lower == "none":
			value = "0"
		case lower == "null":
			value = ""
		case strings.ContainsAny(value, "(){}\"'") && !strings.Contains(value, "${") && !phpExpressionRE.MatchString(value):
			return nil, bad("a value holds a character that needs quotes")
		case strings.ContainsAny(value, "|&^~!(){}$\"'") || phpConstantRE.MatchString(value) || phpWordFirstRE.MatchString(value):
			value = phpDoubt
		case strings.ContainsAny(value, "="):
			return nil, bad("a value holds a character that needs quotes")
		}
		out = append(out, phpEntry{section, key, value})
	}
	return out, nil
}

// phpQuoteEnd finds the closing quote. In double quotes a backslash keeps the
// next character.
func phpQuoteEnd(s string, quote byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && quote == '"' {
			i++
			continue
		}
		if s[i] == quote {
			return i
		}
	}
	return -1
}
