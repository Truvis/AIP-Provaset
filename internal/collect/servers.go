package collect

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// This file is the catalogue behind the fact instances: how each program of
// model.Programs is recognised, which options and variables it takes, and
// which of them say something about its configuration.

// server is what the engine knows about one program.
type server struct {
	model.Program
	// exe matches the path of the program file, every link followed. For a
	// program that is a script it matches the script.
	exe *regexp.Regexp
	// not matches a first word that makes the same file another program.
	not *regexp.Regexp
	// interpreter is set for a program that another one runs: java, perl.
	interpreter *regexp.Regexp
	// title matches the title of the main process when the program writes one
	// over its command line. The first group is the command line, or the
	// configuration file when titleConfig is set. Without a group the title
	// tells neither.
	title       *regexp.Regexp
	titleConfig bool
	// child matches the command line of a process that the main one started.
	child *regexp.Regexp

	// short holds the options with one letter as getopt takes them: "f:" has
	// a value. long holds the others with true for a value.
	short string
	long  map[string]bool
	// oneDash is true when long options may stand behind one dash.
	oneDash bool
	// show names the options whose value is shown. The value of every other
	// one may be a secret.
	show map[string]bool
	// idle are options with which the program does something else than serve.
	idle map[string]bool
	// vars are the variables that change what the program does. One that ends
	// in "*" stands for all that begin so.
	vars []string

	// args takes the command line apart for a program that has rules of its own.
	args func([]string) (serverStart, error)
	// starters are other commands that start the program.
	starters map[string]starter
	// madeBy are programs of the catalogue that start this one.
	madeBy []string
	// mark is a text that is in every build of the program and in no other one. It
	// recognises a build of somebody's own that has another name.
	mark string
	// words are the names that a start script uses for the program where a
	// path is not given.
	words []string
}

// starter turns the arguments of a command into the command line of the
// program. nil without an error means that the command starts nothing. The
// error says why the command line is not known.
type starter func(args []string, env map[string]string) ([]string, error)

var phpVersionRE = regexp.MustCompile(`[0-9][0-9.]*`)

func names(list ...string) *regexp.Regexp {
	return regexp.MustCompile(`(^|/)(` + strings.Join(list, "|") + `)$`)
}

var sambaLong = map[string]bool{
	"option": true, "configfile": true, "debuglevel": true, "debug-stdout": false, "log-basename": true, "log-file-base": true,
	"leak-report": false, "leak-report-full": false, "daemon": false, "interactive": false, "foreground": false,
	"no-process-group": false, "port": true, "profiling-level": true, "log-stdout": false, "hosts": true, "no-caching": false,
	"model": true, "maximum-runtime": true, "stdin": false, "netbiosname": true, "scope": true, "workgroup": true,
	"build-options": false, "show-build": false, "version": false, "help": false, "usage": false, "status": false, "debug-pid": false,
}

var (
	sambaIdle = wordSet("build-options", "show-build", "version", "help", "usage", "b", "V", "?")
	sambaShow = wordSet("configfile", "s", "port", "p", "model", "M")
)

func sambaServer(name, short string, madeBy ...string) *server {
	mark := name + " version %s started."
	if name == "samba" {
		mark = "" // it writes its name with a variable, and so do others
	}
	return &server{
		exe: names(name), title: regexp.MustCompile(`^` + name + `: (?:root process|\S+ process)`), child: regexp.MustCompile(`^` + name + `: `),
		short: "s:d:l:DiFV?b" + short, long: sambaLong, show: sambaShow, idle: sambaIdle,
		vars: []string{"SMB_CONF_PATH"}, madeBy: madeBy, words: []string{name}, mark: mark,
	}
}

// servers is keyed by the name of the program.
var servers = map[string]*server{
	"sshd": {
		exe:   names(`sshd(\.pam|\.krb5)?`),
		title: regexp.MustCompile(`^[^ ]+: (.*) \[listener\] [0-9]+ of [0-9]+-[0-9]+ startups$`),
		child: regexp.MustCompile(`^[^ ]*sshd[^ ]*: |(^|/)sshd(\x00.*)?\x00-(D)?R(\x00|$)`),
		short: "46DdeiqtTVGC:E:b:c:f:g:h:k:o:p:u:Q?", show: wordSet("f", "p"),
		idle:  wordSet("t", "T", "V", "G", "?"), // "sshd -?" of old init scripts prints how it is used
		words: []string{"sshd"}, mark: "Server listening on %",
	},
	"nginx": {
		exe: names("nginx", `nginx-debug`, `nginx\.old`), title: regexp.MustCompile(`^nginx: master process (.*)$`),
		child: regexp.MustCompile(`^nginx: (worker|cache|privileged)`),
		short: "?hvVtTqs:p:e:c:g:", show: wordSet("c", "p"), idle: wordSet("?", "h", "v", "V", "t", "T", "s"),
		words: []string{"nginx"}, mark: "nginx version: ",
	},
	"httpd": {
		exe:   names("httpd", "apache2", `httpd2?[-.](prefork|worker|event)`, "httpd2"),
		child: regexp.MustCompile(`^\(`),
		short: "D:C:c:d:E:e:f:vVlLtTSMhXk:?", show: wordSet("f", "d", "k", "D"),
		idle: wordSet("v", "V", "l", "L", "t", "S", "M", "h", "?"),
		vars: []string{"APACHE_CONFDIR", "APACHE_ENVVARS", "APACHE_ARGUMENTS", "APACHE_HTTPD", "HTTPD", "OPTIONS", "PHPRC", "PHP_INI_SCAN_DIR"},
		starters: map[string]starter{
			"apache2ctl": debianApachectl, "apachectl": apachectl,
		},
		words: []string{"httpd", "apache2"}, mark: "Server's Module Magic Number",
	},
	"smbd":     sambaServer("smbd", "p:P:SO:", "samba"),
	"nmbd":     sambaServer("nmbd", "H:p:n:W:aoS"),
	"winbindd": sambaServer("winbindd", "nSY", "samba"),
	"samba":    sambaServer("samba", "M:"),
	"php-fpm": {
		exe:   names(`php[0-9.]*-fpm[0-9.]*`),
		title: regexp.MustCompile(`^php-fpm: master process \((.*)\)$`), titleConfig: true,
		child: regexp.MustCompile(`^php-fpm: pool `),
		short: "nehimvtc:d:p:g:y:DFORM?z:",
		long: map[string]bool{"prefix": true, "pid": true, "fpm-config": true, "test": false, "daemonize": false, "nodaemonize": false,
			"force-stderr": false, "allow-to-run-as-root": false, "help": false, "version": false, "info": false, "modules": false,
			"no-php-ini": false, "php-ini": true, "define": true, "zend-extension": true},
		show: wordSet("c", "php-ini", "p", "prefix", "y", "fpm-config"),
		idle: wordSet("h", "i", "m", "v", "t", "?", "test", "help", "version", "info", "modules"),
		vars: []string{"PHPRC", "PHP_INI_SCAN_DIR"}, words: []string{"php-fpm"},
	},
	"squid": {
		exe: names("squid3?"), child: regexp.MustCompile(`^\(`),
		short: "CDFNRSVYXa:d:f:hk:m::n:sl:u:vz?",
		long:  map[string]bool{"foreground": false, "kid": true, "help": false, "version": false},
		show:  wordSet("f", "a", "u", "n"), idle: wordSet("k", "z", "h", "v", "?", "help", "version"),
		words: []string{"squid"}, mark: "Squid Cache: Version %",
	},
	"redis-server": {
		exe: names(`(redis|valkey)-(server|sentinel|check-rdb|check-aof)`), not: regexp.MustCompile(`(redis|valkey)-(check|cli|benchmark)`),
		title: regexp.MustCompile(`^\S*(redis|valkey)-(server|sentinel) \S*:[0-9]+( \[[a-z]+\])?$`),
		child: regexp.MustCompile(`^(redis|valkey)-(rdb|aof|module|rdb-to-slaves)`),
		words: []string{"redis-server", "valkey-server", "redis-sentinel"},
	},
	"postfix": {
		exe:   regexp.MustCompile(`/postfix/(s?bin/)?master$`),
		short: "c:Dde:iprstvw", show: wordSet("c"), idle: wordSet("t"),
		vars:     []string{"MAIL_CONFIG"},
		starters: map[string]starter{"postfix": postfixCommand, "postmulti": postmulti},
	},
	"named": {
		exe:   names(`named(-pkcs11|-sdb)?`),
		short: "46fgsvVFA:c:C:d:D:E:L:m:M:n:N:p:P:S:t:T:U:u:x:X:", show: wordSet("c", "t", "p"), idle: wordSet("v", "V"),
		words: []string{"named"},
	},
	"mongod": {
		exe: names("mongod"), long: mongodLong(), short: "f:hv", oneDash: true, show: wordSet("f", "config", "port", "bind_ip"),
		idle: wordSet("version", "help", "h", "shutdown", "repair", "sysinfo", "outputConfig"), words: []string{"mongod"},
	},
	"tomcat": {
		exe:         names(`catalina\.sh`, `startup\.sh`),
		interpreter: names("java", `jsvc[a-z0-9.-]*`),
		words:       []string{"catalina.sh"},
		vars:        []string{"CATALINA_*", "JAVA_OPTS"},
		starters: map[string]starter{
			"tomcat-start.sh": unclearStarter("it starts Tomcat"), "catalina.sh": unclearStarter("it starts Tomcat"),
			"startup.sh": unclearStarter("it starts Tomcat"),
		},
	},
	"telnetd": {
		exe:   names(`(in\.)?telnetd`),
		child: regexp.MustCompile(`^telnetd: `),
		short: "a:D::E:hl::nUS:X:V?",
		long: map[string]bool{"authmode": true, "debug": false, "exec-login": true, "no-hostinfo": false, "linemode": false, "no-keepalive": false,
			"reverse-lookup": false, "server-principal": true, "disable-auth-type": true, "accept-env": true, "help": false, "usage": false, "version": false},
		show: wordSet("a", "authmode", "E", "exec-login"), idle: wordSet("V", "?", "version", "help", "usage"),
		words: []string{"telnetd", "in.telnetd"},
	},
	"miniserv": {
		exe: names(`miniserv\.pl`), interpreter: names(`perl[0-9.]*`),
		long: map[string]bool{"nofork": false, "debug": false}, words: []string{"miniserv.pl"},
	},
}

func init() {
	for _, p := range model.Programs() {
		servers[p.Name].Program = p
	}
}

func mongodLong() map[string]bool {
	out := map[string]bool{"config": true, "version": false, "help": false, "shutdown": false, "repair": false, "sysinfo": false,
		"outputConfig": false, "verbose": false}
	for name := range mongodFlags {
		switch name {
		case "bind_ip_all", "ipv6", "nounixsocket", "tlsAllowInvalidCertificates", "tlsAllowInvalidHostnames",
			"tlsAllowConnectionsWithoutCertificates", "auth", "noauth", "noscripting", "directoryperdb", "logappend", "syslog", "quiet",
			"fork", "configsvr", "shardsvr":
			out[name] = false
		default:
			out[name] = true
		}
	}
	return out
}

// readsVar reports whether a variable changes what the program does.
func (s *server) readsVar(name string) bool {
	return slices.ContainsFunc(s.vars, func(v string) bool {
		prefix, all := strings.CutSuffix(v, "*")
		return v == name || all && strings.HasPrefix(name, prefix)
	})
}

// option is one option of a command line.
type option struct {
	name  string // without dashes
	value string
}

// serverStart is a command line of a program taken apart.
type serverStart struct {
	idle     bool // the command does not serve: nginx -t
	options  []option
	operands []string
	shown    []string // the arguments that may leave the collector
}

func (s serverStart) last(names ...string) (string, bool) {
	for i := len(s.options) - 1; i >= 0; i-- {
		if slices.Contains(names, s.options[i].name) {
			return s.options[i].value, true
		}
	}
	return "", false
}

// parse takes the arguments of the program apart, without the name of the
// program. An option that is not in the catalogue is an error: nobody knows
// what it changes.
func (s *server) parse(args []string) (serverStart, error) {
	var out serverStart
	value := func(name, v string) string {
		if s.show[name] || v == "" {
			return v
		}
		return Redacted
	}
	if s.args != nil {
		return s.args(args)
	}
	if s.Name == "redis-server" {
		return parseRedisArgs(args), nil
	}
	if s.Name == "tomcat" {
		return parseTomcatArgs(args), nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			for _, a := range args[i+1:] {
				out.operands, out.shown = append(out.operands, a), append(out.shown, Redacted)
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			out.operands = append(out.operands, arg)
			out.shown = append(out.shown, s.showOperand(arg))
			continue
		}
		long, isLong := strings.CutPrefix(arg, "--")
		if !isLong && s.oneDash && len(arg) > 2 {
			if name, _, _ := strings.Cut(arg[1:], "="); hasKey(s.long, name) {
				long, isLong = arg[1:], true
			}
		}
		if isLong {
			name, v, joined := strings.Cut(long, "=")
			takes, known := s.long[name]
			if !known {
				return out, fmt.Errorf("the option --%s is not one that this engine knows", printable(name, 40))
			}
			if takes && !joined {
				if i+1 >= len(args) {
					return out, fmt.Errorf("the option --%s has no value", name)
				}
				i++
				v = args[i]
				out.shown = append(out.shown, "--"+name, value(name, v))
			} else if joined {
				out.shown = append(out.shown, "--"+name+"="+value(name, v))
			} else {
				out.shown = append(out.shown, "--"+name)
			}
			out.options = append(out.options, option{name, v})
			out.idle = out.idle || s.idle[name]
			continue
		}
		for j := 1; j < len(arg); j++ {
			letter := arg[j : j+1]
			at := strings.Index(s.short, letter)
			if at < 0 || letter == ":" {
				return out, fmt.Errorf("the option -%s is not one that this engine knows", printable(letter, 4))
			}
			out.idle = out.idle || s.idle[letter]
			rest := s.short[at+1:]
			switch {
			case strings.HasPrefix(rest, "::"): // a value only in the same word
				out.options = append(out.options, option{letter, arg[j+1:]})
				out.shown = append(out.shown, "-"+letter+value(letter, arg[j+1:]))
			case strings.HasPrefix(rest, ":"):
				if v := arg[j+1:]; v != "" {
					out.options = append(out.options, option{letter, v})
					out.shown = append(out.shown, "-"+letter+value(letter, s.showValue(letter, v)))
				} else if i+1 < len(args) {
					i++
					out.options = append(out.options, option{letter, args[i]})
					out.shown = append(out.shown, "-"+letter, value(letter, args[i]))
				} else {
					return out, fmt.Errorf("the option -%s has no value", letter)
				}
			default:
				out.options = append(out.options, option{letter, ""})
				out.shown = append(out.shown, "-"+letter)
				continue
			}
			break
		}
	}
	// "-k start" of Apache serves, every other word ends or changes one that
	// runs. "restart" and "graceful" start a server that does not run.
	if s.Name == "httpd" {
		if k, ok := out.last("k"); ok && k != "start" && k != "restart" && k != "graceful" {
			out.idle = true
		}
	}
	return out, nil
}

func (s *server) showValue(letter, v string) string { return v }

// showOperand returns an argument that belongs to no option, when it is the
// configuration file.
func (s *server) showOperand(arg string) string {
	if (s.Name == "miniserv" || s.Name == "redis-server") && strings.HasPrefix(arg, "/") {
		return arg
	}
	return Redacted
}

// optionName returns an option without its value, for a reason.
func optionName(arg string) string {
	name, _, _ := strings.Cut(arg, "=")
	if !strings.HasPrefix(name, "--") && len(name) > 2 {
		name = name[:2]
	}
	return printable(name, 40)
}

func hasKey[V any](m map[string]V, key string) bool { _, ok := m[key]; return ok }

// parseRedisArgs reads "[file] [--name value...]... [-]".
func parseRedisArgs(args []string) serverStart {
	var out serverStart
	if len(args) == 1 && slices.Contains([]string{"-v", "--version", "-h", "--help", "--check-system"}, args[0]) ||
		len(args) > 0 && args[0] == "--test-memory" {
		out.idle = true
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name, isOption := strings.CutPrefix(arg, "--")
		switch {
		case isOption:
			value := []string{}
			// "--name value" may stand in one word, and Redis takes both.
			if n, v, ok := strings.Cut(name, " "); ok {
				name, value = n, append(value, v)
			}
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") && args[i+1] != "-" {
				i++
				value = append(value, args[i])
			}
			out.options = append(out.options, option{strings.ToLower(name), strings.Join(value, " ")})
			out.shown = append(out.shown, "--"+name)
			if len(value) > 0 {
				out.shown = append(out.shown, Redacted)
			}
		case i == 0:
			out.operands = append(out.operands, arg)
			out.shown = append(out.shown, arg)
		default:
			out.options = append(out.options, option{"-", arg}) // settings from standard input
			out.shown = append(out.shown, Redacted)
		}
	}
	return out
}

// parseTomcatArgs reads the options of java that name the directories of
// Tomcat.
func parseTomcatArgs(args []string) serverStart {
	var out serverStart
	for i, arg := range args {
		for _, name := range []string{"catalina.base", "catalina.home"} {
			if v, ok := strings.CutPrefix(arg, "-D"+name+"="); ok {
				out.options = append(out.options, option{name, v})
				out.shown = append(out.shown, arg)
			}
		}
		if arg == "-config" && i+1 < len(args) {
			out.options = append(out.options, option{"config", args[i+1]})
			out.shown = append(out.shown, arg, args[i+1])
		}
		if arg == "stop" && i == len(args)-1 {
			out.idle = true
		}
	}
	return out
}

// tomcatClass is the class that starts a Tomcat.
const tomcatClass = "org.apache.catalina.startup.Bootstrap"

func unclearStarter(why string) starter {
	return func([]string, map[string]string) ([]string, error) {
		return nil, fmt.Errorf("%s in a way that this engine does not follow", why)
	}
}

// debianApachectl is apache2ctl of Debian and Ubuntu. It reads envvars, which
// the reader of the configuration does as well.
func debianApachectl(args []string, env map[string]string) ([]string, error) {
	program := env["APACHE_HTTPD"]
	if program == "" {
		program = "/usr/sbin/apache2"
	}
	out := []string{program}
	if dir := env["APACHE_CONFDIR"]; dir != "" && dir != "/etc/apache2" {
		out = append(out, "-d", dir)
	}
	out = append(out, unitWordsOrNone(env["APACHE_ARGUMENTS"])...)
	return apachectlAction(out, args)
}

// apachectl is the script of the project and of the Red Hat family. Debian has
// a link of that name to its own.
func apachectl(args []string, env map[string]string) ([]string, error) {
	program := env["HTTPD"]
	if program == "" {
		program = "httpd"
	}
	return apachectlAction([]string{program}, args)
}

func apachectlAction(out, args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, nil // it prints how it is used
	}
	switch args[0] {
	case "start", "restart", "graceful":
		if len(args) == 1 {
			return append(out, "-k", args[0]), nil
		}
	case "stop", "graceful-stop", "configtest", "status", "fullstatus", "help", "usage", "--help":
		return nil, nil
	}
	return append(out, args...), nil
}

// postfixCommand is the command "postfix".
func postfixCommand(args []string, env map[string]string) ([]string, error) {
	out := []string{"/usr/lib/postfix/sbin/master"}
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-c" && i+1 < len(args):
			i++
			out = append(out, "-c", args[i])
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			out = append(out, "-c", arg[2:])
		case arg == "-D" || strings.Trim(arg, "v") == "-":
		case arg == "start" || arg == "start-fg":
			return append(out, "-w"), nil
		case !strings.HasPrefix(arg, "-"):
			return nil, nil // stop, reload, check
		default:
			return nil, fmt.Errorf("postfix has the option %s, which this engine does not know", optionName(arg))
		}
	}
	return nil, nil
}

// postmulti is the command that Debian starts Postfix with: "postmulti -i
// NAME -p start". "-" is the instance in /etc/postfix.
func postmulti(args []string, env map[string]string) ([]string, error) {
	instance, start := "", false
	for i := 0; i < len(args); i++ {
		switch arg := args[i]; {
		case arg == "-i" && i+1 < len(args):
			i++
			instance = args[i]
		case arg == "-p":
			start = i+1 < len(args) && (args[i+1] == "start" || args[i+1] == "start-fg")
			i = len(args)
		default:
			return nil, fmt.Errorf("postmulti has an option that this engine does not know")
		}
	}
	if !start {
		return nil, nil
	}
	if instance != "-" {
		return nil, fmt.Errorf("it is the Postfix instance %s, whose directory is named in main.cf of the first one", printable(instance, 60))
	}
	return []string{"/usr/lib/postfix/sbin/master", "-w"}, nil
}

// isExe reports whether a path is a program file of the server.
func (s *server) isExe(file string) bool { return s.interpreter == nil && s.exe.MatchString(file) }

// isScript reports whether a path is the script of a server that another
// program runs.
func (s *server) isScript(file string) bool { return s.interpreter != nil && s.exe.MatchString(file) }

// interpreted finds the server in the command line of its interpreter. It
// returns the arguments of the server.
func (s *server) interpreted(argv []string) ([]string, bool) {
	if s.interpreter == nil || len(argv) == 0 {
		return nil, false
	}
	if s.Name == "tomcat" {
		if slices.Contains(argv, tomcatClass) {
			return argv[1:], true
		}
		return nil, false
	}
	for i, arg := range argv {
		if s.exe.MatchString(arg) {
			return argv[i+1:], true
		}
		if i > 0 && !strings.HasPrefix(arg, "-") {
			break
		}
	}
	return nil, false
}

// configOf returns the configuration files of a start. exe is the program
// file, dir the directory that a relative name starts at ("" when it is not
// known). The error says why the file is not known.
func (d *discovery) configOf(s *server, exe, dir string, start serverStart, env map[string]string) ([]string, error) {
	at := func(file, from string) (string, error) {
		if strings.HasPrefix(file, "/") {
			return cleanAbs(file), nil
		}
		if !strings.HasPrefix(from, "/") {
			return "", fmt.Errorf("the configuration file %s is relative to a directory that is not known", printable(file, 80))
		}
		return cleanAbs(from + "/" + file), nil
	}
	one := func(file string, err error) ([]string, error) {
		if err != nil {
			return nil, err
		}
		return []string{file}, nil
	}
	// The packages of the distributions have their programs in these places.
	packaged := slices.Contains([]string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}, path.Dir(exe))
	choose := func(candidates ...string) ([]string, error) {
		var found []string
		for _, file := range candidates {
			have, isDir, err := d.c.exists(d.ctx, file)
			if err != nil {
				return nil, err
			}
			if have && !isDir {
				found = append(found, file)
			}
		}
		if len(found) == 1 {
			return found, nil
		}
		if len(found) > 1 {
			return nil, fmt.Errorf("it may read %s or %s", found[0], found[1])
		}
		return nil, fmt.Errorf("the configuration file that %s reads without an option is not known", printable(exe, 100))
	}
	switch s.Name {
	case "sshd":
		if f, ok := start.last("f"); ok {
			return one(at(f, dir))
		}
		if packaged {
			return []string{"/etc/ssh/sshd_config"}, nil
		}
	case "nginx":
		build, err := d.nginxBuild(exe)
		if err != nil {
			return nil, err
		}
		conf, _ := start.last("c")
		prefix, _ := start.last("p")
		if conf == "" && prefix == "" && build.confPath != "" {
			return []string{build.confPath}, nil
		}
		if prefix != "" && !strings.HasPrefix(prefix, "/") {
			if prefix, err = at(prefix, dir); err != nil {
				return nil, err
			}
		}
		return one(nginxConfigPath(build, conf, prefix))
	case "httpd":
		return d.httpdConfig(exe, dir, start, env)
	case "smbd", "nmbd", "winbindd", "samba":
		if f, ok := start.last("s", "configfile"); ok {
			return one(at(f, dir))
		}
		if f := env["SMB_CONF_PATH"]; f != "" {
			return one(at(f, dir))
		}
		if packaged {
			return []string{"/etc/samba/smb.conf"}, nil
		}
		return choose(path.Dir(path.Dir(exe)) + "/etc/smb.conf")
	case "php-fpm":
		if f, ok := start.last("y", "fpm-config"); ok {
			return one(at(f, dir))
		}
		if _, moved := start.last("p", "prefix"); moved {
			return nil, fmt.Errorf("it is started with another prefix")
		}
		version := phpVersionRE.FindString(path.Base(exe))
		candidates := []string{}
		switch {
		case strings.HasPrefix(exe, "/usr/local/"):
			candidates = append(candidates, "/usr/local/etc/php-fpm.conf")
		case !packaged: // a second PHP has its files in a place of its own
		case version == "":
			candidates = append(candidates, "/etc/php-fpm.conf")
		case strings.Contains(version, "."):
			candidates = append(candidates, "/etc/php/"+version+"/fpm/php-fpm.conf")
		default:
			candidates = append(candidates, "/etc/php"+version+"/php-fpm.conf", "/etc/php"+version+"/fpm/php-fpm.conf")
		}
		return choose(candidates...)
	case "squid":
		if f, ok := start.last("f"); ok {
			return one(at(f, dir))
		}
		if packaged {
			return []string{"/etc/" + path.Base(exe) + "/squid.conf"}, nil
		}
		return choose(path.Dir(path.Dir(exe)) + "/etc/squid.conf")
	case "redis-server":
		if len(start.operands) == 0 {
			return []string{}, nil // it runs with its defaults
		}
		return one(at(start.operands[0], dir))
	case "postfix":
		from := env["MAIL_CONFIG"]
		if c, ok := start.last("c"); ok {
			from = c
		}
		if from != "" {
			return one(at(from+"/main.cf", dir))
		}
		return []string{"/etc/postfix/main.cf"}, nil
	case "named":
		root, _ := start.last("t")
		if f, ok := start.last("c"); ok {
			if !strings.HasPrefix(f, "/") {
				return one(at(f, dir))
			}
			return []string{cleanAbs(root + "/" + f)}, nil
		}
		return choose(cleanAbs(root+"/etc/bind/named.conf"), cleanAbs(root+"/etc/named.conf"))
	case "mongod":
		if f, ok := start.last("f", "config"); ok {
			return one(at(f, dir))
		}
		return []string{}, nil
	case "tomcat":
		base, ok := start.last("catalina.base")
		if !ok {
			if base, ok = start.last("catalina.home"); !ok {
				return nil, fmt.Errorf("its command line does not name the directory of Tomcat")
			}
		}
		if f, ok := start.last("config"); ok {
			return one(at(f, base))
		}
		return one(at("conf/server.xml", base))
	case "telnetd":
		return []string{}, nil
	case "miniserv":
		if len(start.operands) == 1 {
			return one(at(start.operands[0], dir))
		}
		return nil, fmt.Errorf("its command line does not name one configuration file")
	case applies.ServerRsyslog:
		if f, ok := start.last("f"); ok {
			return one(at(f, dir))
		}
		if packaged {
			return []string{"/etc/rsyslog.conf"}, nil
		}
	case applies.ServerAvahi:
		if f, ok := start.last("f", "file"); ok {
			return one(at(f, dir))
		}
		if packaged {
			return []string{"/etc/avahi/avahi-daemon.conf"}, nil
		}
	case applies.ServerDnsmasq, applies.ServerMariaDB:
		return []string{}, nil // their readers know where the files are
	}
	return nil, fmt.Errorf("the configuration file that %s reads without an option is not known", printable(exe, 100))
}

// titleArgs takes the command line in a process title apart. The program has
// joined its arguments with one space each, so an empty argument is a second
// space, and an argument with a space looks like two. A value goes up to the
// next word that is an option.
func (s *server) titleArgs(text string) []string {
	words := strings.Split(text, " ")
	isOption := func(w string) bool {
		return len(w) > 1 && w[0] == '-' && w[1] != ':' && strings.IndexByte(s.short, w[1]) >= 0
	}
	out := []string{words[0]}
	for i := 1; i < len(words); i++ {
		w := words[i]
		if !isOption(w) {
			out = append(out, w)
			continue
		}
		takes := false
		for j := 1; j < len(w); j++ {
			at := strings.IndexByte(s.short, w[j])
			if at < 0 {
				break
			}
			if strings.HasPrefix(s.short[at+1:], ":") {
				takes = true
				break
			}
		}
		if !takes {
			out = append(out, w)
			continue
		}
		// The value stands in this word, in the following ones, or in both.
		attached := len(w) > 2 && strings.HasPrefix(s.short[strings.IndexByte(s.short, w[1])+1:], ":")
		if !attached && len(w) > 2 {
			last := w[len(w)-1]
			attached = !strings.HasPrefix(s.short[strings.IndexByte(s.short, last)+1:], ":")
		}
		var value []string
		for i+1 < len(words) && (len(value) == 0 && !attached || !isOption(words[i+1])) {
			i++
			value = append(value, words[i])
		}
		if attached {
			out = append(out, strings.Join(append([]string{w}, value...), " "))
		} else {
			out = append(out, w)
			if value != nil {
				out = append(out, strings.Join(value, " "))
			}
		}
	}
	return out
}
