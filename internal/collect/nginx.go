package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"provaset/internal/model"
)

// nginxConfigFiles are the main configuration files looked for when the
// binary cannot say where its configuration is.
var nginxConfigFiles = []string{
	"/etc/nginx/nginx.conf",
	"/usr/local/nginx/conf/nginx.conf",
	"/usr/local/etc/nginx/nginx.conf",
	"/opt/nginx/conf/nginx.conf",
}

// nginxBinaries are tried in order for "nginx -V".
var nginxBinaries = []string{"nginx", "/usr/local/nginx/sbin/nginx"}

// nginxPackages are package names whose version is the nginx version when
// the binary cannot be asked.
var nginxPackages = []string{"nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras", "nginx-mainline"}

const (
	maxNginxIncludeDepth = 16
	maxNginxFiles        = 512
	maxNginxDirectives   = 50000
	maxNginxArgLen       = 4096
	maxNginxArgs         = 256
	maxNginxNesting      = 32
	// maxNginxBytes bounds the text parsed for one target. One file included
	// from many places counts every time.
	maxNginxBytes = 16 << 20
)

var (
	// The version may be followed by a distribution note: "nginx/1.18.0 (Ubuntu)".
	nginxVersionRE = regexp.MustCompile(`(?m)^nginx version: nginx/([0-9][0-9A-Za-z.+~_-]{0,63})(?:[ \t].*)?$`)
	nginxOtherRE   = regexp.MustCompile(`(?m)^nginx version: ([A-Za-z][A-Za-z0-9_-]{0,31})/`)
	productVerRE   = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~_-]{0,63}$`)
)

// collectNginx fills facts.Nginx.
//
// Directives come from parsing the configuration files, following include
// lines. On a live target the main file is the one a running nginx was
// started with, else the default one. The collector never runs "nginx -T", which would print the whole
// configuration, secrets included. Version and modules come from
// "nginx -V" on a live target. Offline, the version is taken from an
// installed nginx package when there is one, and the module list is
// unknown.
func (c *collector) collectNginx(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactNginx); err != nil {
		return err
	}
	fact := &model.NginxFact{}
	build := &nginxBuild{}
	versionReason, modulesReason := "", ""
	asked := "nginx" // the program that is asked for its version

	if c.live {
		info, bin, err := c.nginxBuildInfo(ctx)
		if bin != "" {
			asked = bin
		}
		switch {
		case err != nil:
			versionReason = "nginx -V: " + why(err)
			modulesReason = versionReason
		default:
			fact.Version = info.version
			if info.version == "" {
				versionReason = info.versionReason
			}
			fact.Modules = info.modules
			build = info
		}
	} else {
		versionReason = "offline rootfs: nginx -V cannot run"
		modulesReason = versionReason
	}
	if fact.Version == "" {
		if v := c.nginxPackageVersion(); v != "" {
			fact.Version = v
			versionReason = ""
		}
	}

	// Locate and parse the configuration.
	candidates := nginxConfigFiles
	if build.confPath != "" {
		candidates = append([]string{build.confPath}, candidates...)
	}
	found := ""
	for _, p := range candidates {
		have, isDir, err := c.exists(ctx, p)
		if err != nil {
			c.unknown(model.UnknownNginx, why(err))
			return nil
		}
		if have && !isDir {
			found = p
			break
		}
	}
	if c.live {
		running, reason, ok := c.nginxRunning(ctx, found)
		if reason != "" {
			c.unknown(model.UnknownNginx, reason)
			return nil
		}
		if !ok {
			var err error
			if running, err = c.nginxRunningConfig(ctx, build, found); err != nil {
				c.unknown(model.UnknownNginx, why(err))
				return nil
			}
		}
		if running != "" {
			found = running
		}
	}
	if found == "" {
		// Without a configuration there is no directive list to reason
		// about. The fact is unknown and not "no directives": nginx may
		// be installed under a prefix that is not searched.
		c.unknown(model.UnknownNginx, "no nginx configuration file found in the known locations")
		return nil
	}
	c.traced = map[string]bool{}
	parser := &nginxParser{c: c, confDir: path.Dir(found)}
	err := parser.parseFile(ctx, found, nil, 0)
	read := sortedKeys(c.traced)
	c.traced = nil
	if err != nil {
		c.unknown(model.UnknownNginx, why(err))
		return nil
	}
	if reason := c.otherServer(ctx, []string{"nginx"}, found, read); reason != "" {
		c.unknown(model.UnknownNginx, reason)
		return nil
	}
	if reason, _ := c.otherBuild(ctx, "nginx", asked, nil); reason != "" {
		fact.Version, versionReason, modulesReason = "", reason, reason
	}
	fact.Directives = parser.out
	if fact.Directives == nil {
		fact.Directives = []model.NginxDirective{}
	}
	if fact.Version == "" {
		c.unknown(model.UnknownNginxVersion, versionReason)
	}
	if modulesReason != "" {
		fact.Modules = nil
		c.unknown(model.UnknownNginxModules, modulesReason)
	} else if fact.Modules == nil {
		fact.Modules = []string{}
	}
	c.facts.Nginx = fact
	return nil
}

// nginxPackageVersion returns the upstream version of an installed nginx
// package: "1.22.1-9+deb12u1" gives "1.22.1", "1:1.20.1-14.el9" gives
// "1.20.1", "1.24.0-r15" gives "1.24.0".
func (c *collector) nginxPackageVersion() string {
	for _, name := range nginxPackages {
		p, ok := c.facts.Pkg[name]
		if !ok {
			continue
		}
		v := p.Version
		if i := strings.IndexByte(v, ':'); i >= 0 {
			v = v[i+1:]
		}
		if i := strings.IndexByte(v, '-'); i >= 0 {
			v = v[:i]
		}
		if i := strings.IndexAny(v, "+~"); i >= 0 {
			v = v[:i]
		}
		if productVerRE.MatchString(v) {
			return v
		}
	}
	return ""
}

type nginxBuild struct {
	version       string
	versionReason string
	modules       []string
	confPath      string // absolute, or empty when the binary does not say
	prefix        string // --prefix
	confArg       string // --conf-path as given, may be relative to the prefix
}

// nginxRunningConfig returns the main configuration file of the nginx that is
// running, or "" when no nginx is running. defaultFile is the file nginx
// reads without options, "" when there is none.
//
// Container images and hand-written units start nginx with -c or -p for a
// file somewhere else. The default file is often still there and says
// nothing about the process that serves. Two processes with different files
// are an error, because one directive list cannot describe both.
//
// A file that does not exist on the target is left out: a host also lists
// the processes of its containers, and their paths are inside the container.
// A process list that cannot be read says nothing either way.
func (c *collector) nginxRunningConfig(ctx context.Context, build *nginxBuild, defaultFile string) (string, error) {
	lines, err := c.commandLines(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", nil
	}
	result := ""
	for _, line := range lines {
		args, ok := nginxMasterArgs(line)
		if !ok {
			continue
		}
		file := defaultFile
		conf, prefix := nginxConfigOptions(args)
		if conf != "" || prefix != "" {
			if file, err = nginxConfigPath(build, conf, prefix); err != nil {
				return "", err
			}
			have, isDir, err := c.exists(ctx, file)
			if err != nil {
				return "", fmt.Errorf("a running nginx uses this file: %w", err)
			}
			if !have || isDir {
				continue
			}
		}
		if result != "" && file != "" && file != result {
			return "", fmt.Errorf("two running nginx processes use different configuration files, %s and %s",
				printable(result, 80), printable(file, 80))
		}
		if file != "" {
			result = file
		}
	}
	// Every account can start a process with this name and a file of its own.
	// Such a process does not put its file in the place of the default one.
	if snap := c.processSnapshot(ctx); result != defaultFile && defaultFile != "" && result != "" && snap != nil {
		var list []launch
		for _, pid := range snap.pids["nginx"] {
			list = append(list, launch{pids: []string{pid}})
		}
		if !c.anchored(ctx, list) {
			return "", fmt.Errorf("an nginx with the configuration file %s runs, and it was not started by the account that runs the services, so %s may count as well",
				printable(result, 80), printable(defaultFile, 80))
		}
	}
	return result, nil
}

// nginxMasterArgs returns the arguments of an nginx master process, or false
// for any other process. nginx rewrites its process title to "nginx: master
// process " and the command line it was started with. With master_process off
// the command line stays as it was.
func nginxMasterArgs(line string) ([]string, bool) {
	if rest, ok := strings.CutPrefix(line, "nginx: master process "); ok {
		words := strings.Fields(rest)
		if len(words) == 0 {
			return nil, false
		}
		return words[1:], true
	}
	words := strings.Fields(line)
	if len(words) == 0 || path.Base(words[0]) != "nginx" {
		return nil, false
	}
	return words[1:], true
}

// nginxConfigOptions finds the values of -c and -p. The option letters of one
// word may be combined ("-qc file"), and the value may follow in the same
// word ("-c/etc/x.conf"). Quotes are gone from a process title, so an
// argument of -g such as "daemon off;" appears as several words. None of
// those starts with a dash.
func nginxConfigOptions(args []string) (conf, prefix string) {
	for i := 0; i < len(args); i++ {
		word, ok := strings.CutPrefix(args[i], "-")
		if !ok {
			continue
		}
	letters:
		for j := 0; j < len(word); j++ {
			switch word[j] {
			case 'c', 'p', 'g', 's', 'e':
				value := word[j+1:]
				if value == "" && i+1 < len(args) {
					i++
					value = args[i]
				}
				switch word[j] {
				case 'c':
					conf = value
				case 'p':
					prefix = value
				}
				break letters
			}
		}
	}
	return conf, prefix
}

// nginxConfigPath applies nginx's rules for a relative file name: it is
// relative to the prefix.
func nginxConfigPath(build *nginxBuild, conf, prefix string) (string, error) {
	if conf == "" {
		conf = build.confArg
		if conf == "" {
			conf = "conf/nginx.conf"
		}
	}
	if !strings.HasPrefix(conf, "/") {
		if prefix == "" {
			prefix = build.prefix
		}
		if !strings.HasPrefix(prefix, "/") {
			return "", fmt.Errorf("a running nginx uses the configuration file %s, which is relative to a directory that is not known", printable(conf, 80))
		}
		conf = prefix + "/" + conf
	}
	if err := checkTargetPath(conf); err != nil {
		return "", err
	}
	return cleanAbs(conf), nil
}

// nginxBuildInfo runs "nginx -V", which prints the version and the configure
// arguments to stderr and changes nothing.
func (c *collector) nginxBuildInfo(ctx context.Context) (*nginxBuild, string, error) {
	var lastErr error
	for _, bin := range nginxBinaries {
		res, err := c.run(ctx, bin, "-V")
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrCommandNotFound) {
				continue
			}
			return nil, bin, err
		}
		out := string(res.Stderr) + "\n" + string(res.Stdout)
		if res.ExitCode != 0 {
			return nil, bin, fmt.Errorf("exit code %d: %s", res.ExitCode, output(res.Stderr))
		}
		return parseNginxBuild(out), bin, nil
	}
	return nil, "", lastErr
}

// parseNginxBuild reads "nginx -V" output.
func parseNginxBuild(out string) *nginxBuild {
	b := &nginxBuild{modules: []string{}}
	if m := nginxVersionRE.FindStringSubmatch(out); m != nil {
		b.version = m[1]
	} else if m := nginxOtherRE.FindStringSubmatch(out); m != nil {
		b.versionReason = "the binary reports " + m[1] + ", which has its own version numbers"
	} else {
		b.versionReason = "nginx -V printed no version line"
	}
	prefix := ""
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		args, ok := strings.CutPrefix(line, "configure arguments:")
		if !ok {
			continue
		}
		for _, arg := range splitConfigureArgs(args) {
			name, value, _ := strings.Cut(arg, "=")
			module := ""
			switch {
			case name == "--conf-path":
				b.confPath, b.confArg = value, value
			case name == "--prefix":
				prefix, b.prefix = value, value
			case name == "--add-module" || name == "--add-dynamic-module":
				module = path.Base(value)
			case strings.HasPrefix(name, "--with-") && strings.HasSuffix(name, "_module"):
				module = strings.TrimPrefix(name, "--with-")
			case name == "--with-stream" || name == "--with-mail":
				module = strings.TrimPrefix(name, "--with-")
			}
			module = printable(module, 128)
			if module != "" && module != "." && module != "/" && !seen[module] {
				seen[module] = true
				b.modules = append(b.modules, module)
			}
		}
	}
	if b.confPath == "" && prefix != "" {
		b.confPath = prefix + "/conf/nginx.conf"
	}
	// The path comes from the target's binary. Use it only when it is a
	// plain absolute path.
	if checkTargetPath(b.confPath) != nil || b.confPath != cleanAbs(b.confPath) || strings.Contains(b.confPath, "..") {
		b.confPath = ""
	}
	return b
}

// splitConfigureArgs splits the configure argument line on blanks, keeping
// single-quoted parts together ("--with-cc-opt='-g -O2'").
func splitConfigureArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\'':
			inQuote = !inQuote
		case (ch == ' ' || ch == '\t' || ch == '\r') && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// errNginxSyntax marks a configuration the parser cannot follow. The fact is
// then unknown: a half-read configuration could hide the directive a
// detection looks for.
var errNginxSyntax = errors.New("nginx configuration cannot be parsed")

// nginxOpaqueBlocks are blocks whose content is data, not directives: lists
// of types, map entries and the like. The block itself is recorded, its
// entries are not, so "nginx_has(name)" cannot match a map key.
var nginxOpaqueBlocks = map[string]bool{
	"types": true, "map": true, "geo": true, "charset_map": true, "split_clients": true, "match": true,
}

// nginxParser turns configuration files into a flat directive list.
type nginxParser struct {
	c       *collector
	confDir string
	out     []model.NginxDirective
	files   int
	bytes   int
	stack   []string // files being parsed, to stop include loops
	numbers int      // blocks seen so far
}

// nginxBlock is one open block. Blocks are numbered in the order they open,
// includes followed, so that two locations of one server can be told apart.
type nginxBlock struct {
	name   string
	number int
}

// contextOf joins the enclosing block names: "main" at top level, else for
// example "http/server/location".
func contextOf(blocks []nginxBlock) string {
	if len(blocks) == 0 {
		return "main"
	}
	names := make([]string, len(blocks))
	for i, b := range blocks {
		names[i] = b.name
	}
	return strings.Join(names, "/")
}

// emit records a directive. opens is the number of the block it opens, 0 for
// a simple directive.
func (p *nginxParser) emit(name string, args []string, blocks []nginxBlock, opens int, at string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("a directive name is empty or longer than 128 bytes: %w", errNginxSyntax)
	}
	ctx := contextOf(blocks)
	if len(ctx) > 256 {
		return fmt.Errorf("blocks are nested too deep to describe: %w", errNginxSyntax)
	}
	if len(p.out) >= maxNginxDirectives {
		return fmt.Errorf("more than %d directives: %w", maxNginxDirectives, ErrTooLarge)
	}
	if len(args) > maxNginxArgs {
		return fmt.Errorf("directive %s has more than %d arguments: %w", printable(name, 64), maxNginxArgs, ErrTooLarge)
	}
	clean := make([]string, len(args))
	for i, a := range args {
		if len(a) > maxNginxArgLen {
			return fmt.Errorf("directive %s has an argument longer than %d bytes: %w", printable(name, 64), maxNginxArgLen, ErrTooLarge)
		}
		clean[i] = a
	}
	d := model.NginxDirective{Name: name, Args: redactNginxArgs(name, clean), Context: ctx, At: at}
	for _, b := range blocks {
		d.Blocks = append(d.Blocks, b.number)
	}
	if opens != 0 {
		d.Blocks = append(d.Blocks, opens)
	}
	if n := len(d.Blocks); n > 0 {
		d.Block = d.Blocks[n-1]
	}
	p.out = append(p.out, d)
	return nil
}

// parseFile parses one file. blocks is the context the file is included in.
// Braces must balance inside each file, as nginx requires.
func (p *nginxParser) parseFile(ctx context.Context, file string, blocks []nginxBlock, depth int) error {
	if depth > maxNginxIncludeDepth {
		return fmt.Errorf("%s: include nesting deeper than %d: %w", file, maxNginxIncludeDepth, errNginxSyntax)
	}
	for _, open := range p.stack {
		if open == file {
			return fmt.Errorf("%s: include loop: %w", file, errNginxSyntax)
		}
	}
	p.files++
	if p.files > maxNginxFiles {
		return fmt.Errorf("more than %d configuration files: %w", maxNginxFiles, ErrTooLarge)
	}
	data, err := p.c.readFile(ctx, file, DefaultMaxFileBytes)
	if err == nil {
		err = p.c.notMountedHere(data)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if p.bytes += len(data); p.bytes > maxNginxBytes {
		return fmt.Errorf("more than %d bytes of configuration: %w", maxNginxBytes, ErrTooLarge)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("%s: not a text file: %w", file, errNginxSyntax)
	}
	return p.parseText(ctx, file, string(data), blocks, depth)
}

// parseText parses the text of one file, or of the option -g.
func (p *nginxParser) parseText(ctx context.Context, file, text string, blocks []nginxBlock, depth int) error {
	p.stack = append(p.stack, file)
	defer func() { p.stack = p.stack[:len(p.stack)-1] }()

	lex := &nginxLexer{src: text}
	base := len(blocks)
	blocks = append([]nginxBlock{}, blocks...)
	opaque := 0 // nesting depth inside an opaque block, 0 when outside
	var words []string
	line, counted, at := 1, 0, "" // the line of the first word of a directive
	for {
		if len(words) == 0 {
			lex.skip()
			line += strings.Count(text[counted:lex.pos], "\n")
			if counted = lex.pos; strings.HasPrefix(file, "/") {
				at = fmt.Sprintf("%s line %d", printable(file, 200), line)
			}
		}
		tok, kind, err := lex.next()
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		switch kind {
		case nginxEOF:
			if len(words) > 0 || len(blocks) != base || opaque != 0 {
				return fmt.Errorf("%s: unexpected end of file: %w", file, errNginxSyntax)
			}
			return nil
		case nginxWord:
			words = append(words, tok)
			if len(words) > maxNginxArgs+1 {
				return fmt.Errorf("%s: a directive has too many arguments: %w", file, ErrTooLarge)
			}
		case nginxSemicolon:
			if len(words) == 0 {
				return fmt.Errorf("%s: unexpected \";\": %w", file, errNginxSyntax)
			}
			name, args := words[0], words[1:]
			words = nil
			if opaque > 0 {
				continue
			}
			if err := p.emit(name, args, blocks, 0, at); err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			if name == "include" {
				if len(args) != 1 {
					return fmt.Errorf("%s: include takes one argument: %w", file, errNginxSyntax)
				}
				if err := p.include(ctx, args[0], blocks, depth); err != nil {
					return err
				}
			}
		case nginxOpen:
			if len(words) == 0 {
				return fmt.Errorf("%s: unexpected \"{\": %w", file, errNginxSyntax)
			}
			name, args := words[0], words[1:]
			words = nil
			if opaque > 0 {
				opaque++
				continue
			}
			p.numbers++
			if err := p.emit(name, args, blocks, p.numbers, at); err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			switch {
			case strings.HasSuffix(name, "_by_lua_block"):
				// Embedded Lua source is not configuration syntax.
				if err := lex.skipLua(); err != nil {
					return fmt.Errorf("%s: %w", file, err)
				}
			case nginxOpaqueBlocks[name]:
				opaque = 1
			default:
				if len(blocks) >= maxNginxNesting {
					return fmt.Errorf("%s: blocks nested deeper than %d: %w", file, maxNginxNesting, errNginxSyntax)
				}
				blocks = append(blocks, nginxBlock{name, p.numbers})
			}
		case nginxClose:
			if len(words) > 0 {
				return fmt.Errorf("%s: a directive is not ended with \";\": %w", file, errNginxSyntax)
			}
			switch {
			case opaque > 0:
				opaque--
			case len(blocks) > base:
				blocks = blocks[:len(blocks)-1]
			default:
				return fmt.Errorf("%s: unexpected \"}\": %w", file, errNginxSyntax)
			}
		}
	}
}

// include follows one include directive. A relative pattern is relative to
// the directory of the main configuration file. A pattern with wildcards may
// match nothing. A plain file name must exist.
func (p *nginxParser) include(ctx context.Context, pattern string, blocks []nginxBlock, depth int) error {
	if pattern == "" || strings.ContainsRune(pattern, 0) {
		return fmt.Errorf("include with an empty name: %w", errNginxSyntax)
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = p.confDir + "/" + pattern
	}
	pattern = cleanAbs(pattern)
	if !hasGlobMeta(pattern) {
		return p.parseFile(ctx, pattern, blocks, depth+1)
	}
	files, err := p.c.glob(ctx, pattern)
	if err != nil {
		return fmt.Errorf("include %s: %w", printable(pattern, 120), err)
	}
	p.c.prefetch(ctx, files)
	for _, f := range files {
		if _, isDir, _ := p.c.exists(ctx, f); isDir {
			continue
		}
		if err := p.parseFile(ctx, f, blocks, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// Token kinds of the nginx configuration syntax.
const (
	nginxEOF = iota
	nginxWord
	nginxSemicolon
	nginxOpen
	nginxClose
)

// nginxLexer splits configuration text into words, ";", "{" and "}". It
// follows the rules of nginx's own reader: "#" starts a comment where a
// token could start, a word may be in single or double quotes, a backslash
// keeps the next character, and "{" behind "$" does not open a block.
type nginxLexer struct {
	src string
	pos int
}

// skip goes over white space and comments, to the next word.
func (l *nginxLexer) skip() {
	for l.pos < len(l.src) {
		switch ch := l.src[l.pos]; {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			l.pos++
		case ch == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		default:
			return
		}
	}
}

func (l *nginxLexer) next() (string, int, error) {
	l.skip()
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			l.pos++
		case ch == '#':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case ch == ';':
			l.pos++
			return "", nginxSemicolon, nil
		case ch == '{':
			l.pos++
			return "", nginxOpen, nil
		case ch == '}':
			l.pos++
			return "", nginxClose, nil
		case ch == '"' || ch == '\'':
			return l.quoted(ch)
		default:
			return l.bare()
		}
	}
	return "", nginxEOF, nil
}

func (l *nginxLexer) quoted(quote byte) (string, int, error) {
	var b strings.Builder
	l.pos++
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		switch {
		case ch == '\\' && l.pos+1 < len(l.src):
			b.WriteString(unescapeNginx(l.src[l.pos+1]))
			l.pos += 2
		case ch == quote:
			l.pos++
			return b.String(), nginxWord, nil
		default:
			b.WriteByte(ch)
			l.pos++
		}
	}
	return "", 0, fmt.Errorf("a quoted string is not closed: %w", errNginxSyntax)
}

func (l *nginxLexer) bare() (string, int, error) {
	var b strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		switch {
		case ch == '\\' && l.pos+1 < len(l.src):
			b.WriteString(unescapeNginx(l.src[l.pos+1]))
			l.pos += 2
		case ch == '$':
			// "{" right behind "$" does not open a block. nginx looks for no
			// closing bracket: what follows is read as before.
			for {
				b.WriteByte(l.src[l.pos])
				if l.pos++; l.pos >= len(l.src) || l.src[l.pos] != '{' {
					break
				}
			}
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{':
			return b.String(), nginxWord, nil
		default:
			b.WriteByte(ch)
			l.pos++
		}
	}
	return b.String(), nginxWord, nil
}

// unescapeNginx applies nginx's backslash rules: a quote or a backslash
// loses the backslash, \t \r \n become the control character, and any other
// pair is kept as written (regular expressions rely on that).
func unescapeNginx(next byte) string {
	switch next {
	case '"', '\'', '\\':
		return string(next)
	case 't':
		return "\t"
	case 'r':
		return "\r"
	case 'n':
		return "\n"
	}
	return "\\" + string(next)
}

// skipLua moves past the "}" that closes the Lua block just opened. Its text
// is not recorded. The braces are counted the way the Lua module of nginx
// does it: a brace in a comment, in a quoted string or in a long bracket does
// not count. Text that cannot be read with certainty is an error, because a
// wrong end would hide the directives that follow.
func (l *nginxLexer) skipLua() error {
	depth := 1
	for l.pos < len(l.src) {
		switch ch := l.src[l.pos]; {
		case ch == '-' && strings.HasPrefix(l.src[l.pos:], "--"):
			l.pos += 2
			if level, ok := l.longBracket(); ok {
				if err := l.skipLongBracket(level); err != nil {
					return err
				}
				continue
			}
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case ch == '[':
			level, ok := l.longBracket()
			if !ok {
				l.pos++
				continue
			}
			if err := l.skipLongBracket(level); err != nil {
				return err
			}
		case ch == '"' || ch == '\'':
			if err := l.skipLuaString(ch); err != nil {
				return err
			}
		case ch == '{':
			depth++
			l.pos++
		case ch == '}':
			depth--
			l.pos++
			if depth == 0 {
				return nil
			}
		default:
			l.pos++
		}
	}
	return fmt.Errorf("an embedded code block is not closed: %w", errNginxSyntax)
}

// longBracket reports whether a Lua long bracket ("[[", "[=[", "[==[") opens
// at the current position, and its level: the number of "=".
func (l *nginxLexer) longBracket() (level int, ok bool) {
	rest := l.src[l.pos:]
	if !strings.HasPrefix(rest, "[") {
		return 0, false
	}
	for level = 0; 1+level < len(rest) && rest[1+level] == '='; level++ {
	}
	return level, 1+level < len(rest) && rest[1+level] == '['
}

func (l *nginxLexer) skipLongBracket(level int) error {
	closing := "]" + strings.Repeat("=", level) + "]"
	end := strings.Index(l.src[l.pos+level+2:], closing)
	if end < 0 {
		return fmt.Errorf("a long bracket in embedded Lua is not closed: %w", errNginxSyntax)
	}
	l.pos += level + 2 + end + len(closing)
	return nil
}

func (l *nginxLexer) skipLuaString(quote byte) error {
	l.pos++
	for l.pos < len(l.src) {
		switch ch := l.src[l.pos]; ch {
		case '\\':
			l.pos += 2
			if l.pos > len(l.src) {
				break
			}
			switch next := l.src[l.pos-1]; next {
			case '\r', '\n':
				// A line break counts once, also when it is two bytes.
				if l.pos < len(l.src) && next == '\r' && l.src[l.pos] == '\n' {
					l.pos++
				}
			case 'z':
				for l.pos < len(l.src) && strings.IndexByte(" \t\r\n", l.src[l.pos]) >= 0 {
					l.pos++
				}
			}
		case '\r', '\n':
			return fmt.Errorf("a string in embedded Lua runs over the end of its line: %w", errNginxSyntax)
		case quote:
			l.pos++
			return nil
		default:
			l.pos++
		}
	}
	return fmt.Errorf("a string in embedded Lua is not closed: %w", errNginxSyntax)
}
