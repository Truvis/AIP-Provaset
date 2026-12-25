package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"vscan/internal/model"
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
// lines. The collector never runs "nginx -T", which would print the whole
// configuration, secrets included. Version and modules come from
// "nginx -V" on a live target. Offline, the version is taken from an
// installed nginx package when there is one, and the module list is
// unknown.
func (c *collector) collectNginx(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactNginx); err != nil {
		return err
	}
	fact := &model.NginxFact{}
	confFile := ""
	versionReason, modulesReason := "", ""

	if c.live {
		info, err := c.nginxBuildInfo(ctx)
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
			confFile = info.confPath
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
	if confFile != "" {
		candidates = append([]string{confFile}, candidates...)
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
	if found == "" {
		// Without a configuration there is no directive list to reason
		// about. The fact is unknown and not "no directives": nginx may
		// be installed under a prefix that is not searched.
		c.unknown(model.UnknownNginx, "no nginx configuration file found in the known locations")
		return nil
	}
	parser := &nginxParser{c: c, confDir: path.Dir(found)}
	if err := parser.parseFile(ctx, found, nil, 0); err != nil {
		c.unknown(model.UnknownNginx, why(err))
		return nil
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
	confPath      string
}

// nginxBuildInfo runs "nginx -V", which prints the version and the configure
// arguments to stderr and changes nothing.
func (c *collector) nginxBuildInfo(ctx context.Context) (*nginxBuild, error) {
	var lastErr error
	for _, bin := range nginxBinaries {
		res, err := c.run(ctx, bin, "-V")
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrCommandNotFound) {
				continue
			}
			return nil, err
		}
		out := string(res.Stderr) + "\n" + string(res.Stdout)
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("exit code %d: %s", res.ExitCode, firstLine(res.Stderr))
		}
		return parseNginxBuild(out), nil
	}
	return nil, lastErr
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
				b.confPath = value
			case name == "--prefix":
				prefix = value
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
	stack   []string // files being parsed, to stop include loops
}

// contextOf joins the enclosing block names: "main" at top level, else for
// example "http/server/location".
func contextOf(blocks []string) string {
	if len(blocks) == 0 {
		return "main"
	}
	return strings.Join(blocks, "/")
}

func (p *nginxParser) emit(name string, args, blocks []string) error {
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
	p.out = append(p.out, model.NginxDirective{Name: name, Args: redactNginxArgs(name, clean), Context: ctx})
	return nil
}

// parseFile parses one file. blocks is the context the file is included in.
// Braces must balance inside each file, as nginx requires.
func (p *nginxParser) parseFile(ctx context.Context, file string, blocks []string, depth int) error {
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
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return fmt.Errorf("%s: not a text file: %w", file, errNginxSyntax)
	}
	p.stack = append(p.stack, file)
	defer func() { p.stack = p.stack[:len(p.stack)-1] }()

	lex := &nginxLexer{src: string(data)}
	base := len(blocks)
	blocks = append([]string{}, blocks...)
	opaque := 0 // nesting depth inside an opaque block, 0 when outside
	var words []string
	for {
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
			if err := p.emit(name, args, blocks); err != nil {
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
			if err := p.emit(name, args, blocks); err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			switch {
			case strings.HasSuffix(name, "_by_lua_block"):
				// Embedded Lua source is not configuration syntax.
				if err := lex.skipBlock(); err != nil {
					return fmt.Errorf("%s: %w", file, err)
				}
			case nginxOpaqueBlocks[name]:
				opaque = 1
			default:
				if len(blocks) >= maxNginxNesting {
					return fmt.Errorf("%s: blocks nested deeper than %d: %w", file, maxNginxNesting, errNginxSyntax)
				}
				blocks = append(blocks, name)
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
func (p *nginxParser) include(ctx context.Context, pattern string, blocks []string, depth int) error {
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
// keeps the next character, and "${" inside a word does not open a block.
type nginxLexer struct {
	src string
	pos int
}

func (l *nginxLexer) next() (string, int, error) {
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
		case ch == '$' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '{':
			end := strings.IndexByte(l.src[l.pos:], '}')
			if end < 0 {
				return "", 0, fmt.Errorf("a variable reference is not closed: %w", errNginxSyntax)
			}
			b.WriteString(l.src[l.pos : l.pos+end+1])
			l.pos += end + 1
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

// skipBlock moves past the "}" that closes the block just opened, counting
// nested braces and ignoring braces inside quoted strings. It is used for
// embedded Lua, whose text is not recorded.
func (l *nginxLexer) skipBlock() error {
	depth := 1
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		switch ch {
		case '"', '\'':
			quote := ch
			l.pos++
			for l.pos < len(l.src) && l.src[l.pos] != quote {
				if l.src[l.pos] == '\\' {
					l.pos++
				}
				l.pos++
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				l.pos++
				return nil
			}
		}
		l.pos++
	}
	return fmt.Errorf("an embedded code block is not closed: %w", errNginxSyntax)
}
