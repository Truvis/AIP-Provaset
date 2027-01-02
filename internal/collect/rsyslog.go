package collect

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// rsyslog.conf, with both languages that it can have: the objects of RainerScript, such as
// module(load="imtcp"), and the older lines with a dollar sign. The rules are those of
// grammar/lexer.l and grammar/rainerscript.c of rsyslog 8.2112 to 8.2604.
//
// The reader takes the file apart into its words as rsyslog does, and does not ask whether each
// stands in its place. rsyslog stops at the first mistake and runs with what came before it, so a
// file with one can only say more here than what rsyslog has. A word that the lexer of rsyslog
// would refuse makes the whole configuration unknown.

const (
	maxRsyslogFiles = 200
	maxRsyslogDepth = 20
	// maxRsyslogLine is where rsyslog takes a line apart: its buffer has 10,240 bytes.
	maxRsyslogLine = 10_000
)

// rsObject is one object: module(...), input(...), action(...), template(...).
type rsObject struct {
	kind   string
	params map[string]rsParam
}

// rsParam is the value of a parameter. plain is false when it was made from a variable or from
// another file, or when the object has the name twice.
type rsParam struct {
	values []string
	plain  bool
}

// rsConf is what the files say.
type rsConf struct {
	objects []rsObject
	lines   []rsLine        // $Name value
	actions []string        // lines of the older form, behind their selector
	calls   map[string]bool // functions
	call    bool
}

// rsLine is an older line. value is its first word, and text all of it.
type rsLine struct{ name, value, text string }

func newLine(name, text string) rsLine {
	value, _, _ := strings.Cut(strings.ReplaceAll(text, "\t", " "), " ")
	return rsLine{strings.ToLower(name), value, text}
}

type rsParser struct {
	c     *collector
	ctx   context.Context
	conf  rsConf
	files int
	stack []string
}

func rsError(file, format string, args ...any) error {
	return fmt.Errorf("%s: %s: %w", file, fmt.Sprintf(format, args...), errConfSyntax)
}

// file reads one file with all that it includes.
func (p *rsParser) file(name string) error {
	if slices.Contains(p.stack, name) {
		return nil // rsyslog says "already included" and goes on
	}
	if p.files++; p.files > maxRsyslogFiles || len(p.stack) > maxRsyslogDepth {
		return rsError(name, "more files are included than this engine reads")
	}
	if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
		return rsError(name, "this engine does not read a configuration in YAML")
	}
	data, err := p.c.readCounted(p.ctx, name, DefaultMaxFileBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := p.c.notMountedHere(data); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	text, err := rsJoined(name, string(data))
	if err != nil {
		return err
	}
	p.stack = append(p.stack, name)
	defer func() { p.stack = p.stack[:len(p.stack)-1] }()
	return p.text(name, text)
}

// rsJoined puts lines together that end with a backslash. Blanks at the end of each line and at
// the beginning of the next one are left out.
func rsJoined(name, text string) (string, error) {
	if strings.IndexByte(text, 0) >= 0 {
		return "", rsError(name, "it is not a text file")
	}
	var out strings.Builder
	more := false
	for line := range strings.Lines(text) {
		if len(line) > maxRsyslogLine {
			return "", rsError(name, "a line is longer than rsyslog reads in one piece")
		}
		if more {
			line = strings.TrimLeft(line, rsBlank)
		}
		line = strings.TrimRight(line, rsBlank)
		if more = strings.HasSuffix(line, `\`); more {
			line = line[:len(line)-1]
		}
		out.WriteString(line)
		if !more {
			out.WriteByte('\n')
		}
	}
	return out.String(), nil
}

const rsBlank = " \t\n\v\f\r"

// include does what cnfDoInclude does: a directory stands for all names that begin with it.
func (p *rsParser) include(from, pattern string) error {
	if !strings.HasPrefix(pattern, "/") {
		return rsError(from, "it includes a file by a name that is relative to a directory that is not known")
	}
	if len(p.stack) > maxRsyslogDepth {
		return rsError(from, "more files are included than this engine reads")
	}
	if _, dir, err := p.c.exists(p.ctx, pattern); err == nil && dir {
		pattern += "*"
	}
	// glob(3) matches the rest of a name here: "/etc/rsyslog.d/" and "*".
	files, err := p.c.glob(p.ctx, pattern)
	if err != nil {
		return fmt.Errorf("%s: an included file: %w", from, err)
	}
	if len(files) == 0 {
		p.c.notThere(p.ctx, pattern)
	}
	p.c.look(p.ctx, files)
	p.c.prefetchSome(p.ctx, files)
	for _, f := range files {
		there, dir, err := p.c.exists(p.ctx, f)
		switch {
		case err != nil:
			return fmt.Errorf("%s: an included file: %w", from, err)
		case !there: // a link to nothing. rsyslog says so and leaves out the rest
			return rsError(from, "it includes %s, which leads to nothing", printable(f, 100))
		case dir:
			if err := p.include(from, f+"/"); err != nil {
				return err
			}
		default:
			if err := p.file(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// Words of the lexer. What begins at the start of a line stands in the first two.
var (
	rsPropFilter = regexp.MustCompile(`(?i)^:\$?[a-z\-]+[ ]*,[ ]*!?[a-z]+[ ]*,[ ]*"`)
	rsPriFilter  = regexp.MustCompile(`(?i)^[*a-z][*a-z]*[0-7]*[.,][,!=;.*a-z0-7]+`)
	rsWord       = regexp.MustCompile(`(?i)^[a-z0-9_][a-z0-9_\-+,;]*`)
	rsObjectName = regexp.MustCompile(`(?i)^(main_queue|timezone|parser|global|template|ruleset|property|constant|input|module|lookup_table|dyn_stats|percentile_stats|ratelimit|include|action)[ \t\n]*\(`)
	rsModAction  = regexp.MustCompile(`(?i)^:[a-z0-9]+:[^\n]*`)
	rsDirective  = regexp.MustCompile(`(?i)^\$[a-z]+[^\n]*`)
	rsParamName  = regexp.MustCompile(`(?i)^[a-z][a-z0-9_.]*`)
	rsCallName   = regexp.MustCompile(`(?i)^[a-z][a-z0-9\-_.]*`)
	rsExprWord   = regexp.MustCompile(`(?i)^[a-z][a-z0-9_]*`)
	rsBSDBlock   = regexp.MustCompile(`(?i)^(![^ \t]+|\+\*|\+[a-z0-9.:-]+)[ \t]*$`)
	rsExprVar    = regexp.MustCompile(`(?i)^\$[$!./]?[@a-z_]*[!@a-z0-9\-_.\[\]]*`)
)

// keywords that an expression follows.
var rsExprAfter = wordSet("if", "foreach", "set", "reset", "unset", "call_indirect")

// rsPlainWords are keywords with nothing behind them that matters.
var rsPlainWords = wordSet("stop", "else", "continue", "reload_lookup_table")

// text reads the words of one file.
func (p *rsParser) text(name, s string) error {
	line := true // at the beginning of a line, blanks aside
	for i := 0; i < len(s); {
		if p.ctx.Err() != nil {
			return p.ctx.Err()
		}
		rest := s[i:]
		toLineEnd := func() string {
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				return rest[:n]
			}
			return rest
		}
		first := line
		switch rest[0] {
		case '\n':
			line = true
			i++
			continue
		case ' ', '\t':
			i++
			continue
		}
		line = false
		if first {
			if m := rsPropFilter.FindString(rest); m != "" {
				n, ok := rsQuoteEnd(rest[len(m):])
				if !ok {
					return rsError(name, "a text in quotes has no end")
				}
				if strings.HasSuffix(rest[:len(m)+n], `\\"`) { // rsyslog takes this quotation mark for a part of the text
					return rsError(name, "where a text in quotes ends cannot be told")
				}
				i += len(m) + n
				continue
			}
		}
		if strings.HasPrefix(rest, "/*") {
			n := strings.Index(rest, "*/")
			if n < 0 {
				return rsError(name, "a comment has no end")
			}
			i += n + 2
			continue
		}
		if m := rsObjectName.FindString(rest); m != "" {
			kind := strings.ToLower(strings.TrimRight(m, "( \t\n"))
			o, n, err := p.object(name, kind, rest[len(m):])
			if err != nil {
				return err
			}
			i += len(m) + n
			if kind != "include" {
				p.conf.objects = append(p.conf.objects, o)
				continue
			}
			if err := p.includeObject(name, o); err != nil {
				return err
			}
			continue
		}
		word := rsWord.FindString(rest)
		if first {
			if m := rsPriFilter.FindString(rest); len(m) >= max(len(word), 1) {
				i += len(m)
				continue
			}
		}
		switch lower := strings.ToLower(word); {
		case word == "":
		case rsExprAfter[lower]:
			p.conf.call = p.conf.call || lower == "call_indirect"
			n, err := p.expression(name, rest[len(word):], lower)
			if err != nil {
				return err
			}
			i += len(word) + n
			continue
		case lower == "call":
			p.conf.call = true
			after := strings.TrimLeft(rest[len(word):], " \t\n")
			m := rsCallName.FindString(after)
			if m == "" {
				return rsError(name, "call names no ruleset")
			}
			i = len(s) - len(after) + len(m)
			continue
		case rsPlainWords[lower]:
			i += len(word)
			if lower == "reload_lookup_table" {
				n := strings.IndexByte(rest, ')')
				if n < 0 {
					return rsError(name, "a bracket has no end")
				}
				i += n + 1 - len(word)
			}
			continue
		default: // names of accounts that get the message
			p.conf.actions = append(p.conf.actions, word)
			i += len(word)
			continue
		}
		switch ch := rest[0]; {
		case ch == '#':
			i += len(toLineEnd())
		case ch == '&', ch == '{', ch == '}':
			i++
		case ch == '~' && len(toLineEnd()) == 1, ch == '*':
			p.conf.actions = append(p.conf.actions, rest[:1])
			i++
		case ch == '$':
			m := rsDirective.FindString(rest)
			if m == "" {
				return rsError(name, "a line begins with a word that rsyslog does not have")
			}
			if len(m) >= 14 && strings.EqualFold(m[:14], "$includeconfig") {
				n, err := p.includeLine(name, rest[14:])
				if err != nil {
					return err
				}
				i += 14 + n
				continue
			}
			word, value := m[1:], ""
			if n := strings.IndexAny(word, " \t"); n >= 0 {
				word, value = word[:n], strings.TrimSpace(word[n:])
			}
			p.conf.lines = append(p.conf.lines, newLine(word, value))
			i += len(m)
		case ch == ':':
			m := rsModAction.FindString(rest)
			if m == "" {
				return rsError(name, "a line begins with a word that rsyslog does not have")
			}
			p.conf.actions = append(p.conf.actions, m)
			i += len(m)
		case strings.IndexByte("/|.-@^?~>", ch) >= 0 && len(toLineEnd()) > 1:
			p.conf.actions = append(p.conf.actions, toLineEnd())
			i += len(toLineEnd())
		case rsBSDBlock.MatchString(toLineEnd()):
			i += len(toLineEnd()) // rsyslog says that it does not have them, and goes on
		default:
			return rsError(name, "a line has a character that rsyslog does not take there")
		}
	}
	return nil
}

// includeLine reads what stands behind $IncludeConfig. rsyslog skips blanks and the ends of lines.
func (p *rsParser) includeLine(name, rest string) (int, error) {
	word := strings.TrimLeft(rest, " \t\n")
	skipped := len(rest) - len(word)
	if n := strings.IndexAny(word, " \t\n"); n >= 0 {
		word = word[:n]
	}
	if word == "" {
		return len(rest), nil
	}
	return skipped + len(word), p.include(name, word)
}

func (p *rsParser) includeObject(name string, o rsObject) error {
	if off, err := o.disabled(); err != nil {
		return rsError(name, "%v", err)
	} else if off {
		return nil
	}
	file, isFile := o.params["file"]
	text, isText := o.params["text"]
	switch {
	case isFile && isText || !isFile && !isText:
		return nil // rsyslog leaves it out
	case isText && !text.plain, isFile && !file.plain:
		return rsError(name, "what it includes comes from a variable")
	case isText:
		if len(p.stack) > maxRsyslogDepth {
			return rsError(name, "more files are included than this engine reads")
		}
		if err := p.c.countText(p.ctx, len(text.one())); err != nil {
			return err
		}
		p.stack = append(p.stack, "text")
		defer func() { p.stack = p.stack[:len(p.stack)-1] }()
		return p.text(name, text.one()+"\n")
	}
	return p.include(name, file.one())
}

func (v rsParam) one() string {
	if len(v.values) == 0 {
		return ""
	}
	return v.values[0]
}

// disabled reports whether config.enabled takes the object out. Everything but "on" does.
func (o rsObject) disabled() (bool, error) {
	v, ok := o.params["config.enabled"]
	if !ok {
		return false, nil
	}
	if !v.plain || len(v.values) != 1 {
		return false, fmt.Errorf("whether %s(...) counts comes from a variable", o.kind)
	}
	return v.one() != "on", nil
}

// rsQuoteEnd finds the quotation mark at the end of a text, and returns what it is long with it.
func rsQuoteEnd(s string) (int, bool) { return rsEnd(s, '"') }

func rsEnd(s string, quote byte) (int, bool) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case quote:
			return i + 1, true
		}
	}
	return 0, false
}

// unescape takes the backslashes out of a text of RainerScript.
func rsUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			out.WriteByte('\n')
		case 't':
			out.WriteByte('\t')
		case 'r':
			out.WriteByte('\r')
		case '"', '\'', '\\', '$', '?', '`':
			out.WriteByte(s[i])
		default: // a number. No name that is asked for has one
			out.WriteString(`\`)
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

// object reads name="value" up to the closing bracket.
func (p *rsParser) object(file, kind, s string) (rsObject, int, error) {
	o := rsObject{kind: kind, params: map[string]rsParam{}}
	fail := func(why string) (rsObject, int, error) { return o, 0, rsError(file, "%s(...) %s", kind, why) }
	i := 0
	skip := func() bool {
		for i < len(s) {
			switch {
			case strings.IndexByte(" \t\n", s[i]) >= 0:
				i++
			case s[i] == '#':
				n := strings.IndexByte(s[i:], '\n')
				if n < 0 {
					return false
				}
				i += n
			case strings.HasPrefix(s[i:], "/*"):
				n := strings.Index(s[i:], "*/")
				if n < 0 {
					return false
				}
				i += n + 2
			default:
				return true
			}
		}
		return false
	}
	text := func() (value string, plain, ok bool) {
		quote := s[i]
		if quote != '"' && quote != '`' {
			return "", false, false
		}
		n, ok := rsEnd(s[i+1:], quote)
		if !ok {
			return "", false, false
		}
		value = rsUnescape(s[i+1 : i+n])
		i += n + 1
		return value, quote == '"', true
	}
	for {
		if !skip() {
			return fail("has no end")
		}
		if s[i] == ')' {
			return o, i + 1, nil
		}
		name := rsParamName.FindString(s[i:])
		if name == "" {
			return fail("has a word that rsyslog does not take there")
		}
		i += len(name)
		if !skip() || s[i] != '=' {
			return fail("has a name without a value")
		}
		if i++; !skip() {
			return fail("has no end")
		}
		v := rsParam{plain: true}
		if s[i] != '[' {
			value, plain, ok := text()
			if !ok {
				return fail("has a value without quotes, or with one alone")
			}
			v.values, v.plain = []string{value}, plain
		} else {
			for i++; ; {
				if !skip() {
					return fail("has no end")
				}
				value, plain, ok := text()
				if !ok || len(v.values) > maxSettingArgs {
					return fail("has a list that this engine cannot read")
				}
				v.values, v.plain = append(v.values, value), v.plain && plain
				if !skip() {
					return fail("has no end")
				}
				if s[i] == ']' {
					i++
					break
				}
				if s[i] != ',' {
					return fail("has a list that this engine cannot read")
				}
				i++
			}
		}
		name = strings.ToLower(name)
		if old, twice := o.params[name]; twice { // rsyslog takes one of the two
			v = rsParam{values: append(old.values, v.values...)}
		}
		o.params[name] = v
	}
}

// expression reads the words of a condition or of a value up to the word that ends it.
func (p *rsParser) expression(file, s, after string) (int, error) {
	end := map[string]string{"if": "then", "foreach": "do"}[after]
	for i := 0; i < len(s); {
		switch ch := s[i]; {
		case strings.IndexByte(" \t\n()=,*/%+&-[]<>!", ch) >= 0 && !strings.HasPrefix(s[i:], "/*"):
			i++
		case ch == ';':
			return i + 1, nil
		case strings.HasPrefix(s[i:], "/*"):
			n := strings.Index(s[i:], "*/")
			if n < 0 {
				return 0, rsError(file, "a comment has no end")
			}
			i += n + 2
		case ch == '"' || ch == '\'' || ch == '`':
			n, ok := rsEnd(s[i+1:], ch)
			if !ok {
				return 0, rsError(file, "a text in quotes has no end")
			}
			i += n + 1
		case ch == '$':
			i += max(1, len(rsExprVar.FindString(s[i:])))
		case ch >= '0' && ch <= '9':
			i++
		default:
			word := rsExprWord.FindString(s[i:])
			if word == "" {
				return 0, rsError(file, "a condition has a character that rsyslog does not take there")
			}
			i += len(word)
			word = strings.ToLower(word)
			if word == end {
				return i, nil
			}
			if strings.HasPrefix(strings.TrimLeft(s[i:], " \t\n"), "(") {
				p.conf.calls[word] = true
			}
		}
	}
	return 0, rsError(file, "a condition has no end")
}

// rsKnownModules are the modules of rsyslog that are no library of its own and no other program.
// A module that is not among them has a name that says nothing about what it is.
var rsKnownModules = wordSet("ffaup", "fmhash", "fmunflatten", "imbatchreport", "imczmq", "imdocker", "imhiredis", "imhttp", "imkmsg", "impcap", "improg", "imtuxedoulog", "mmcount", "mmdarwin",
	"mmgrok", "mmkubernetes", "mmrfc5424addhmac", "mmsequence", "mmtaghostname", "omamqp1", "omczmq", "omfile-hardened", "omhiredis", "omhttp", "omhttpfs", "omrabbitmq", "omtcl",
	"pmaixforwardedfrom", "pmcisconames", "pmdb2diag", "pmpanngfw", "pmsnare", "fmhttp", "fmpcre", "im3195", "imdiag", "imdtls", "imfile", "imgssapi", "imjournal", "imkafka", "imklog",
	"immark", "impstats", "imptcp", "imrelp", "imsolaris", "imtcp", "imudp", "imuxsock", "mmaitag", "mmanon", "mmaudit", "mmdblookup", "mmexternal", "mmfields", "mmjsonparse",
	"mmjsontransform", "mmleefparse", "mmnormalize", "mmpstrucdata", "mmrm1stspace", "mmsnareparse", "mmsnmptrapd", "mmutf8fix", "omazuredce", "omazureeventhubs", "omclickhouse", "omdtls",
	"omelasticsearch", "omgssapi", "omhdfs", "omjournal", "omkafka", "omlibdbi", "ommail", "ommongodb", "ommysql", "omotel", "ompgsql", "omprog", "omrelp", "omruleset", "omsendertrack",
	"omsnmp", "omstdout", "omtesting", "omudpspoof", "omuxsock", "pmciscoios", "pmlastmsg", "pmnormalize", "pmnull", "omfile", "omfwd", "omshell", "ompipe", "omdiscard", "omusrmsg",
	"pmrfc5424", "pmrfc3164")

// rsModule is the name of a module behind a path and in front of its ending.
func rsModule(s string) string {
	return strings.TrimPrefix(strings.TrimSuffix(path.Base(strings.TrimSpace(s)), ".so"), "builtin:")
}

// Inputs that take messages from a network, with the older lines that start them, those that
// give an address first, and the parameter with the ports.
var rsInputs = map[string]struct{ run, address string }{
	"imtcp": {"inputtcpserverrun", ""}, "imptcp": {"inputptcpserverrun", "inputptcpserverlistenip"}, "imudp": {"udpserverrun", "udpserveraddress"},
	"imrelp": {"inputrelpserverrun", ""}, "imgssapi": {"inputgssserverrun", ""}, "imdtls": {}, "imhttp": {},
}

// readRsyslog reads the configuration of one rsyslogd.
func (d *discovery) readRsyslog(sp *startPoint) (func(string) told, error) {
	if _, moved := sp.start.last("T"); moved {
		return nil, fmt.Errorf("it is started with a root directory of its own: %w", errConfSyntax)
	}
	p := &rsParser{c: d.c, ctx: d.ctx, conf: rsConf{calls: map[string]bool{}}}
	if err := p.file(sp.config[0]); err != nil {
		return nil, err
	}
	return p.conf.answers()
}

// No reason has a text of a file in it: it may be a password that stands in the wrong place.
const strangeModule = "it loads a module that this engine does not know"

// answers prepares what follows from the files.
func (c *rsConf) answers() (func(string) told, error) {
	var objects []rsObject
	for _, o := range c.objects {
		off, err := o.disabled()
		if err != nil {
			return nil, fmt.Errorf("%v: %w", err, errConfSyntax)
		}
		if !off {
			objects = append(objects, o)
		}
	}
	modules, strange := map[string]bool{}, false
	load := func(name string, plain bool) {
		if name = rsModule(name); name == "MySQL" {
			name = "ommysql"
		}
		if modules[name] = true; !plain || !rsKnownModules[name] {
			strange = true
		}
	}
	for _, l := range c.lines {
		if l.name == "modload" {
			load(l.value, true)
		}
	}
	for _, o := range objects {
		if o.kind == "module" {
			v := o.params["load"]
			load(v.one(), v.plain && len(v.values) == 1)
		}
	}
	// What a module listens on, as addresses. "" stands for all.
	listens := map[string][]string{}
	for module, old := range rsInputs {
		if !modules[module] {
			continue
		}
		address := ""
		for _, l := range c.lines {
			switch {
			case l.name == "resetconfigvariables":
				address = ""
			case old.address != "" && l.name == old.address:
				address = l.value
			case old.run != "" && l.name == old.run:
				listens[module] = append(listens[module], address)
			}
		}
		for _, o := range objects {
			switch t := o.params["type"]; {
			case o.kind == "input" && (t.one() == module || !t.plain):
				if _, unix := o.params["path"]; unix && module == "imptcp" {
					if _, port := o.params["port"]; !port {
						continue // a socket in the file system
					}
				}
				a := o.params["address"]
				if at := a.one(); a.plain && len(a.values) == 1 {
					listens[module] = append(listens[module], at)
				} else {
					listens[module] = append(listens[module], "")
				}
			case o.kind == "module" && module == "imhttp" && rsModule(o.params["load"].one()) == module:
				listens[module] = append(listens[module], "")
			}
		}
	}
	at := func(names ...string) told {
		if strange {
			return unread(strangeModule)
		}
		var all []string
		for _, n := range names {
			all = append(all, listens[n]...)
		}
		return told{value: reach(all)}
	}
	// param reports whether an object sets one of the parameters to a value that test takes. What
	// comes from a variable counts.
	param := func(test func(string) bool, names ...string) bool {
		return slices.ContainsFunc(objects, func(o rsObject) bool {
			return slices.ContainsFunc(names, func(n string) bool {
				v, ok := o.params[n]
				return ok && (!v.plain || slices.ContainsFunc(v.values, test))
			})
		})
	}
	line := func(test func(string) bool, names ...string) bool {
		return slices.ContainsFunc(c.lines, func(l rsLine) bool { return slices.Contains(names, l.name) && test(l.value) })
	}
	inTemplate := func(test func(string) bool) bool {
		return slices.ContainsFunc(c.lines, func(l rsLine) bool { return l.name == "template" && test(l.text) })
	}
	is := func(words ...string) func(string) bool {
		return func(s string) bool {
			return slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(s, w) })
		}
	}
	notOff := func(s string) bool { return !strings.EqualFold(s, "off") && !strings.EqualFold(s, "no") }
	return func(key string) told {
		if module, ok := strings.CutPrefix(key, "module."); ok {
			if !modules[module] && strange {
				return unread(strangeModule)
			}
			return usedIf(modules[module])
		}
		switch key {
		case "listens":
			return at(sortedKeys(rsInputs)...)
		case "listens.tcp":
			return at("imtcp", "imptcp")
		case "listens.imptcp":
			return at("imptcp")
		case "listens.imdtls":
			return at("imdtls")
		case "log-socket":
			more := line(func(string) bool { return true }, "addunixlistensocket") || slices.ContainsFunc(objects, func(o rsObject) bool {
				return o.kind == "input" && (o.params["type"].one() == "imuxsock" || !o.params["type"].plain)
			})
			own := true
			for _, o := range objects {
				if v, ok := o.params["syssock.use"]; ok && o.kind == "module" && v.plain && len(v.values) == 1 && v.one() == "off" {
					own = false
				}
			}
			if line(is("on", "yes"), "omitlocallogging") && !line(func(s string) bool { return !is("on", "yes")(s) }, "omitlocallogging") {
				own = false
			}
			return usedIf(modules["imuxsock"] && (own || more))
		case "log-socket.pid":
			return usedIf(param(notOff, "syssock.usepidfromsystem") || line(notOff, "systemlogusepidfromsystem", "inputunixlistensocketusepidfromsystem") ||
				c.input(objects, "imuxsock", "usepidfromsystem", notOff))
		case "log-socket.annotate":
			return usedIf(param(notOff, "syssock.annotate") || line(notOff, "systemlogsocketannotate", "inputunixlistensocketannotate") || c.input(objects, "imuxsock", "annotate", notOff))
		case "tls.gtls":
			return usedIf(slices.ContainsFunc(objects, func(o rsObject) bool {
				return slices.ContainsFunc(sortedKeys(o.params), func(n string) bool {
					v := o.params[n]
					return strings.Contains(n, "driver") && (!v.plain || slices.ContainsFunc(v.values, is("gtls")))
				})
			}) || slices.ContainsFunc(c.lines, func(l rsLine) bool { return strings.Contains(l.name, "driver") && is("gtls")(l.value) }))
		case "tls.name-check":
			return usedIf(c.nameCheck(objects))
		case "tls.expired-certificates":
			return usedIf(param(notOff, "streamdriver.permitexpiredcerts", "streamdriverpermitexpiredcerts"))
		case "file-names-from-messages":
			return usedIf(param(func(string) bool { return true }, "dynafile") || slices.ContainsFunc(c.actions, func(a string) bool {
				return strings.HasPrefix(strings.TrimLeft(strings.TrimPrefix(strings.ToLower(a), ":omfile:"), "-"), "?")
			}))
		case "messages-to-users":
			return usedIf(slices.ContainsFunc(objects, func(o rsObject) bool {
				t := o.params["type"]
				return o.kind == "action" && (!t.plain || rsModule(t.one()) == "omusrmsg")
			}) || slices.ContainsFunc(c.actions, func(a string) bool {
				return a == "*" || strings.HasPrefix(strings.ToLower(a), ":omusrmsg:") || rsWord.FindString(a) == a
			}))
		case "template-escapes":
			escapes := regexp.MustCompile(`(?i),\s*(sql|stdsql|json|jsonf)\b`)
			named := func(s string) bool {
				return strings.Contains(s, "StdDBFmt") || strings.Contains(s, "StdPgSQLFmt") || strings.Contains(s, "StdClickHouseFmt")
			}
			return usedIf(param(notOff, "option.sql", "option.stdsql", "option.json", "option.jsonf") || param(named, "template") ||
				inTemplate(escapes.MatchString) || slices.ContainsFunc(c.actions, named) ||
				slices.ContainsFunc([]string{"ommysql", "ompgsql", "omlibdbi", "omclickhouse"}, func(m string) bool { return modules[m] }))
		case "function.replace":
			return usedIf(c.calls["replace"] || c.calls["wrap"])
		case "call":
			return usedIf(c.call)
		case "weekday-names":
			weekday := func(s string) bool { return strings.Contains(strings.ToLower(s), "wday") }
			return usedIf(param(weekday, "string", "dateformat") || inTemplate(weekday))
		case "repeated-messages":
			return usedIf(line(notOff, "repeatedmsgreduction") || slices.ContainsFunc(objects, func(o rsObject) bool {
				return slices.ContainsFunc(sortedKeys(o.params), func(n string) bool {
					v := o.params[n]
					return strings.HasSuffix(n, "repeatedmsgreduction") && (!v.plain || slices.ContainsFunc(v.values, notOff))
				})
			}))
		}
		return unread("this engine has no reader for it")
	}, nil
}

// nameCheck reports whether the name in a certificate decides who may connect. That is so when a
// connection with TLS says so, and also when it says nothing (SetAuthMode in nsd_gtls.c).
func (c *rsConf) nameCheck(objects []rsObject) bool {
	named := func(s string) bool { return strings.EqualFold(s, "x509/name") || strings.EqualFold(s, "name") }
	tls := func(s string) bool { return strings.Trim(s, "0 ") != "" }
	// The mode of each connection, and whether it says how it checks. An input has what its module says.
	silent, moduleSays := false, false
	for _, o := range objects {
		mode, says := false, false
		for name, v := range o.params {
			switch {
			case strings.HasSuffix(name, "authmode"):
				if says = true; !v.plain || slices.ContainsFunc(v.values, named) {
					return true
				}
			case strings.HasSuffix(name, "driver.mode"), strings.HasSuffix(name, "drivermode"):
				mode = mode || !v.plain || slices.ContainsFunc(v.values, tls)
			}
		}
		moduleSays = moduleSays || o.kind == "module" && says && rsModule(o.params["load"].one()) == "imtcp"
		silent = silent || mode && !says && o.kind != "input"
	}
	for _, o := range objects {
		if _, says := o.params["streamdriver.authmode"]; o.kind == "input" && !says && !moduleSays {
			if v, ok := o.params["streamdriver.mode"]; ok && (!v.plain || slices.ContainsFunc(v.values, tls)) {
				silent = true
			}
		}
	}
	modes, checks := 0, 0
	for _, l := range c.lines {
		switch {
		case strings.HasSuffix(l.name, "authmode"):
			if checks++; named(l.value) {
				return true
			}
		case strings.HasSuffix(l.name, "drivermode") && tls(l.value):
			modes++
		}
	}
	return silent || modes > checks
}

// input reports whether an input of one module has a parameter with a value that test takes.
func (c *rsConf) input(objects []rsObject, module, name string, test func(string) bool) bool {
	return slices.ContainsFunc(objects, func(o rsObject) bool {
		v, ok := o.params[name]
		return ok && o.kind == "input" && (o.params["type"].one() == module || !o.params["type"].plain) && (!v.plain || slices.ContainsFunc(v.values, test))
	})
}

// rsyslogSeen is what a running rsyslogd shows. A module is a library with its name, and only
// modules take messages from a network. Sockets for UDP with a high number are those that it
// sends from.
func rsyslogSeen(key string, v *processView) string {
	if module, ok := strings.CutPrefix(key, "module."); ok && v.has(module+".so") {
		return applies.Used
	}
	if key == "tls.gtls" && v.has("lmnsd_gtls.so") {
		return applies.Used
	}
	if key == "listens" || key == "listens.tcp" && !v.has("imrelp.so", "imgssapi.so", "imhttp.so") {
		if slices.ContainsFunc(v.listeners, func(l model.Listener) bool {
			return !ofThisMachine(l.Address) && (l.Proto == "tcp" || key == "listens" && l.Port < 32768)
		}) {
			return applies.Network
		}
	}
	return ""
}
