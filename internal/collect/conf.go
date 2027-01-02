package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"provaset/internal/model"
)

// This file serves the facts that return named settings of a configuration
// file: ini, directives, xmlconf, jsonconf and yamlconf. The readers behind it
// follow the rules of one program each.

// Limits on what one request returns. A setting past a limit is unknown.
const (
	maxSettingPlaces = 2000
	maxSettingLen    = 16 << 10
	maxSettingArgs   = 1000
	// maxSettingBytes bounds all places of one setting together.
	maxSettingBytes = 1 << 20
	// maxContextLen is what is kept of the place where a setting stands.
	maxContextLen = 256
)

// errConfSyntax marks a file that the program itself would refuse, or that the
// reader cannot follow with certainty.
var errConfSyntax = errors.New("the configuration cannot be parsed")

// confReader reads one file, with everything it includes, for the given keys.
// An error makes the whole fact unknown.
type confReader func(ctx context.Context, c *collector, path string, keys []string) (*confAnswer, error)

// confAnswer is what a reader found out about the keys it was asked for. A key
// that is in neither map is not set.
type confAnswer struct {
	places  map[string][]model.Setting
	unknown map[string]string // key -> why its value cannot be known
}

func newConfAnswer() *confAnswer {
	return &confAnswer{places: map[string][]model.Setting{}, unknown: map[string]string{}}
}

func (a *confAnswer) add(key string, s model.Setting) { a.places[key] = addPlace(a.places[key], s) }

// addPlace adds a place to a list. It keeps one more than a request may
// return, which is enough for cleanPlaces to see that there are too many.
func addPlace(list []model.Setting, s model.Setting) []model.Setting {
	if len(list) > maxSettingPlaces {
		return list
	}
	return append(list, s)
}

// setUnknown keeps the first reason.
func (a *confAnswer) setUnknown(key, reason string) {
	if _, ok := a.unknown[key]; !ok {
		a.unknown[key] = reason
	}
}

// confReaders is the closed table behind model.FormatsOf.
var confReaders = map[string]map[string]confReader{
	model.FactIni: {
		model.IniSamba:   readSamba,
		model.IniGrafana: readGrafana,
		model.IniAirflow: readAirflow,
	},
	model.FactDirectives: {
		model.DirectivesRedis:    readRedis,
		model.DirectivesPostfix:  readPostfix,
		model.DirectivesSquid:    readSquid,
		model.DirectivesMiniserv: readMiniserv,
	},
	model.FactXMLConf: {
		model.XMLTomcatServer: readTomcatXML,
		model.XMLTomcatWeb:    readTomcatXML,
		model.XMLImageMagick:  readMagickPolicy,
		model.XMLActiveMQ:     readActiveMQ,
	},
	model.FactJSONConf: {model.JSONDocker: readDocker},
	model.FactYAMLConf: {model.YAMLMongod: readMongod},
}

// confMayBeAbsent lists the formats of files that a normal installation does
// not have. For every other file "not there" means that the program reads
// another one, or none, and nothing is known about its settings.
var confMayBeAbsent = map[string]bool{model.JSONDocker: true}

// collectConf fills the entry of one file.
func (c *collector) collectConf(ctx context.Context, r model.FactRequest) error {
	if err := validateServed(r); err != nil {
		return err
	}
	read, ok := confReaders[r.Fact][r.Format]
	if !ok {
		return fmt.Errorf("invalid fact request: fact %q has no reader for the format %q", r.Fact, r.Format)
	}
	keys := r.Keys.List()
	result, err := func() (*confAnswer, error) {
		if _, err := c.resolveRequested(ctx, r.Path); err != nil {
			if isNotExist(err) && !confMayBeAbsent[r.Format] {
				return nil, fmt.Errorf("%s does not exist, so the program is not set up or reads another file: %w", r.Path, errConfSyntax)
			}
			if !isNotExist(err) {
				return nil, err
			}
		}
		return read(ctx, c, r.Path, keys)
	}()
	if err != nil {
		c.unknown(model.UnknownConf(r.Fact, r.Path), confReason(err))
		return nil
	}
	if servers := confServers[r.Format]; servers != nil {
		if why := c.otherServer(ctx, servers, r.Path, nil); why != "" {
			c.unknown(model.UnknownConf(r.Fact, r.Path), why)
			return nil
		}
	}
	settings := model.Settings{}
	for _, key := range keys {
		places, reason := cleanPlaces(key, result.places[key])
		if why, unknown := result.unknown[key]; unknown {
			reason = why
		}
		if reason != "" {
			c.unknown(model.UnknownConfKey(r.Fact, r.Path, key), reason)
			continue
		}
		settings[key] = places
	}
	byPath := c.facts.ConfByFact(r.Fact)
	if byPath == nil {
		byPath = map[string]model.Settings{}
		switch r.Fact {
		case model.FactIni:
			c.facts.Ini = byPath
		case model.FactDirectives:
			c.facts.Directives = byPath
		case model.FactXMLConf:
			c.facts.XMLConf = byPath
		case model.FactJSONConf:
			c.facts.JSONConf = byPath
		case model.FactYAMLConf:
			c.facts.YAMLConf = byPath
		}
	}
	byPath[r.Path] = settings
	return nil
}

// confReason renders an error of a reader. Its own text says more than the
// class of the error.
func confReason(err error) string {
	if errors.Is(err, errConfSyntax) {
		return strings.TrimSuffix(strings.TrimSuffix(err.Error(), errConfSyntax.Error()), ": ")
	}
	return why(err)
}

// cleanPlaces applies the rules for what may leave the collector: no value of
// a setting that names a secret, no user information of a URL, no value that
// is not text. A reason means that the setting is unknown.
func cleanPlaces(key string, places []model.Setting) ([]model.Setting, string) {
	if len(places) > maxSettingPlaces {
		return nil, fmt.Sprintf("it is set in more than %d places", maxSettingPlaces)
	}
	out := make([]model.Setting, 0, len(places))
	secret := model.SecretSetting(key)
	total := 0
	for _, p := range places {
		p.Context = printable(p.Context, maxContextLen)
		if p.Redacted || secret && (p.Value != "" || len(p.Args) > 0) {
			p.Value, p.Args, p.Redacted = "", nil, true
			out = append(out, p)
			continue
		}
		if len(p.Value) > maxSettingLen || len(p.Args) > maxSettingArgs {
			return nil, "its value is longer than this engine reads"
		}
		if total += len(p.Value); total > maxSettingBytes {
			return nil, "its values are longer than this engine reads"
		}
		if !utf8.ValidString(p.Value) || strings.ContainsRune(p.Value, 0) {
			return nil, "its value is not text"
		}
		out = append(out, scrub(key, p))
	}
	return out, ""
}

// userInfoRE matches the user information of a URL. The first form ends where
// RFC 3986 ends it. The second also takes a password that holds "/", which
// some programs accept.
var userInfoRE = regexp.MustCompile(`(://)(?:[^/?#\s"'@]*@|[^/:@\s"']*:[^@\s"']*@)+`)

// redactUserInfo removes user name and password from every URL in s. Where a part of them is
// filled in later, as in "http://$1:$2@host/", the mark stays in their place: a condition can ask
// how many captures a rule uses, and without the mark the rule would look harmless.
func redactUserInfo(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return userInfoRE.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "$%") || strings.Contains(m, Redacted) {
			return "://" + Redacted + "@"
		}
		return "://"
	})
}

// A value can hold a secret although its key names none: a connection string,
// the command line of a helper program, a table written into the setting. The
// expressions below find the secret, and the rest of the value stays. They are
// in this order: what a form of text says, whatever the program, and then what
// only one program means by it.
var (
	// secretPairRE matches password=x in "addr=db,password=x" and token=x in
	// the query of a URL.
	secretPairRE = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:pass|passwd|password|passphrase|pwd|secret|token|credentials?|(?:api|access|account|client|encryption|private|shared|signing)[._-]?key))=("[^"]*"|'[^']*'|[^\s,;&"']+)`)
	// secretMemberRE matches "token": "x" in JSON and in the dictionaries of
	// Python. Whether the name is one of a secret is asked afterwards.
	secretMemberRE = regexp.MustCompile(`(?:"([^"\\]{1,100})"|'([^'\\]{1,100})')(\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,}\]"']+)`)
	// placeholdersRE matches a value that is filled in later and is no secret:
	// "$1" and "%{QUERY_STRING}" in a rewrite rule, a group in its pattern.
	placeholdersRE = regexp.MustCompile(`^(?:[$%][0-9]|[$%]\{[^{}]*\}|\([^()]*\))+$`)
	// queryAuthRE matches the password that PHP puts into the address of a
	// Redis: "tcp://host:6379?auth=x" and "?auth[user]=u&auth[pass]=x", and what others
	// call a key there.
	queryAuthRE = regexp.MustCompile(`(?i)([?&](?:auth(?:\[[^\]]*\])?|key|sig|signature|hmac)=)[^&\s"']+`)
	// optionRE matches "--password x" and "-password x".
	optionRE = regexp.MustCompile(`(?i)(^|\s)(--?[a-z0-9_-]*(?:pass|passwd|password|passphrase|secret|token|apikey|api-key))(\s+)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`)
	// dsnRE matches the address of a database without "://", as the Go
	// programs write it: "user:password@tcp(host:3306)/name".
	dsnRE = regexp.MustCompile(`[^\s:/@"'(),;=]+:[^\s"']*@([a-zA-Z0-9]*\()`)
	// userAtRE matches "user:password@host".
	userAtRE = regexp.MustCompile(`(^|[\s"'=,;(])[^\s:/@"'=,;()]+:[^\s@"'/]+@([A-Za-z0-9\[])`)
	// schemeRE matches the content of an Authorization header, whatever the
	// name of the header is.
	schemeRE = regexp.MustCompile(`(?i)\b(bearer|basic|digest|negotiate|apikey)(\s+)([A-Za-z0-9+/=._~-]{4,})`)
	// loginRE matches "login=user:password" of a cache_peer line in
	// squid.conf. A login without a colon is a word such as PASSTHRU.
	loginRE = regexp.MustCompile(`(?i)\b(login)=[^\s:]*:\S+`)
	// helperOptionRE matches "-w x", the bind password of the LDAP helpers
	// of Squid.
	helperOptionRE = regexp.MustCompile(`(^|\s)(-w)(\s*)([^\s]+)`)
	// staticRE and inlineRE match the tables of Postfix that stand in the
	// parameter itself: "static:user:password" and "inline:{host=user:pw}".
	// "static:" is also used for plain answers such as "static:reject".
	staticRE = regexp.MustCompile(`\b(static):\S+`)
	inlineRE = regexp.MustCompile(`(?s)\b(inline):\s*(?:\{.*\}|\S+)`)
)

// squidHelper reports whether a directive of Squid starts a helper program
// with options.
func squidHelper(name string) bool {
	return name == "auth_param" || name == "external_acl_type" || strings.HasSuffix(name, "_program")
}

// commandRE matches the names of settings whose value is a command line: "add
// user script" and "preexec" of Samba, url_rewrite_program of Squid,
// mailbox_command of Postfix, sendmail_path of PHP.
var commandRE = regexp.MustCompile(`(?i)(script|command|program|exec|exec(?:start|stop|reload)[a-z]*|action|sendmail_path)$`)

// isCommand reports whether the value of a setting is a command line. The
// commands of Redis are none.
func isCommand(key string) bool {
	return commandRE.MatchString(key) && !strings.EqualFold(key, "rename-command")
}

// scrub removes credentials from inside a value and its parts.
func scrub(key string, p model.Setting) model.Setting {
	before := p.Value
	p.Value = scrubText(key, p.Value)
	if p.Args == nil {
		return p
	}
	if isCommand(key) {
		// The words of a command only make sense one after the other.
		if p.Value != before {
			p.Args = append([]string{}, strings.Fields(p.Value)...)
		}
		return p
	}
	args := append([]string(nil), p.Args...)
	for i, a := range args {
		args[i] = scrubText(key, a)
		// An option and its argument are two parts.
		if i > 0 && a != "" && scrubText(key, p.Args[i-1]+" "+a) != scrubText(key, p.Args[i-1])+" "+args[i] {
			args[i] = Redacted
		}
	}
	p.Args = args
	return p
}

// secretEndings are the ends of the names that secretPairRE knows.
var secretEndings = []string{"pass", "passwd", "password", "passphrase", "pwd", "secret", "token", "credential", "credentials", "key"}

// mayHoldPair reports whether secretPairRE can match: the end of such a name
// stands in front of a "=". The expression is slow, and the values of one
// setting can have megabytes.
func mayHoldPair(s string) bool {
	for from := 0; ; {
		i := strings.IndexByte(s[from:], '=')
		if i < 0 {
			return false
		}
		i += from
		from = i + 1
		// Longer than the longest ending. Letters outside ASCII can count as
		// "s" or "k", so the expression decides about them.
		before := s[max(0, i-16):i]
		if strings.IndexFunc(before, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 ||
			slices.ContainsFunc(secretEndings, func(end string) bool {
				return len(before) >= len(end) && strings.EqualFold(before[len(before)-len(end):], end)
			}) {
			return true
		}
	}
}

// scrubPairs removes the value of every name=value that names a secret.
func scrubPairs(s string) string {
	if !mayHoldPair(s) {
		return s
	}
	return secretPairRE.ReplaceAllStringFunc(s, func(m string) string {
		name, value, _ := strings.Cut(m, "=")
		if placeholdersRE.MatchString(value) {
			return m
		}
		return name + "=" + Redacted
	})
}

func scrubMembers(s string) string {
	return secretMemberRE.ReplaceAllStringFunc(s, func(m string) string {
		g := secretMemberRE.FindStringSubmatch(m)
		if !namesSecret(g[1] + g[2]) {
			return m
		}
		return m[:len(m)-len(g[4])] + `"` + Redacted + `"`
	})
}

func scrubText(key, s string) string {
	name := strings.ToLower(key)
	s = redactUserInfo(s)
	s = scrubPairs(s)
	s = scrubMembers(s)
	s = queryAuthRE.ReplaceAllString(s, "${1}"+Redacted)
	s = optionRE.ReplaceAllString(s, "${1}${2}${3}"+Redacted)
	s = dsnRE.ReplaceAllString(s, Redacted+"@${1}")
	s = userAtRE.ReplaceAllString(s, "${1}"+Redacted+"@${2}")
	if name != "auth_param" { // "auth_param basic program /x" names a scheme and no credential
		s = schemeRE.ReplaceAllString(s, "${1}${2}"+Redacted)
	}
	s = loginRE.ReplaceAllString(s, "${1}="+Redacted)
	if squidHelper(name) {
		s = helperOptionRE.ReplaceAllString(s, "${1}${2}${3}"+Redacted)
	}
	s = inlineRE.ReplaceAllString(s, "${1}:"+Redacted)
	if strings.Contains(name, "passw") || strings.Contains(name, "secret") {
		s = staticRE.ReplaceAllString(s, "${1}:"+Redacted)
	}
	if isCommand(name) {
		s = scrubCommand(s)
	}
	return s
}

var (
	wordRE = regexp.MustCompile(`\S+`)
	// attachedRE matches an option with its argument in one word, "-pSECRET"
	// and "-apSECRET" of ssmtp.
	attachedRE = regexp.MustCompile(`^(-(?:a[up]|[apuwPUW]))\S{2,}$`)
)

// scrubCommand removes what may be a credential from a command line of a
// program nobody knows. "-p x" can be a port, a directory or a password, so
// the argument of an option with one letter goes, unless it is a path or a
// variable. The program, its other words and the names of all options stay.
func scrubCommand(s string) string {
	n, before := 0, ""
	return wordRE.ReplaceAllStringFunc(s, func(word string) string {
		n++
		prev := before
		before = word
		plain := strings.Trim(word, `"'`)
		switch {
		case n == 1 || plain == Redacted || plain == "":
			return word
		case plain[0] == '-':
			if m := attachedRE.FindStringSubmatch(plain); m != nil {
				return m[1] + Redacted
			}
			return word
		case strings.IndexByte("/%$", plain[0]) >= 0:
			return word
		case len(prev) == 2 && prev[0] == '-' && prev[1] != '-':
			return Redacted
		case strings.HasPrefix(prev, "--") && strings.Contains(plain, ":"):
			return Redacted
		}
		return word
	})
}

// switchWords are words that some programs read as on or off.
var switchWords = map[string]bool{
	"1": true, "0": true, "on": true, "off": true, "yes": true, "no": true, "true": true, "false": true,
	"t": true, "f": true, "y": true, "n": true, "enable": true, "disable": true, "enabled": true, "disabled": true,
}

// oddSwitch reports whether a value looks like a switch and is not one of the
// words that the program accepts. What the program then does with it is not
// what an expression would conclude from the word.
func oddSwitch(value string, accepts func(string) bool) bool {
	return switchWords[strings.ToLower(value)] && !accepts(value)
}

func wordSet(words ...string) map[string]bool {
	out := make(map[string]bool, len(words))
	for _, w := range words {
		out[w] = true
	}
	return out
}

// readText reads a configuration file and checks that it is text.
func (c *collector) readText(ctx context.Context, p string) (string, error) {
	data, err := c.readCounted(ctx, p, DefaultMaxFileBytes)
	if err == nil {
		err = c.notMountedHere(data)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", p, err)
	}
	text := string(data)
	if strings.ContainsRune(text, 0) || !utf8.ValidString(text) {
		return "", fmt.Errorf("%s is not a text file: %w", p, errConfSyntax)
	}
	return text, nil
}

// otherFile is the error for a program that is started with another
// configuration file than the one that was asked for.
func otherFile(l launch, file string) error {
	return fmt.Errorf("%s reads the configuration file %s: %w", l.from, printable(file, 120), errConfSyntax)
}

// sameFile reports whether two paths name the same file on the target.
func (c *collector) sameFile(ctx context.Context, a, b string) bool {
	if cleanAbs(a) == cleanAbs(b) {
		return true
	}
	ra, err1 := resolveVia(ctx, c.t, cleanAbs(a))
	rb, err2 := resolveVia(ctx, c.t, cleanAbs(b))
	return err1 == nil && err2 == nil && ra == rb
}
