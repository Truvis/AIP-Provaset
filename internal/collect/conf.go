package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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

func (a *confAnswer) add(key string, s model.Setting) { a.places[key] = append(a.places[key], s) }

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
		model.DirectivesRedis:   readRedis,
		model.DirectivesPostfix: readPostfix,
		model.DirectivesSquid:   readSquid,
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
	for _, p := range places {
		p.Context = printable(p.Context, 256)
		if p.Redacted || secret && (p.Value != "" || len(p.Args) > 0) {
			p.Value, p.Args, p.Redacted = "", nil, true
			out = append(out, p)
			continue
		}
		if len(p.Value) > maxSettingLen || len(p.Args) > maxSettingArgs {
			return nil, "its value is longer than this engine reads"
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

// redactUserInfo removes user name and password from every URL in s.
func redactUserInfo(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return userInfoRE.ReplaceAllString(s, "${1}")
}

// A value can hold a secret although its key names none: a connection string,
// the command line of a helper program, a table written into the setting. The
// expressions below find the secret, and the rest of the value stays.
var (
	// secretPairRE matches password=x in "addr=db,password=x" and token=x in
	// the query of a URL.
	secretPairRE = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:pass|passwd|password|passphrase|pwd|secret|token|apikey|api_key|api-key))=("[^"]*"|'[^']*'|[^\s,;&"']+)`)
	// placeholdersRE matches a value that is filled in later and is no secret:
	// "$1" and "%{QUERY_STRING}" in a rewrite rule, a group in its pattern.
	placeholdersRE = regexp.MustCompile(`^(?:[$%][0-9]|[$%]\{[^{}]*\}|\([^()]*\))+$`)
	// queryAuthRE matches the password that PHP puts into the address of a
	// Redis: "tcp://host:6379?auth=x" and "?auth[user]=u&auth[pass]=x".
	queryAuthRE = regexp.MustCompile(`(?i)([?&]auth(?:\[[^\]]*\])?=)[^&\s"']+`)
	// optionRE matches "--password x" and "-password x".
	optionRE = regexp.MustCompile(`(?i)(^|\s)(--?[a-z0-9_-]*(?:pass|passwd|password|passphrase|secret|token|apikey|api-key))(\s+)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`)
	// loginRE matches "login=user:password" of a cache_peer line in
	// squid.conf. A login without a colon is a word such as PASSTHRU.
	loginRE = regexp.MustCompile(`(?i)\b(login)=[^\s:]*:\S+`)
	// helperOptionRE matches "-w x", the bind password of the LDAP helpers
	// of Squid.
	helperOptionRE = regexp.MustCompile(`(^|\s)(-w)(\s*)([^\s]+)`)
	// tableRE matches the tables of Postfix that stand in the parameter
	// itself: "static:user:password" and "inline:{host=user:password}".
	tableRE = regexp.MustCompile(`(?s)\b(?:(static):\S+|(inline):\s*(?:\{.*\}|\S+))`)
)

// helperDirectives start a helper program with options.
var helperDirectives = map[string]bool{"auth_param": true, "external_acl_type": true}

// scrub removes credentials from inside a value and its parts.
func scrub(key string, p model.Setting) model.Setting {
	p.Value = scrubText(key, p.Value)
	args := append([]string(nil), p.Args...)
	for i, a := range args {
		args[i] = scrubText(key, a)
		// An option and its argument are two parts.
		if i > 0 && a != "" && scrubText(key, p.Args[i-1]+" "+a) != scrubText(key, p.Args[i-1])+" "+args[i] {
			args[i] = Redacted
		}
	}
	if p.Args != nil {
		p.Args = args
	}
	return p
}

// scrubPairs removes the value of every name=value that names a secret.
func scrubPairs(s string) string {
	return secretPairRE.ReplaceAllStringFunc(s, func(m string) string {
		name, value, _ := strings.Cut(m, "=")
		if placeholdersRE.MatchString(value) {
			return m
		}
		return name + "=" + Redacted
	})
}

func scrubText(key, s string) string {
	s = redactUserInfo(s)
	s = scrubPairs(s)
	s = queryAuthRE.ReplaceAllString(s, "${1}"+Redacted)
	s = optionRE.ReplaceAllString(s, "${1}${2}${3}"+Redacted)
	s = loginRE.ReplaceAllString(s, "${1}="+Redacted)
	name := strings.ToLower(key)
	if helperDirectives[name] {
		s = helperOptionRE.ReplaceAllString(s, "${1}${2}${3}"+Redacted)
	}
	if strings.Contains(name, "passw") || strings.Contains(name, "secret") {
		s = tableRE.ReplaceAllString(s, "${1}${2}:"+Redacted)
	}
	return s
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
	data, err := c.readFile(ctx, p, DefaultMaxFileBytes)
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
