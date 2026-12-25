package probe

import (
	"fmt"
	"net/textproto"
	"regexp"
	"regexp/syntax"
	"strings"

	"provaset/internal/model"
)

var (
	probeIDRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	headerRe  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9.+:~^_-]{1,128}$`)
)

// deniedHeaders may not be matched. A cookie can hold a session identifier,
// and a matched value is copied into the report as evidence.
var deniedHeaders = map[string]bool{
	"Set-Cookie":  true,
	"Set-Cookie2": true,
}

// Lint applies the safe-check rules to a detection's probes. Every violation
// is an error with code model.IssueProbeUnsafe, apart from a repeated probe
// id, which has code model.IssueDuplicateID. Paths are JSON Pointers into
// the detection.
//
// Rules from SPEC section 6:
//
//   - at most 3 probes per detection;
//   - method GET, HEAD or OPTIONS, upper case;
//   - no request body and no request headers. The probe type has no field
//     for either, so strict decoding and the schema reject them before Lint
//     sees the detection;
//   - path starts with "/", is at most 200 characters, uses only URL path
//     and query characters, and has no "..", no percent-encoded dot, slash
//     or backslash and no query longer than 100 characters;
//   - protocol "http" and result "potential".
//
// Rules added by the engine:
//
//   - a percent sign must start a valid escape, and the escape may not
//     encode a percent sign (double encoding) or a control character;
//   - at most one "?";
//   - the header name is a plain token and is not a cookie header;
//   - the regex is at most 500 characters, compiles as RE2 into at most
//     MaxRegexProg instructions, is anchored at the start of the header
//     value and does not match the empty string;
//   - version_group names a capture group that exists, and is set when an
//     affected range is given;
//   - the affected range names a known comparison scheme and its bounds are
//     well-formed versions.
//
// The rule "redirects are not followed across hosts" is not a property of
// the content. Run enforces it.
func Lint(det *model.Detection) []Issue {
	if det == nil || len(det.Probes) == 0 {
		return nil
	}
	var issues []Issue
	if n := len(det.Probes); n > MaxProbesPerDetection {
		issues = append(issues, unsafe("/probes",
			"%d probes: at most %d requests per detection are allowed", n, MaxProbesPerDetection))
	}
	seen := map[string]int{}
	for i := range det.Probes {
		p := &det.Probes[i]
		base := fmt.Sprintf("/probes/%d", i)
		issues = append(issues, lintProbe(base, p)...)
		if p.ID == "" {
			continue
		}
		if first, dup := seen[p.ID]; dup {
			issues = append(issues, Issue{
				Severity: model.SeverityError,
				Code:     model.IssueDuplicateID,
				Path:     base + "/id",
				Message:  fmt.Sprintf("probe id %q is already used by probe %d", p.ID, first),
			})
		} else {
			seen[p.ID] = i
		}
	}
	return issues
}

func unsafe(path, format string, args ...any) Issue {
	return Issue{
		Severity: model.SeverityError,
		Code:     model.IssueProbeUnsafe,
		Path:     path,
		Message:  fmt.Sprintf(format, args...),
	}
}

func safeMethod(m string) bool {
	return m == "GET" || m == "HEAD" || m == "OPTIONS"
}

func knownScheme(s string) bool {
	switch s {
	case model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric:
		return true
	}
	return false
}

func lintProbe(base string, p *model.Probe) []Issue {
	var issues []Issue
	add := func(sub, format string, args ...any) {
		issues = append(issues, unsafe(base+sub, format, args...))
	}

	if !probeIDRe.MatchString(p.ID) {
		add("/id", "probe id %q must match %s", p.ID, probeIDRe)
	}
	if p.Protocol != "http" {
		add("/protocol", "protocol %q is not supported: only \"http\" fingerprints exist", p.Protocol)
	}
	if p.Result != model.VerdictPotential {
		add("/result", "result %q is not allowed: a probe can only yield \"potential\"", p.Result)
	}
	if !safeMethod(p.Request.Method) {
		add("/request/method", "method %q is not allowed: only GET, HEAD and OPTIONS are", p.Request.Method)
	}
	for _, msg := range lintPath(p.Request.Path) {
		add("/request/path", "%s", msg)
	}

	switch {
	case !headerRe.MatchString(p.Match.Header):
		add("/match/header", "header name %q must match %s", p.Match.Header, headerRe)
	case deniedHeaders[textproto.CanonicalMIMEHeaderKey(p.Match.Header)]:
		add("/match/header", "header %q may not be matched: a cookie can hold a session identifier", p.Match.Header)
	}

	groups := -1
	if msg, n := lintRegex(p.Match.Regex); msg != "" {
		add("/match/regex", "%s", msg)
	} else {
		groups = n
	}
	switch vg := p.Match.VersionGroup; {
	case vg < 0 || vg > 9:
		add("/match/version_group", "version_group %d is outside 1 to 9", vg)
	case groups >= 0 && vg > groups:
		add("/match/version_group", "version_group %d does not exist: the regex has %d capture group(s)", vg, groups)
	}

	if a := p.Affected; a != nil {
		if !knownScheme(a.Scheme) {
			add("/affected/scheme", "comparison scheme %q is not one of deb, rpm, apk, generic", a.Scheme)
		}
		if p.Match.VersionGroup == 0 {
			add("/match/version_group", "an affected range needs match.version_group to name the capture group that holds the version")
		}
		if a.Introduced != "" && !versionRe.MatchString(a.Introduced) {
			add("/affected/introduced", "introduced %q is not a well-formed version", a.Introduced)
		}
		if a.Fixed != "" && !versionRe.MatchString(a.Fixed) {
			add("/affected/fixed", "fixed %q is not a well-formed version", a.Fixed)
		}
	}
	return issues
}

// isPathByte reports whether c may appear in a probe path. It is the
// character set of the detection schema: unreserved and sub-delimiter
// characters, ":", "@", "/", "?" and "%".
func isPathByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("._~!$&'()*+,;=:@/?%-", c) >= 0
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// lintPath returns one message per rule the request path breaks.
func lintPath(path string) []string {
	var msgs []string
	if !strings.HasPrefix(path, "/") {
		msgs = append(msgs, fmt.Sprintf("path %q must start with \"/\": a probe names a path on the target, never a URL", clip(path)))
	}
	if len(path) > MaxPathLen {
		msgs = append(msgs, fmt.Sprintf("path is %d characters long: at most %d are allowed", len(path), MaxPathLen))
	}
	for i := 0; i < len(path); i++ {
		if !isPathByte(path[i]) {
			msgs = append(msgs, fmt.Sprintf("path has the character %q at offset %d: only URL path and query characters are allowed", path[i], i))
			break
		}
	}
	if strings.Contains(path, "..") {
		msgs = append(msgs, "path contains \"..\"")
	}

	var badEscape, encDot, encSlash, encPercent, encControl bool
	for i := 0; i < len(path); i++ {
		if path[i] != '%' {
			continue
		}
		if i+2 >= len(path) {
			badEscape = true
			break
		}
		hi, ok1 := unhex(path[i+1])
		lo, ok2 := unhex(path[i+2])
		if !ok1 || !ok2 {
			badEscape = true
			continue
		}
		switch c := hi<<4 | lo; {
		case c == '.':
			encDot = true
		case c == '/' || c == '\\':
			encSlash = true
		case c == '%':
			encPercent = true
		case c < 0x20 || c == 0x7f:
			encControl = true
		}
		i += 2
	}
	if badEscape {
		msgs = append(msgs, "path has a \"%\" that does not start a two-digit hexadecimal escape")
	}
	if encDot {
		msgs = append(msgs, "path contains a percent-encoded dot (%2e)")
	}
	if encSlash {
		msgs = append(msgs, "path contains a percent-encoded slash or backslash (%2f, %5c)")
	}
	if encPercent {
		msgs = append(msgs, "path contains a percent-encoded percent sign (%25), which allows double encoding")
	}
	if encControl {
		msgs = append(msgs, "path contains a percent-encoded control character")
	}

	if _, query, found := strings.Cut(path, "?"); found {
		if strings.Contains(query, "?") {
			msgs = append(msgs, "path has more than one \"?\"")
		}
		if len(query) > MaxQueryLen {
			msgs = append(msgs, fmt.Sprintf("query is %d characters long: at most %d are allowed", len(query), MaxQueryLen))
		}
	}
	return msgs
}

// lintRegex checks a match expression. It returns a message when the
// expression breaks a rule, otherwise the number of capture groups.
func lintRegex(expr string) (msg string, groups int) {
	if expr == "" {
		return "regex is empty", 0
	}
	if len(expr) > MaxRegexLen {
		return fmt.Sprintf("regex is %d characters long: at most %d are allowed", len(expr), MaxRegexLen), 0
	}
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return fmt.Sprintf("regex does not compile as RE2: %v", err), 0
	}
	groups = parsed.MaxCap()
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return fmt.Sprintf("regex does not compile as RE2: %v", err), 0
	}
	if n := len(prog.Inst); n > MaxRegexProg {
		return fmt.Sprintf("regex compiles to %d instructions: at most %d are allowed", n, MaxRegexProg), 0
	}
	if prog.StartCond()&syntax.EmptyBeginText == 0 {
		return "regex is not anchored: it must start with \"^\" (write ^(?:a|b) for alternatives)", 0
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return fmt.Sprintf("regex does not compile as RE2: %v", err), 0
	}
	if re.MatchString("") {
		return "regex matches the empty string, so it would match any value of the header", 0
	}
	return "", groups
}

// clip shortens a string for a lint message.
func clip(s string) string {
	const max = 60
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// plan is one linted probe with its compiled expression.
type plan struct {
	probe  *model.Probe
	re     *regexp.Regexp
	header string // canonical header name
}

// compile turns linted probes into plans. It fails only when a probe was not
// linted.
func compile(probes []model.Probe) ([]plan, error) {
	plans := make([]plan, 0, len(probes))
	for i := range probes {
		p := &probes[i]
		re, err := regexp.Compile(p.Match.Regex)
		if err != nil {
			return nil, fmt.Errorf("probe %s: %v", p.ID, err)
		}
		plans = append(plans, plan{
			probe:  p,
			re:     re,
			header: textproto.CanonicalMIMEHeaderKey(p.Match.Header),
		})
	}
	return plans, nil
}
