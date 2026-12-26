package safetest

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"provaset/internal/model"
)

// ErrUnsafe: a test breaks a rule. Nothing was sent.
var ErrUnsafe = errors.New("the test breaks a rule of harmless tests")

var idRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

var boundRe = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~_-]{0,60}$`)

// Lint holds a test against the closed list. Every violation is an error, and Ask
// refuses a test with one before anything is sent.
func Lint(det *model.Detection) []model.Issue {
	if det == nil || det.SafeTest == nil {
		return nil
	}
	t := det.SafeTest
	var issues []model.Issue
	add := func(path, format string, args ...any) {
		issues = append(issues, model.Issue{Severity: model.SeverityError, Code: model.IssueSafeTest, Path: "/safe_test" + path, Message: fmt.Sprintf(format, args...)})
	}
	services := servicesOf(t.Service)
	for _, s := range services {
		if !slices.Contains(Services(), s) {
			add("/service", "no service is called %q", t.Service)
			return issues
		}
	}
	if n := len(t.Questions); n == 0 || n > MaxQuestions {
		add("/questions", "%d questions: a test has 1 to %d", n, MaxQuestions)
	}
	seen := map[string]bool{}
	for i, q := range t.Questions {
		at := fmt.Sprintf("/questions/%d", i)
		if !idRe.MatchString(q.ID) || seen[q.ID] {
			add(at+"/id", "the id %q is not a plain word or is there twice", q.ID)
		}
		seen[q.ID] = true
		entry, ok := find(q.Kind, q.Name)
		if !ok {
			add(at, "no question of the list is of the kind %q with the name %q", q.Kind, q.Name)
			continue
		}
		for _, s := range services {
			if !slices.Contains(entry.Services, s) {
				add(at, "the question %s is not for the service %q", strings.TrimSpace(q.Kind+" "+q.Name), t.Service)
				break
			}
		}
		lintParts(q, func(sub, format string, args ...any) { add(at+sub, format, args...) })
	}
	lintCondition("/flawed", t, &t.Flawed, add)
	if t.Repaired != nil {
		lintCondition("/repaired", t, t.Repaired, add)
		for i, way := range t.Repaired.Any {
			if way.Decides == "" {
				add(fmt.Sprintf("/repaired/any/%d/decides", i), "an answer means repaired only when the vendor or the source code of the repair says so")
			}
			if !onlyBehaviour(t, way.All) {
				add(fmt.Sprintf("/repaired/any/%d", i), "a version that a service announces never means repaired")
			}
			if len(way.All) > 0 && !oneAnswer(way.All) {
				add(fmt.Sprintf("/repaired/any/%d", i), "the answers of two connections never mean repaired together: a load balancer can lead them to two servers")
			}
			for j, part := range way.All {
				// A server refuses an offer for many reasons: a name it does not know, a curve, a kind of key.
				if part.Field == "accepted" && slices.Contains(part.Values, "no") {
					add(fmt.Sprintf("/repaired/any/%d/all/%d", i, j), "a service that refuses an offer is not repaired by that")
				}
				// A page can be missing, or behind a login, on every server.
				if part.Field == "status" {
					add(fmt.Sprintf("/repaired/any/%d/all/%d", i, j), "the status of a page does not say that something is repaired")
				}
			}
		}
	}
	if len(t.CannotTell) == 0 {
		add("/cannot_tell", "a test names what its answers leave open")
	}
	return issues
}

func lintParts(q model.SafeQuestion, add func(string, string, ...any)) {
	if (q.HTTP != nil) != (q.Kind == KindHTTP) {
		add("/http", "http goes with the kind %s, and the kind needs it", KindHTTP)
	}
	if (q.TLS != nil) != (q.Kind == KindTLS) {
		add("/tls", "tls goes with the kind %s, and the kind needs it", KindTLS)
	}
	if q.TLS != nil && (tlsVersions[q.TLS.Version] == 0 || tlsCiphers[q.TLS.Ciphers] == nil) {
		add("/tls", "no offer is called %q with %q", q.TLS.Version, q.TLS.Ciphers)
	}
	if q.HTTP == nil {
		return
	}
	if !slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, q.HTTP.Method) {
		add("/http/method", "the method %q is not GET, HEAD or OPTIONS", q.HTTP.Method)
	}
	if why := pathProblem(q.HTTP.Path); why != "" {
		add("/http/path", "%s", why)
	}
	if (q.HTTP.Version == "") != (q.HTTP.VersionFrom == "") {
		add("/http/version", "version and version_from go together")
		return
	}
	if q.HTTP.Version == "" {
		return
	}
	if q.HTTP.VersionFrom != Page && !slices.Contains(versionHeaders, q.HTTP.VersionFrom) {
		add("/http/version_from", "a version is read from the page or from one of the headers %s", strings.Join(versionHeaders, ", "))
	}
	if why := patternProblem(q.HTTP.Version); why != "" {
		add("/http/version", "%s", why)
	}
}

// patternProblem says why an expression for a version is refused. It needs the name of
// a program in front of the group, so that it cannot take any number of a page.
func patternProblem(expr string) string {
	if len(expr) > 200 {
		return "the expression has more than 200 characters"
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return fmt.Sprintf("the expression is not RE2: %v", err)
	}
	if tree.MaxCap() != 1 {
		return "the expression needs one group, which holds the version"
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > 500 {
		return "the expression is too large"
	}
	head, _, _ := strings.Cut(expr, "(")
	letters := 0
	for _, r := range head {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			letters++
		}
	}
	if letters < 4 || strings.ContainsAny(head, `[]*+?{}|`) || strings.Contains(expr, "(?") {
		return "the name of the program has to stand in front of the group as plain text"
	}
	return ""
}

func lintCondition(at string, t *model.SafeTest, c *model.SafeCondition, add func(string, string, ...any)) {
	if n := len(c.Any); n == 0 || n > MaxAny {
		add(at+"/any", "%d alternatives: a condition has 1 to %d", n, MaxAny)
	}
	if len(c.Evidence) == 0 {
		add(at+"/evidence", "a condition needs a sentence of a source")
	}
	for i, way := range c.Any {
		all := way.All
		if way.Decides != "" && way.Decides != "vendor" && way.Decides != "repair" {
			add(fmt.Sprintf("%s/any/%d/decides", at, i), "%q: only \"vendor\" and \"repair\" can say that an answer decides", way.Decides)
		}
		if n := len(all); n == 0 || n > MaxClauses {
			add(fmt.Sprintf("%s/any/%d", at, i), "%d clauses: an alternative has 1 to %d", n, MaxClauses)
		}
		for j, part := range all {
			path := fmt.Sprintf("%s/any/%d/all/%d", at, i, j)
			class, ok := classOf(t, part)
			if !ok {
				add(path, "no answer has the field %q of the question %q", part.Field, part.Question)
				continue
			}
			ranges := part.Op == OpInRange
			switch {
			case !slices.Contains([]string{OpHas, OpHasNot, OpHasEnding, OpIs, OpInRange}, part.Op):
				add(path+"/op", "no operator is called %q", part.Op)
			case ranges != (part.Field == "version" && class == Announced):
				add(path+"/op", "a version that a service announces is compared with ranges, and nothing else is")
			case ranges && (len(part.Ranges) == 0 || len(part.Ranges) > MaxRanges || len(part.Values) > 0), !ranges && (len(part.Values) == 0 || len(part.Values) > 32 || len(part.Ranges) > 0):
				add(path, "ranges go with %s, values with every other operator", OpInRange)
			}
			for _, v := range part.Values {
				if v == "" || len(v) > maxName || clean(v, maxName) != v {
					add(path+"/values", "a value is a printable word of at most %d characters", maxName)
				}
			}
			for _, r := range part.Ranges {
				// Without an upper bound every later version would count as flawed.
				if r.Fixed == "" || !boundRe.MatchString(r.Fixed) || r.Introduced != "" && !boundRe.MatchString(r.Introduced) {
					add(path+"/ranges", "a range needs the version with the repair, and both bounds have to be versions")
				}
			}
		}
	}
}

// errorsOf renders the first violations.
func errorsOf(issues []model.Issue) string {
	var parts []string
	for _, i := range issues[:min(3, len(issues))] {
		parts = append(parts, i.Path+": "+i.Message)
	}
	return strings.Join(parts, "; ")
}
