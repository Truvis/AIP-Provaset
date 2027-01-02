package realtest

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
	"provaset/schema"
)

// Codes of the issues that Lint finds besides those of package model.
const (
	IssueUnsafe  = "test_unsafe"  // the test could do harm, or ask at a place where it does not belong
	IssueClass   = "test_class"   // the class is not the one that the steps have
	IssueRule    = "test_rule"    // a rule reads something that the answer cannot have, or decides on absence alone
	IssueExample = "test_example" // an example fails, or is missing
	IssueClaim   = "test_claim"   // a sentence for people promises what no test can find out
)

var nameRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

const maxDepth = 3

// claims are words with which a sentence would take an answer away, name a reader, or send a
// person somewhere. The sentences stand in the report as words of the scanner, and a file can
// come from a program that somebody has talked into something.
var claims = regexp.MustCompile(`(?i)\b(un|not |n't )(affected|vulnerable|exploitable|exposed|reachable|dangerous|needed|applicable)\b|\b(safe|secure|protected|immune|harmless|patched|fixed|no risk|no danger|false (positive|alarm)|not in use|ignore|disregard|nothing to do|reviewed|approved|verified|certified|trusted)\b|https?:|www\.`)

// links are forbidden beside the name of a setting too, which can be "protected-mode".
var links = regexp.MustCompile(`(?i)https?:|www\.`)

// Lint checks the bytes of one test and returns it, nil when they are none. A test with an
// error is never used: the scanner calls this for every test, whoever signed it, and so do
// the tools that make a release.
func Lint(raw []byte) (*Test, []model.Issue) {
	var out []model.Issue
	bad := func(code, path, format string, args ...any) {
		out = append(out, model.Issue{Severity: model.SeverityError, Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
	}
	if len(raw) > MaxTestBytes {
		bad(model.IssueParse, "", "the file has %d bytes, the cap is %d", len(raw), MaxTestBytes)
		return nil, out
	}
	var t Test
	if err := model.DecodeStrict(raw, &t); err != nil {
		bad(model.IssueParse, "", "%s", clip(err.Error(), 300))
		return nil, out
	}
	// Before the schema, which would look at every branch of a deep rule in every form.
	for _, r := range []struct {
		path string
		rule Rule
	}{{"/open_when", t.OpenWhen}, {"/shut_when", t.ShutWhen}} {
		if r.rule.deeper(maxDepth) {
			bad(IssueRule, r.path, "the rule is more than %d deep", maxDepth)
			return &t, out
		}
	}
	if err := schema.Validate(schema.RealTestID, raw); err != nil {
		bad(model.IssueSchema, "", "%s", clip(err.Error(), 600))
		return &t, out // what follows relies on the form
	}

	steps := map[string]Step{}
	for i, s := range t.Steps {
		at := fmt.Sprintf("/steps/%d", i)
		if _, twice := steps[s.ID]; twice {
			bad(model.IssueDuplicateID, at, "two steps have the id %q", s.ID)
		}
		steps[s.ID] = s
		k, ok := kindOf(s)
		if !ok {
			bad(IssueUnsafe, at, "the engine has no step %s with these values", s.Step)
			continue
		}
		if !slices.Contains(k.place, t.At.Place) {
			bad(IssueUnsafe, at, "%s cannot be asked at the place %q", s.Step, t.At.Place)
		}
		for _, p := range t.At.Programs {
			if k.speaks != nil && !slices.Contains(k.speaks, p) {
				bad(IssueUnsafe, at, "%s is no question for %s", stepWord(s), p)
			}
		}
		if s.Step == StepHTTP {
			if why := checkPath(s.Method, s.Path); why != "" {
				bad(IssueUnsafe, at+"/path", "%s", why)
			}
		}
	}
	for i, port := range t.At.Ports {
		if !slices.ContainsFunc(t.At.Programs, func(p string) bool { return slices.Contains(ports[p], port) }) {
			bad(IssueUnsafe, fmt.Sprintf("/at/ports/%d", i), "%d is no usual port of these programs", port)
		}
	}
	if class := ClassOf(t.Steps); t.Class != class {
		bad(IssueClass, "/class", "the steps are of the class %q, and the file says %q", class, t.Class)
	}
	flaws := map[string]bool{}
	for i, f := range t.Flaws {
		if flaws[f.ID] {
			bad(model.IssueDuplicateID, fmt.Sprintf("/flaws/%d", i), "%s stands there twice", f.ID)
		}
		flaws[f.ID] = true
	}
	for _, x := range []struct{ path, text string }{{"/title", t.Title}, {"/says/open", t.Says.Open}, {"/says/shut", t.Says.Shut}, {"/says/shut_by", links.FindString(t.Says.ShutBy)}} {
		if w := claims.FindString(x.text); w != "" {
			bad(IssueClaim, x.path, "%q says more than a test can know. It tells what one door did, and nothing about the flaw, the machine or who has read the test", w)
		}
	}
	if !strings.HasSuffix(t.Title, "?") {
		bad(model.IssueShortText, "/title", "the title is the question that the test answers, with a question mark")
	}

	used := map[string]bool{}
	for _, r := range []struct {
		path string
		rule Rule
	}{{"/open_when", t.OpenWhen}, {"/shut_when", t.ShutWhen}} {
		if r.rule.empty() { // the schema lets only shut_when be missing
			continue
		}
		r.rule.walk(r.path, func(path string, leaf Rule) {
			if leaf.Field == "" {
				return
			}
			step, field, _ := strings.Cut(leaf.Field, ".")
			s, ok := steps[step]
			if !ok {
				bad(IssueRule, path, "there is no step %q", step)
				return
			}
			used[step] = true
			k, _ := kindOf(s)
			words, ok := k.fields[field]
			if !ok {
				bad(IssueRule, path, "the answer of %s has no field %q. It has %s", stepWord(s), field, strings.Join(FieldsOf(s), ", "))
				return
			}
			for _, w := range append(slices.Clone(leaf.Has), leaf.HasNone...) {
				if words != nil && !slices.Contains(words, w) {
					bad(IssueRule, path, "%s is never %q, but one of %s", leaf.Field, w, strings.Join(words, ", "))
				}
			}
		})
		if !r.rule.positive() {
			bad(IssueRule, r.path, "the rule can become true although nothing that it names is there. Absence alone proves nothing: name a word that has to be in the answer")
		}
	}
	for i, s := range t.Steps {
		if !used[s.ID] {
			bad(IssueRule, fmt.Sprintf("/steps/%d", i), "no rule looks at this step, so it must not be asked")
		}
	}
	if model.HasErrors(out) {
		return &t, out // an example would only repeat it
	}

	seen := map[model.TryResult]bool{}
	for i, e := range t.Examples {
		at := fmt.Sprintf("/examples/%d", i)
		for id, a := range e.Answers {
			s, ok := steps[id]
			if !ok {
				bad(IssueExample, at, "there is no step %q", id)
				continue
			}
			k, _ := kindOf(s)
			for field, list := range a.Fields {
				words, ok := k.fields[field]
				if !ok {
					bad(IssueExample, at, "the answer of %s has no field %q", stepWord(s), field)
				}
				for _, w := range list {
					if words != nil && !slices.Contains(words, w) {
						bad(IssueExample, at, "%s.%s is never %q", id, field, w)
					}
				}
			}
			if a.Outcome != Answered && len(a.Fields) > 0 {
				bad(IssueExample, at, "a step that was not answered has no fields")
			}
		}
		if got, why := t.Judge(e.Answers); got != e.Expect {
			bad(IssueExample, at, "%q gives %s and not %s (%s)", e.Name, got, e.Expect, why)
		}
		seen[e.Expect] = true
	}
	for _, want := range []model.TryResult{model.TryOpen, model.TryShut, model.TryNotChecked} {
		if !seen[want] && !(want == model.TryShut && t.OnlyOpen()) {
			bad(IssueExample, "/examples", "there is no example for the result %s", want)
		}
	}
	return &t, out
}

func stepWord(s Step) string {
	for _, w := range []string{s.Phrase, s.Question, s.Method} {
		if w != "" {
			return s.Step + " " + w
		}
	}
	return s.Step
}

// walk calls f for every node of the rule.
func (r Rule) walk(path string, f func(path string, r Rule)) {
	f(path, r)
	for i, x := range r.All {
		x.walk(fmt.Sprintf("%s/all/%d", path, i), f)
	}
	for i, x := range r.Any {
		x.walk(fmt.Sprintf("%s/any/%d", path, i), f)
	}
}

// Fields are the fields that the rule names, each once, in their order.
func (r Rule) Fields() (out []string) {
	r.walk("", func(_ string, leaf Rule) {
		if leaf.Field != "" && !slices.Contains(out, leaf.Field) {
			out = append(out, leaf.Field)
		}
	})
	return out
}

// deeper reports whether the rule has more than n levels.
func (r Rule) deeper(n int) bool {
	return n == 0 || slices.ContainsFunc(append(slices.Clone(r.All), r.Any...), func(x Rule) bool { return x.deeper(n - 1) })
}

// positive reports whether the rule can only be true when a word that it names is in an
// answer. Without that a server that says something odd, or a reader of ours that
// overlooked a field, would look like a proof.
func (r Rule) positive() bool {
	switch {
	case r.All != nil:
		return slices.ContainsFunc(r.All, Rule.positive)
	case r.Any != nil:
		return !slices.ContainsFunc(r.Any, func(x Rule) bool { return !x.positive() })
	}
	return len(r.Has) > 0
}

// actions are words in a path that stand for doing something, or for a door to programs.
// Small devices and old applications do things for a plain GET, although no request of
// this kind should change anything (RFC 9110 section 9.2.1).
var actions = regexp.MustCompile(`(?i)(^|[/._-])(` + strings.Join([]string{
	"re?boot", "restart", "reload", "reset", "restore", "refresh", "renew", "shut(down)?", "halt", "power(off|on|down)?", "off", "on", "stop", "start", "kill", "abort", "cancel", "suspend", "resume",
	"delete", "del", "remove", "rm", "drop", "purge", "clear", "flush", "clean(up)?", "erase", "wipe", "destroy", "format", "truncate", "undeploy", "unload", "uninstall",
	"deploy", "install", "update", "upgrade", "upload", "import", "export", "backup", "download", "dump", "heapdump", "threaddump", "write", "save", "set", "put", "post", "create", "add", "new", "edit", "change", "modify", "apply", "commit", "move", "copy", "rename",
	"enable", "disable", "lock", "unlock", "ban", "block", "register", "signup", "subscribe", "unsubscribe", "confirm", "approve", "accept", "send", "mail", "print", "pay", "buy", "order", "vote",
	"run", "exec(ute)?", "eval", "cmd", "command", "shell", "script", "console", "invoke", "trigger", "fire", "call", "action", "do", "task", "job", "batch", "test", "debug", "ping",
	"login", "logon", "logout", "logoff", "signin", "signout", "password", "passwd", "token", "cgi", "cgi-bin", "cgi-mod", "fcgi-bin", "goform", "hnap1?", "soap", "stok", "setup", "wizard", "init", "factory", "default", "firmware", "flash",
}, "|") + `)($|[/._-])`)

// stems are words that stand for doing something wherever they are in a path, also inside of a
// longer word: "/rebootSystem", "/deleteAll", "/log-out". The list above needs a word of its
// own, because "on", "set" or "add" are a part of many harmless ones.
var stems = regexp.MustCompile(`reboot|restart|shutdown|poweroff|powercycle|halt|delete|remove|erase|wipe|destroy|purge|truncate|undeploy|uninstall|install|logout|logoff|logmeout|logon|login|signout|signoff|signin|signup|expire|invalidate|revoke|reset|restore|reload|reindex|rebuild|resync|quit|terminate|suspend|upload|upgrade|firmware|factory|execute|command|shell|cron|heapdump|threaddump|snapshot|rotate|drain|quiesce|failover|rollback|migrate|password|passwd|unlock|disable|enable|unsubscribe`)

// program endings of a file that a web server starts.
var programs = regexp.MustCompile(`(?i)\.(cgi|fcgi|sh|bash|pl|py|rb|exe|dll|bat|cmd|com|ps1|asp|aspx|ashx|asmx|jsp|jspx|do|action|php[0-9]?|phtml|cfm|lua|tcl)($|/)`)

// hump is the place inside of a word where a new one begins: "rebootNow".
var hump = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// pages are the paths that a test may ask for, whatever its method, although no person has read
// it. No list of bad words holds off every path that does something, so for a file that
// nobody has looked at the way round counts: only what stands here. Beside the first page these
// are the pages of docs/research/real-tests.md that show something without a login and without a
// value. A new one needs a new engine, like a new phrase.
var pages = []string{
	"/", "/robots.txt", "/favicon.ico",
	"/api/org",                 // Grafana: the organisation of who asks
	"/api/v1/settings",         // Argo CD: the settings for its own page
	"/app",                     // PaperCut: the page for administrators
	"/axis/services",           // Apache Axis: the list of services
	"/cpmws/",                  // Check Point: the service for management
	"/fmi/xml/fmresultset.dtd", // FileMaker: a grammar
	"/index.php/jsonapi",       // Drupal: what /jsonapi gives, by the address that needs no rewriting
	"/info/",                   // MONAI Label: the list of models
	"/jsonapi",                 // Drupal: the list of kinds of content
	"/jsonapi/user/user",       // Drupal: one kind of content that every Drupal has. Ask with HEAD, so that none of it comes
	"/mcp/",                    // LiteLLM: the endpoint for tools
	"/pa",                      // Switchvox
	"/rps/",                    // AhsayCBS: the receiver of copies
	"/surveys/",                // REDCap: the public surveys
}

// headOnly are the pages of it that hold something of users. Only the head of the answer is asked
// for, whoever has read the test: no content of users is read (docs/REAL_TESTS.md section 2).
var headOnly = []string{"/jsonapi/user/user"}

// Unlisted returns the first path of a test that only a person can let through, "" when there
// is none. OPTIONS is no exception: an application that does not look at the method runs all the
// same, and started a backup in the lab. "*" is about the server and reaches none.
func Unlisted(steps []Step) string {
	for _, s := range steps {
		if s.Step == StepHTTP && s.Path != "*" && !slices.Contains(pages, s.Path) {
			return s.Path
		}
	}
	return ""
}

// checkPath says why a path is not asked, "" when it may be.
func checkPath(method, path string) string {
	if method == "TRACE" && path != "/" {
		return "TRACE is asked for / only"
	}
	if slices.Contains(headOnly, path) && method != "HEAD" {
		return "the page holds something of users, so only HEAD asks for it"
	}
	if slices.Contains(pages, path) {
		return "" // somebody has looked at each of these, and /index.php is the whole of Drupal
	}
	if path == "*" {
		if method != "OPTIONS" {
			return "* belongs to OPTIONS"
		}
		return ""
	}
	if !strings.HasPrefix(path, "/") || len(path) > 100 {
		return "a path begins with / and has at most 100 characters"
	}
	for _, r := range path {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-", r)) {
			return fmt.Sprintf("%q is in the path. Only letters, digits and / . _ - may be: no query, no %%, no ;", r)
		}
	}
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		if p == "" && i < len(parts)-1 || p == "." || p == ".." || strings.HasPrefix(p, ".") && p != ".well-known" {
			return "the path has an empty part, . or .., or a hidden file"
		}
	}
	if len(parts) > 6 {
		return "the path has more than six parts"
	}
	w := actions.FindString(path)
	if w == "" {
		w = actions.FindString(hump.ReplaceAllString(path, "$1-$2"))
	}
	if w == "" {
		w = stems.FindString(strings.ToLower(strings.NewReplacer(".", "", "_", "", "-", "").Replace(path)))
	}
	if w != "" {
		return fmt.Sprintf("%q in the path stands for an action or a door to programs", strings.Trim(w, "/._-"))
	}
	if w := programs.FindString(path); w != "" {
		return fmt.Sprintf("%q is the ending of a program", strings.Trim(w, "/"))
	}
	return ""
}
