package eval

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/overloads"
	"github.com/google/cel-go/common/types"

	"provaset/internal/model"
)

// factRef is one read of a fact in an expression, found by walking the
// checked syntax tree. It is what ties an expression to the catalogue: which
// requires entry it needs, which unknown paths can make it unknown, and
// which fact values count as evidence.
//
//	unit["x.service"].enabled            fact unit,  quals [x.service enabled]
//	kv["/etc/x.conf"]["key"]             fact kv,    quals [/etc/x.conf key]
//	"key" in kv["/etc/x.conf"]           fact kv,    quals [/etc/x.conf key], membership
//	listeners.exists(l, l.port == 22)    fact listeners
//	sshd[os.id]                          fact sshd, computed (and a second ref for os.id)
type factRef struct {
	fact string
	// quals are the literal map keys and field names that follow the
	// variable, in order.
	quals []string
	// computed is true when an index that is not a literal follows the
	// literal qualifiers.
	computed bool
	// membership is true when the last qualifier is the left side of an
	// "in" test on a map, so the reference asks whether the key exists.
	membership bool
}

// path renders the reference the way evidence paths are written:
// the variable and the qualifiers joined by dots.
func (r factRef) path() string {
	if len(r.quals) == 0 {
		return r.fact
	}
	return r.fact + "." + strings.Join(r.quals, ".")
}

// keyed reports whether the fact is collected per parameter (a unit name, a
// path, a key), so that every use must name its parameter as a literal.
func keyedFact(fact string) bool {
	switch fact {
	case model.FactUnit, model.FactKV, model.FactFile, model.FactSysctl, model.FactProc, model.FactProduct,
		model.FactKmod, model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf,
		model.FactInstances:
		return true
	}
	return false
}

// requestID returns the ID of the requires entry the reference needs
// (model.FactRequest.ID), or "" for os and pkg, which are always collected.
func (r factRef) requestID() string {
	switch r.fact {
	case model.FactOS, model.FactPkg:
		return ""
	case model.FactListeners, model.FactSSHD, model.FactNginx, model.FactKernel, model.FactHTTPD, model.FactPHP:
		return r.fact
	}
	if len(r.quals) == 0 {
		return r.fact + ":"
	}
	return r.fact + ":" + r.quals[0]
}

// canonical returns the canonical unknown paths (SPEC section 4) that cover
// what the reference reads.
func (r factRef) canonical() []string {
	key, field := "", ""
	if len(r.quals) > 0 {
		key = r.quals[0]
	}
	if len(r.quals) > 1 {
		field = r.quals[1]
	}
	switch r.fact {
	case model.FactNginx:
		switch key {
		case "version":
			return []string{model.UnknownNginxVersion}
		case "modules":
			return []string{model.UnknownNginxModules}
		}
		return []string{model.UnknownNginx}
	case model.FactUnit:
		switch field {
		case "enabled":
			return []string{model.UnknownUnitEnabled(key)}
		case "active":
			return []string{model.UnknownUnitActive(key)}
		}
		return []string{model.UnknownUnitEnabled(key), model.UnknownUnitActive(key)}
	case model.FactKV:
		return []string{model.UnknownKV(key)}
	case model.FactFile:
		return []string{model.UnknownFile(key)}
	case model.FactSysctl:
		return []string{model.UnknownSysctl(key)}
	case model.FactProc:
		return []string{model.UnknownProc(key)}
	case model.FactProduct:
		return []string{model.UnknownProduct(key)}
	case model.FactKernel, model.FactKmod, model.FactIni, model.FactDirectives, model.FactHTTPD, model.FactXMLConf,
		model.FactJSONConf, model.FactYAMLConf:
		return r.canonicalSettings(key, field)
	case model.FactInstances:
		if field == fieldComplete {
			return []string{model.UnknownInstancesComplete(key)}
		}
		return []string{model.UnknownInstances(key)}
	}
	// php and os, pkg, listeners and sshd have one path for the whole fact.
	return []string{r.fact}
}

// runtimeOnly reports whether the reference reads state that only a running
// system has: unit[].active, listeners, proc, kernel or kmod[].loaded (SPEC
// section 5, lint warning).
func (r factRef) runtimeOnly() bool {
	switch r.fact {
	case model.FactListeners, model.FactProc, model.FactKernel:
		return true
	case model.FactKmod:
		return len(r.quals) >= 2 && r.quals[1] == model.KmodLoaded
	case model.FactUnit:
		return len(r.quals) >= 2 && r.quals[1] == "active"
	}
	return false
}

// helperCall is one use of listening() or nginx_has().
type helperCall struct {
	name string // "listening" or "nginx_has"
	// args holds the arguments when all of them are literals: a string and
	// an int64 for listening, a string for nginx_has. Nil otherwise.
	args []any
}

// text renders the call as it was written.
func (h helperCall) text() string {
	parts := make([]string, len(h.args))
	for i, a := range h.args {
		if s, ok := a.(string); ok {
			parts[i] = strconv.Quote(s)
		} else {
			parts[i] = fmt.Sprint(a)
		}
	}
	return h.name + "(" + strings.Join(parts, ", ") + ")"
}

type analysis struct {
	refs    []factRef
	helpers []helperCall
	nesting int // deepest nesting of comprehensions
	// secretReads are the keys of setting() and setting_on() calls that name
	// a secret, whose value no collector returns.
	secretReads []string
}

// analyse walks a checked expression and collects its fact references. It
// fails when a reference cannot be tied to the catalogue: a keyed fact used
// without a literal key, or a comprehension variable that hides a fact.
func analyse(ast *celast.AST, programs map[int64]string) (*analysis, *exprError) {
	w := &walker{ast: ast, out: &analysis{}, programs: programs}
	w.walk(ast.Expr(), 0)
	if w.err != nil {
		return nil, w.err
	}
	return w.out, nil
}

type walker struct {
	ast *celast.AST
	out *analysis
	err *exprError
	// programs is what bindPrograms found.
	programs map[int64]string
}

func (w *walker) fail(code, format string, args ...any) {
	if w.err == nil {
		w.err = exprErrorf(code, format, args...)
	}
}

func (w *walker) walk(e celast.Expr, depth int) {
	if e == nil || w.err != nil {
		return
	}
	switch e.Kind() {
	case celast.IdentKind, celast.SelectKind:
		if e.Kind() == celast.SelectKind && w.refuseHas(e) {
			return
		}
		if w.chain(e, "", depth) || w.settingsRead(e, depth) || w.instanceField(e) {
			return
		}
		if e.Kind() == celast.SelectKind {
			w.walk(e.AsSelect().Operand(), depth)
		}
	case celast.CallKind:
		call := e.AsCall()
		args := call.Args()
		switch call.FunctionName() {
		case operators.Index:
			if w.chain(e, "", depth) || w.settingsRead(e, depth) {
				return
			}
		case operators.In:
			if len(args) == 2 && w.settingsMember(args[0], args[1], depth) {
				return
			}
			// "key" in <map fact>: a reference to that key.
			if len(args) == 2 && args[0].Kind() == celast.LiteralKind {
				if key, ok := args[0].AsLiteral().(types.String); ok && w.ast.GetType(args[1].ID()).Kind() == types.MapKind {
					if w.chain(args[1], string(key), depth) {
						return
					}
				}
			}
		case fnListening:
			h := helperCall{name: "listening"}
			if len(args) == 3 {
				proto, ok1 := literalString(args[1])
				port, ok2 := literalInt(args[2])
				if ok1 && ok2 {
					h.args = []any{proto, port}
				}
			}
			w.out.helpers = append(w.out.helpers, h)
		case fnNginxHas:
			h := helperCall{name: "nginx_has"}
			if len(args) == 2 {
				if name, ok := literalString(args[1]); ok {
					h.args = []any{name}
				}
			}
			w.out.helpers = append(w.out.helpers, h)
		case fnSetting, fnSettingOn:
			w.checkSettingCall(call.FunctionName(), args)
		case overloads.Matches:
			// The size of the compiled pattern, not of its text, decides
			// how long a match takes.
			pattern := args[len(args)-1]
			text, ok := literalString(pattern)
			if !ok {
				w.fail(model.IssueCELCompile, "matches: the pattern must be a literal string, so that it can be checked")
				return
			}
			size, err := regexSize(text)
			if err != nil {
				w.fail(model.IssueCELCompile, "matches: pattern %q: %v", text, err)
				return
			}
			if size > MaxRegexProg {
				w.fail(model.IssueCELCost, "matches: pattern %q compiles to %d instructions, the limit is %d", text, size, MaxRegexProg)
				return
			}
		case fnVercmp:
			if len(args) == 3 {
				if scheme, ok := literalString(args[0]); ok && !validScheme(scheme) {
					w.fail(model.IssueCELCompile, "vercmp: unknown scheme %q, use deb, rpm, apk or generic", scheme)
				}
			}
		}
		if call.IsMemberFunction() {
			w.walk(call.Target(), depth)
		}
		for _, a := range args {
			w.walk(a, depth)
		}
	case celast.ComprehensionKind:
		c := e.AsComprehension()
		for _, name := range []string{c.IterVar(), c.IterVar2()} {
			if isFactVariable(name) {
				w.fail(model.IssueCELCompile, "the comprehension variable %q hides the fact of the same name", name)
			}
		}
		outer := depth
		if _, instances := instancesRange(c.IterRange()); !instances {
			depth++
		}
		if depth > w.out.nesting {
			w.out.nesting = depth
		}
		w.walk(c.IterRange(), outer)
		w.walk(c.AccuInit(), depth)
		w.walk(c.LoopCondition(), depth)
		w.walk(c.LoopStep(), depth)
		w.walk(c.Result(), depth)
	case celast.ListKind:
		for _, el := range e.AsList().Elements() {
			w.walk(el, depth)
		}
	case celast.MapKind:
		for _, entry := range e.AsMap().Entries() {
			me := entry.AsMapEntry()
			w.walk(me.Key(), depth)
			w.walk(me.Value(), depth)
		}
	case celast.StructKind:
		// Facts come from collectors. An expression has no use for building
		// a struct, and the fact types cannot be built at run time.
		w.fail(model.IssueCELCompile, "struct literals (%s{...}) are not allowed", e.AsStruct().TypeName())
	}
}

// chain tries to read e as a fact variable followed by selections and
// indexes. On success it records the reference, walks any computed index
// for references of its own and returns true. memberKey, when not empty, is
// the key of an "in" test on the chain.
func (w *walker) chain(e celast.Expr, memberKey string, depth int) bool {
	type step struct {
		literal  string
		computed celast.Expr
	}
	var steps []step // innermost last, reversed below
	cur := e
	for {
		switch cur.Kind() {
		case celast.IdentKind:
			name := cur.AsIdent()
			if !isFactVariable(name) {
				return false
			}
			ref := factRef{fact: name}
			for i := len(steps) - 1; i >= 0; i-- {
				if steps[i].computed != nil {
					ref.computed = true
					break
				}
				ref.quals = append(ref.quals, steps[i].literal)
			}
			if memberKey != "" && !ref.computed {
				ref.quals = append(ref.quals, memberKey)
				ref.membership = true
			}
			if keyedFact(name) && len(ref.quals) == 0 {
				what := "is used as a whole"
				if ref.computed {
					what = "is indexed with a computed key"
				}
				w.fail(model.IssueRequiresMissing,
					"%s %s: index it with a literal so that the use can be matched to a requires entry", name, what)
				return true
			}
			if err := ref.checkSettingsKey(); err != nil {
				w.fail(model.IssueRequiresMissing, "%s", err)
				return true
			}
			w.out.refs = append(w.out.refs, ref)
			for _, s := range steps {
				if s.computed != nil {
					w.walk(s.computed, depth)
				}
			}
			return true
		case celast.SelectKind:
			sel := cur.AsSelect()
			steps = append(steps, step{literal: sel.FieldName()})
			cur = sel.Operand()
		case celast.CallKind:
			call := cur.AsCall()
			if call.FunctionName() != operators.Index || len(call.Args()) != 2 {
				return false
			}
			index := call.Args()[1]
			if s, ok := literalString(index); ok {
				steps = append(steps, step{literal: s})
			} else if n, ok := literalInt(index); ok {
				steps = append(steps, step{literal: strconv.FormatInt(n, 10)})
			} else {
				steps = append(steps, step{computed: index})
			}
			cur = call.Args()[0]
		default:
			return false
		}
	}
}

func literalString(e celast.Expr) (string, bool) {
	if e.Kind() != celast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

func literalInt(e celast.Expr) (int64, bool) {
	if e.Kind() != celast.LiteralKind {
		return 0, false
	}
	n, ok := e.AsLiteral().(types.Int)
	return int64(n), ok
}

func validScheme(s string) bool {
	switch s {
	case model.SchemeDeb, model.SchemeRPM, model.SchemeAPK, model.SchemeGeneric:
		return true
	}
	return false
}

// requestIDs returns the requires entries an expression needs, sorted and
// without duplicates.
func requestIDs(refs []factRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range refs {
		if id := r.requestID(); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
