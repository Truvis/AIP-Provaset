package eval

import (
	"errors"
	"fmt"
	"regexp/syntax"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/decls"
	"github.com/google/cel-go/common/overloads"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/interpreter"
	"github.com/google/cel-go/interpreter/functions"

	"provaset/internal/model"
	"provaset/internal/vercmp"
)

// Limits of the expression language. They are part of the content contract:
// an expression that breaks one of them is rejected by the lint and cannot
// be evaluated.
const (
	// CostLimit is the budget of one expression, in CEL cost units. It is
	// used twice. At lint time the static worst-case estimate, computed with
	// the size bounds in factSizes, must not exceed it. At run time every
	// evaluation is stopped when its actual cost exceeds it. A simple
	// comparison costs a few units. One pass over a list costs a few units
	// per element.
	CostLimit = 5_000_000

	// MaxComprehensionNesting is the deepest allowed nesting of the
	// comprehension macros all, exists, exists_one, map and filter. Two
	// levels allow "a directive that has an argument such that ...". Three
	// do not. The helpers any_instance and every_instance do not count: a
	// host has few instances of one program.
	MaxComprehensionNesting = 2

	// MaxRegexProg is the largest program a pattern given to matches() may
	// compile to, in RE2 instructions. A repeat count in a short pattern can
	// compile to a very large one. Probes have the same limit.
	MaxRegexProg = 1000

	// MaxEvalTime bounds the evaluation of the conditions of one detection
	// on one target. The cost limit is reached long before on any input the
	// collectors let through. This is the second line.
	MaxEvalTime = 10 * time.Second

	// MaxExprLen is the longest expression, in characters. The detection
	// schema has the same bound.
	MaxExprLen = 2000

	// parserRecursionLimit bounds the nesting of parentheses, operators and
	// calls the parser accepts.
	parserRecursionLimit = 32
)

// Names of the internal functions the helper macros expand to. They start
// with "@", so an expression cannot call them directly.
const (
	fnListening = "@listening"
	fnNginxHas  = "@nginx_has"
	fnVercmp    = "vercmp"

	fnSetting   = "setting"
	fnSettingOn = "setting_on"

	overloadListening = "provaset_listening"
	overloadNginxHas  = "provaset_nginx_has"
	overloadVercmp    = "provaset_vercmp"
	overloadSetting   = "provaset_setting"
	overloadSettingOn = "provaset_setting_on"
)

// The struct types of the fact catalogue (SPEC section 4). Values of these
// types are plain map[string]any at run time. Declaring them as structs lets
// the checker reject an unknown field and a comparison between a field and a
// value of another type, both of which a map of dyn would let through.
const (
	typeOS        = "provaset.OS"
	typePackage   = "provaset.Package"
	typeUnit      = "provaset.Unit"
	typeListener  = "provaset.Listener"
	typeDirective = "provaset.Directive"
	typeNginx     = "provaset.Nginx"
	typeFile      = "provaset.File"
	typeProcess   = "provaset.Process"
	typeProduct   = "provaset.Product"
	typeKernel    = "provaset.Kernel"
	typeModule    = "provaset.Module"
	typeSetting   = "provaset.Setting"
	typeHTTPD     = "provaset.HTTPD"
	typePHP       = "provaset.PHP"
	typeSAPI      = "provaset.SAPI"
)

// settingsType is the type of a group of settings: from key to the places
// that set it.
var settingsType = cel.MapType(cel.StringType, cel.ListType(cel.ObjectType(typeSetting)))

type fieldDef struct {
	name string
	typ  *cel.Type
}

// structDefs is the field catalogue of every struct type.
var structDefs = map[string][]fieldDef{
	typeOS: {
		{"id", cel.StringType}, {"version_id", cel.StringType},
		{"family", cel.StringType}, {"pretty_name", cel.StringType},
	},
	typePackage: {
		{"version", cel.StringType}, {"source", cel.StringType}, {"source_version", cel.StringType},
		{"manager", cel.StringType}, {"arch", cel.StringType},
	},
	typeUnit: {{"enabled", cel.BoolType}, {"active", cel.BoolType}},
	typeListener: {
		{"proto", cel.StringType}, {"address", cel.StringType},
		{"port", cel.IntType}, {"process", cel.StringType},
	},
	typeDirective: {
		{"name", cel.StringType}, {"args", cel.ListType(cel.StringType)}, {"context", cel.StringType},
		{"block", cel.IntType}, {"blocks", cel.ListType(cel.IntType)},
	},
	typeNginx: {
		{"version", cel.StringType}, {"modules", cel.ListType(cel.StringType)},
		{"directives", cel.ListType(cel.ObjectType(typeDirective))},
		// The same directives by name. A condition that compares two kinds
		// of directives goes over two short lists that way, not twice over
		// the whole configuration, which the cost limit does not allow.
		{"named", cel.MapType(cel.StringType, cel.ListType(cel.ObjectType(typeDirective)))},
	},
	typeFile:    {{"exists", cel.BoolType}, {"mode", cel.StringType}, {"size", cel.IntType}},
	typeProcess: {{"running", cel.BoolType}},
	typeProduct: {{"version", cel.StringType}},
	typeKernel: {
		{"release", cel.StringType}, {"package", cel.StringType}, {"package_version", cel.StringType},
		{"newer_installed", cel.BoolType}, {"args", cel.MapType(cel.StringType, cel.ListType(cel.StringType))},
	},
	typeModule: {
		{model.KmodLoaded, cel.BoolType}, {model.KmodBuiltin, cel.BoolType}, {model.KmodAvailable, cel.BoolType},
		{model.KmodBlocked, cel.BoolType}, {model.KmodBlacklisted, cel.BoolType},
	},
	typeSetting: {
		{"value", cel.StringType}, {"args", cel.ListType(cel.StringType)}, {"context", cel.StringType},
		{"block", cel.IntType}, {"blocks", cel.ListType(cel.IntType)},
	},
	typeHTTPD: {
		{"version", cel.StringType}, {"modules", cel.ListType(cel.StringType)}, {"directives", settingsType},
	},
	typePHP: {{"sapis", cel.ListType(cel.ObjectType(typeSAPI))}},
	typeSAPI: {
		{"name", cel.StringType}, {"pool", cel.StringType}, {"version", cel.StringType}, {"settings", settingsType},
	},
	// The names with "@" are for the helpers of instances.go.
	typeInstances: {
		{fieldInstanceList, cel.ListType(cel.ObjectType(typeInstance))}, {fieldComplete, cel.BoolType},
	},
	typeInstance: {
		{"start", cel.StringType}, {"name", cel.StringType}, {"exe", cel.StringType},
		{"enabled", cel.BoolType}, {"running", cel.BoolType}, {"replaced", cel.BoolType},
		{"args", cel.ListType(cel.StringType)}, {"config", cel.ListType(cel.StringType)},
		{"listen", cel.ListType(cel.ObjectType(typeListener))}, {"settings", settingsType},
		{fieldInUse, cel.BoolType}, {fieldUnderstood, cel.BoolType},
	},
}

// factVariables declares the CEL variable of every fact in the catalogue.
var factVariables = map[string]*cel.Type{
	model.FactOS:        cel.ObjectType(typeOS),
	model.FactPkg:       cel.MapType(cel.StringType, cel.ObjectType(typePackage)),
	model.FactUnit:      cel.MapType(cel.StringType, cel.ObjectType(typeUnit)),
	model.FactListeners: cel.ListType(cel.ObjectType(typeListener)),
	model.FactSSHD:      cel.MapType(cel.StringType, cel.StringType),
	model.FactNginx:     cel.ObjectType(typeNginx),
	model.FactKV:        cel.MapType(cel.StringType, cel.MapType(cel.StringType, cel.ListType(cel.StringType))),
	model.FactFile:      cel.MapType(cel.StringType, cel.ObjectType(typeFile)),
	model.FactSysctl:    cel.MapType(cel.StringType, cel.StringType),
	model.FactProc:      cel.MapType(cel.StringType, cel.ObjectType(typeProcess)),
	model.FactProduct:   cel.MapType(cel.StringType, cel.ObjectType(typeProduct)),

	model.FactKernel:     cel.ObjectType(typeKernel),
	model.FactKmod:       cel.MapType(cel.StringType, cel.ObjectType(typeModule)),
	model.FactIni:        cel.MapType(cel.StringType, settingsType),
	model.FactDirectives: cel.MapType(cel.StringType, settingsType),
	model.FactHTTPD:      cel.ObjectType(typeHTTPD),
	model.FactXMLConf:    cel.MapType(cel.StringType, settingsType),
	model.FactPHP:        cel.ObjectType(typePHP),
	model.FactJSONConf:   cel.MapType(cel.StringType, settingsType),
	model.FactYAMLConf:   cel.MapType(cel.StringType, settingsType),
	model.FactInstances:  cel.MapType(cel.StringType, cel.ObjectType(typeInstances)),
}

// isFactVariable reports whether name is one of the fact variables.
func isFactVariable(name string) bool {
	_, ok := factVariables[name]
	return ok
}

// factProvider adds the catalogue struct types to the default CEL type
// provider. A struct value is a map[string]any keyed by field name.
type factProvider struct {
	types.Provider
	fields map[string]map[string]*types.FieldType
	names  map[string][]string
}

func newFactProvider(base types.Provider) *factProvider {
	p := &factProvider{
		Provider: base,
		fields:   map[string]map[string]*types.FieldType{},
		names:    map[string][]string{},
	}
	for typeName, defs := range structDefs {
		p.fields[typeName] = map[string]*types.FieldType{}
		for _, def := range defs {
			field := def.name
			p.names[typeName] = append(p.names[typeName], field)
			p.fields[typeName][field] = &types.FieldType{
				Type: def.typ,
				IsSet: func(target any) bool {
					m, ok := target.(map[string]any)
					if !ok {
						return false
					}
					_, set := m[field]
					return set
				},
				GetFrom: func(target any) (any, error) {
					m, ok := target.(map[string]any)
					if !ok {
						return nil, fmt.Errorf("no such field: %s", field)
					}
					v, set := m[field]
					if !set {
						return nil, fmt.Errorf("no such field: %s", field)
					}
					return v, nil
				},
			}
		}
	}
	return p
}

func (p *factProvider) FindStructType(name string) (*types.Type, bool) {
	if _, ok := p.fields[name]; ok {
		return types.NewTypeTypeWithParam(types.NewObjectType(name)), true
	}
	return p.Provider.FindStructType(name)
}

func (p *factProvider) FindStructFieldNames(name string) ([]string, bool) {
	if names, ok := p.names[name]; ok {
		return names, true
	}
	return p.Provider.FindStructFieldNames(name)
}

func (p *factProvider) FindStructFieldType(name, field string) (*types.FieldType, bool) {
	if fields, ok := p.fields[name]; ok {
		ft, found := fields[field]
		return ft, found
	}
	return p.Provider.FindStructFieldType(name, field)
}

// NewValue refuses to build a fact struct. Facts come from collectors, never
// from an expression.
func (p *factProvider) NewValue(name string, fields map[string]ref.Val) ref.Val {
	if _, ok := p.fields[name]; ok {
		return types.NewErr("%s cannot be constructed in an expression", name)
	}
	return p.Provider.NewValue(name, fields)
}

var (
	envOnce   sync.Once
	sharedEnv *cel.Env
	envErr    error
)

// environment returns the one CEL environment every expression is compiled
// in. It holds the fact variables, the standard CEL library and the
// helpers, and nothing else: no extension library, no function that reads a
// file, the network, the clock or the process environment.
func environment() (*cel.Env, error) {
	envOnce.Do(func() {
		registry, err := types.NewRegistry()
		if err != nil {
			envErr = err
			return
		}
		opts := []cel.EnvOption{
			cel.CustomTypeAdapter(registry),
			cel.CustomTypeProvider(newFactProvider(registry)),
			cel.ParserRecursionLimit(parserRecursionLimit),
			cel.ParserExpressionSizeLimit(MaxExprLen),
			cel.Macros(append(instanceMacros(),
				cel.GlobalMacro("listening", 2, expandListening),
				cel.GlobalMacro("nginx_has", 1, expandNginxHas),
				cel.GlobalMacro("kmod_usable", 1, expandKmodUsable),
			)...),
			// The helper functions take the fact lists the macros pass
			// them. The checker has verified the argument types, and the
			// run-time values are plain maps, so the generated run-time
			// type guards are switched off.
			cel.Function(fnListening, decls.DisableTypeGuards(true), cel.Overload(overloadListening,
				[]*cel.Type{cel.ListType(cel.ObjectType(typeListener)), cel.StringType, cel.IntType},
				cel.BoolType, cel.FunctionBinding(listeningImpl))),
			cel.Function(fnNginxHas, decls.DisableTypeGuards(true), cel.Overload(overloadNginxHas,
				[]*cel.Type{cel.ListType(cel.ObjectType(typeDirective)), cel.StringType},
				cel.BoolType, cel.BinaryBinding(nginxHasImpl))),
			cel.Function(fnSetting, decls.DisableTypeGuards(true), cel.Overload(overloadSetting,
				[]*cel.Type{cel.ListType(cel.ObjectType(typeSetting)), cel.StringType},
				cel.StringType, cel.BinaryBinding(settingImpl))),
			cel.Function(fnSettingOn, decls.DisableTypeGuards(true), cel.Overload(overloadSettingOn,
				[]*cel.Type{cel.ListType(cel.ObjectType(typeSetting)), cel.BoolType},
				cel.BoolType, cel.BinaryBinding(settingOnImpl))),
			// vercmp is declared here and bound per program, because the
			// comparator is an option of each evaluation.
			cel.Function(fnVercmp, cel.Overload(overloadVercmp,
				[]*cel.Type{cel.StringType, cel.StringType, cel.StringType}, cel.IntType)),
		}
		for name, typ := range factVariables {
			opts = append(opts, cel.Variable(name, typ))
		}
		sharedEnv, envErr = cel.NewEnv(opts...)
	})
	return sharedEnv, envErr
}

// expandListening rewrites listening(proto, port) into a call that receives
// the listeners fact, so that the helper depends on the fact like any other
// expression does: it needs the listeners request and it is unknown when the
// listeners are unknown.
func expandListening(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	if args[0].Kind() == celast.LiteralKind {
		proto, ok := args[0].AsLiteral().(types.String)
		if !ok {
			return nil, eh.NewError(args[0].ID(), "listening: the protocol must be a string, \"tcp\" or \"udp\"")
		}
		if proto != "tcp" && proto != "udp" {
			return nil, eh.NewError(args[0].ID(), "listening: the protocol must be \"tcp\" or \"udp\"")
		}
	}
	if args[1].Kind() == celast.LiteralKind {
		port, ok := args[1].AsLiteral().(types.Int)
		if !ok {
			return nil, eh.NewError(args[1].ID(), "listening: the port must be an integer")
		}
		if port < 0 || port > 65535 {
			return nil, eh.NewError(args[1].ID(), "listening: the port must be between 0 and 65535")
		}
	}
	return eh.NewCall(fnListening, eh.NewIdent(model.FactListeners), args[0], args[1]), nil
}

// expandNginxHas rewrites nginx_has(name) into a call that receives
// nginx.directives.
func expandNginxHas(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	if args[0].Kind() == celast.LiteralKind {
		if _, ok := args[0].AsLiteral().(types.String); !ok {
			return nil, eh.NewError(args[0].ID(), "nginx_has: the directive name must be a string")
		}
	}
	directives := eh.NewSelect(eh.NewIdent(model.FactNginx), "directives")
	return eh.NewCall(fnNginxHas, directives, args[0]), nil
}

// listeningImpl is true when a socket listens on the protocol and port, on
// any address.
func listeningImpl(args ...ref.Val) ref.Val {
	if len(args) != 3 {
		return types.NewErr("listening: wrong number of arguments")
	}
	list, ok := args[0].(traits.Lister)
	if !ok {
		return types.MaybeNoSuchOverloadErr(args[0])
	}
	for it := list.Iterator(); it.HasNext() == types.True; {
		entry, ok := it.Next().(traits.Indexer)
		if !ok {
			return types.NewErr("listening: a listener is not a struct")
		}
		if entry.Get(types.String("proto")).Equal(args[1]) == types.True &&
			entry.Get(types.String("port")).Equal(args[2]) == types.True {
			return types.True
		}
	}
	return types.False
}

// nginxHasImpl is true when the parsed nginx configuration holds a directive
// with the given name, in any context.
func nginxHasImpl(directives, name ref.Val) ref.Val {
	list, ok := directives.(traits.Lister)
	if !ok {
		return types.MaybeNoSuchOverloadErr(directives)
	}
	for it := list.Iterator(); it.HasNext() == types.True; {
		entry, ok := it.Next().(traits.Indexer)
		if !ok {
			return types.NewErr("nginx_has: a directive is not a struct")
		}
		if entry.Get(types.String("name")).Equal(name) == types.True {
			return types.True
		}
	}
	return types.False
}

// vercmpBinding binds the vercmp helper to one comparator. A comparison that
// fails (unknown scheme, unparseable version) is a run-time error, which the
// evaluator reports as unknown.
func vercmpBinding(compare model.CompareFunc) *functions.Overload {
	return &functions.Overload{
		Operator: overloadVercmp,
		Function: func(args ...ref.Val) ref.Val {
			if len(args) != 3 {
				return types.NewErr("vercmp: wrong number of arguments")
			}
			scheme, ok1 := args[0].(types.String)
			a, ok2 := args[1].(types.String)
			b, ok3 := args[2].(types.String)
			if !ok1 || !ok2 || !ok3 {
				return types.NewErr("vercmp: arguments must be strings")
			}
			n, err := compare(string(scheme), string(a), string(b))
			if err != nil {
				return types.NewErr("vercmp: %v", err)
			}
			return types.Int(n)
		},
	}
}

// exprError is a compile-time problem with one expression. code is the lint
// issue code it maps to.
type exprError struct {
	code string
	msg  string
}

func (e *exprError) Error() string { return e.msg }

func exprErrorf(code, format string, args ...any) *exprError {
	return &exprError{code: code, msg: fmt.Sprintf(format, args...)}
}

// compiled is one expression after parsing, type-checking, static analysis
// and cost estimation.
type compiled struct {
	source  string
	ast     *cel.Ast
	refs    []factRef
	helpers []helperCall
	// secretReads are the keys of analysis.secretReads.
	secretReads []string
	// programs is what bindPrograms found.
	programs map[int64]string
	maxCost  uint64

	programOnce sync.Once
	program     cel.Program // bound to vercmp.Compare
	programErr  error
}

var compileCache sync.Map // expression text -> *compileResult

type compileResult struct {
	c   *compiled
	err *exprError
}

// compile parses and checks one expression. The result depends on the text
// alone, so it is cached for the life of the process.
func compile(source string) (*compiled, *exprError) {
	if cached, ok := compileCache.Load(source); ok {
		r := cached.(*compileResult)
		return r.c, r.err
	}
	c, err := compileUncached(source)
	compileCache.Store(source, &compileResult{c: c, err: err})
	return c, err
}

func compileUncached(source string) (*compiled, *exprError) {
	if strings.TrimSpace(source) == "" {
		return nil, exprErrorf(model.IssueCELCompile, "expression is empty")
	}
	if n := utf8.RuneCountInString(source); n > MaxExprLen {
		return nil, exprErrorf(model.IssueCELCompile, "expression has %d characters, the limit is %d", n, MaxExprLen)
	}
	env, err := environment()
	if err != nil {
		return nil, exprErrorf(model.IssueCELCompile, "CEL environment: %v", err)
	}
	ast, issues := env.Compile(source)
	if issues != nil && issues.Err() != nil {
		return nil, exprErrorf(model.IssueCELCompile, "%s", flattenCELError(issues.Err()))
	}
	if !ast.OutputType().IsExactType(cel.BoolType) {
		return nil, exprErrorf(model.IssueCELCompile, "expression must be a bool, it is %s", ast.OutputType())
	}
	c := &compiled{source: source, ast: ast, programs: bindPrograms(ast.NativeRep())}
	analysis, aerr := analyse(ast.NativeRep(), c.programs)
	if aerr != nil {
		return nil, aerr
	}
	c.refs, c.helpers, c.secretReads = analysis.refs, analysis.helpers, analysis.secretReads
	if analysis.nesting > MaxComprehensionNesting {
		return nil, exprErrorf(model.IssueCELCost,
			"comprehension macros are nested %d deep, the limit is %d", analysis.nesting, MaxComprehensionNesting)
	}
	estimate, err := env.EstimateCost(ast, staticEstimator{})
	if err != nil {
		return nil, exprErrorf(model.IssueCELCost, "cost cannot be estimated: %v", err)
	}
	c.maxCost = estimate.Max
	if estimate.Max > CostLimit {
		return nil, exprErrorf(model.IssueCELCost,
			"worst-case cost %s exceeds the limit of %d", formatCost(estimate.Max), CostLimit)
	}
	return c, nil
}

func formatCost(n uint64) string {
	if n > 1<<62 {
		return "is unbounded and"
	}
	return fmt.Sprintf("of %d", n)
}

// flattenCELError puts a multi-line CEL error on one line.
func flattenCELError(err error) string {
	lines := strings.Split(err.Error(), "\n")
	var keep []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Drop the source excerpt and the caret line under it.
		if line == "" || strings.HasPrefix(line, "|") {
			continue
		}
		keep = append(keep, line)
	}
	return strings.Join(keep, "; ")
}

// programFor returns a program for the expression with vercmp bound to
// compare. The program for the default comparator is built once.
func (c *compiled) programFor(compare model.CompareFunc) (cel.Program, error) {
	if compare == nil {
		c.programOnce.Do(func() {
			c.program, c.programErr = c.newProgram(vercmp.Compare)
		})
		return c.program, c.programErr
	}
	return c.newProgram(compare)
}

func (c *compiled) newProgram(compare model.CompareFunc) (cel.Program, error) {
	env, err := environment()
	if err != nil {
		return nil, err
	}
	return env.Program(c.ast,
		cel.EvalOptions(cel.OptPartialEval),
		cel.CostLimit(CostLimit),
		cel.CostTracking(runtimeEstimator{}),
		cel.InterruptCheckFrequency(100),
		cel.Functions(vercmpBinding(compare)),
	)
}

// isCostLimitError reports whether err is the CEL run-time error for an
// evaluation that was stopped at the cost limit.
func isCostLimitError(err error) bool {
	var cancelled interpreter.EvalCancelledError
	if errors.As(err, &cancelled) {
		return cancelled.Cause == interpreter.CostLimitExceeded
	}
	return err != nil && strings.Contains(err.Error(), "cost limit exceeded")
}

// factSizes bounds the size of every variable-length fact for the static
// cost estimate. The key is the path the CEL estimator reports: a variable,
// then field names, "@items", "@keys" and "@values". These are the sizes the
// engine is designed for. A target that exceeds them is still protected by
// the run-time limit.
var factSizes = map[string]uint64{
	"listeners":                           1024,
	"nginx.directives":                    8192,
	"nginx.directives.@items.args":        64,
	"nginx.modules":                       256,
	"pkg":                                 20000,
	"sshd":                                512,
	"sshd.@values":                        4096,
	"sysctl.@values":                      4096,
	"kv.@values":                          4096,
	"kv.@values.@values":                  256,
	"kv.@values.@values.@items":           1024,
	"nginx.directives.@items.args.@items": 1024,
	"nginx.directives.@items.blocks":      16,
	"nginx.named":                         512,
	"nginx.named.@values":                 maxSettings,
	"nginx.named.@values.@items.args":     64,
	"nginx.named.@values.@items.blocks":   16,
	"kernel.args":                         64,
	"kernel.args.@values":                 64,
	"kmod":                                64,
	"httpd.modules":                       256,
	"php.sapis":                           32,

	"instances":                                    maxInstances,
	"instances.@values.@list":                      maxInstances,
	"instances.@values.@list.@items.args":          64,
	"instances.@values.@list.@items.config":        8,
	"instances.@values.@list.@items.listen":        64,
	"instances.@values.@list.@items.exe":           512,
	"instances.@values.@list.@items.args.@items":   512,
	"instances.@values.@list.@items.config.@items": 512,
}

// maxSettings is the number of places one key is expected to be set in, for
// the static cost estimate.
const maxSettings = 256

// settingsSize bounds the parts of a group of settings, wherever the group
// stands: ini[path], httpd.directives, php.sapis[i].settings. rest is what
// follows the group in the path of the CEL estimator.
func settingsSize(path []string) (uint64, bool) {
	skip, ok := map[string]int{
		model.FactIni: 2, model.FactDirectives: 2, model.FactXMLConf: 2, model.FactJSONConf: 2,
		model.FactYAMLConf: 2, model.FactHTTPD: 2, model.FactPHP: 4, model.FactInstances: 5,
	}[path[0]]
	if !ok || len(path) < skip || path[0] == model.FactHTTPD && path[1] != "directives" ||
		path[0] == model.FactPHP && path[3] != "settings" || path[0] == model.FactInstances && path[4] != "settings" {
		return 0, false
	}
	switch rest := strings.Join(path[skip:], "."); rest {
	case "":
		return model.MaxKeys, true
	case "@values":
		if path[0] == model.FactInstances {
			return maxInstanceSettings, true
		}
		return maxSettings, true
	case "@values.@items.args":
		return 64, true
	case "@values.@items.blocks":
		return 16, true
	case "@values.@items.value", "@values.@items.args.@items":
		return 512, true
	}
	return defaultStringSize, true
}

// Default bounds for paths not listed in factSizes.
const (
	defaultStringSize = 256
	defaultMapSize    = 64
	defaultListSize   = 1024
)

// staticEstimator gives the CEL cost estimator the size bounds of the facts
// and the cost of the helper functions.
type staticEstimator struct{}

func (staticEstimator) EstimateSize(element checker.AstNode) *checker.SizeEstimate {
	path := element.Path()
	if len(path) == 0 || !isFactVariable(path[0]) {
		return nil
	}
	if max, ok := factSizes[strings.Join(path, ".")]; ok {
		return &checker.SizeEstimate{Min: 0, Max: max}
	}
	if max, ok := settingsSize(path); ok {
		return &checker.SizeEstimate{Min: 0, Max: max}
	}
	switch element.Type().Kind() {
	case types.StringKind, types.BytesKind:
		return &checker.SizeEstimate{Min: 0, Max: defaultStringSize}
	case types.MapKind:
		return &checker.SizeEstimate{Min: 0, Max: defaultMapSize}
	case types.ListKind:
		return &checker.SizeEstimate{Min: 0, Max: defaultListSize}
	}
	return nil
}

func (staticEstimator) EstimateCallCost(function, overloadID string, target *checker.AstNode, args []checker.AstNode) *checker.CallEstimate {
	switch overloadID {
	case overloadListening:
		// One comparison of protocol and port per listener.
		return &checker.CallEstimate{CostEstimate: checker.CostEstimate{Min: 1, Max: 2 * factSizes["listeners"]}}
	case overloadNginxHas:
		// One name comparison per directive.
		return &checker.CallEstimate{CostEstimate: checker.CostEstimate{Min: 1, Max: 2 * factSizes["nginx.directives"]}}
	case overloadSetting, overloadSettingOn:
		// One look at each place that sets the key. The size is that of the
		// text setting() returns.
		return &checker.CallEstimate{
			CostEstimate: checker.CostEstimate{Min: 1, Max: 2 * maxSettings},
			ResultSize:   &checker.SizeEstimate{Min: 0, Max: 1024},
		}
	case overloadVercmp:
		// Linear in the two versions, which are at most 256 bytes each.
		return &checker.CallEstimate{CostEstimate: checker.CostEstimate{Min: 1, Max: 64}}
	case overloads.Matches, overloads.MatchesString:
		// matches(text, pattern) or text.matches(pattern).
		if target == nil && len(args) == 2 {
			target, args = &args[0], args[1:]
		}
		if target == nil || len(args) != 1 {
			return nil
		}
		pattern, ok := literalString(args[0].Expr())
		size := staticEstimator{}.EstimateSize(*target)
		if !ok || size == nil {
			return nil
		}
		return &checker.CallEstimate{CostEstimate: checker.CostEstimate{Min: 1, Max: matchCost(size.Max, pattern)}}
	}
	return nil
}

// matchCost is the price of matching a text of n bytes against a pattern. An
// RE2 match takes time in proportion to the length of the text times the
// size of the compiled program. CEL's own price uses the length of the
// pattern text, which is about the same for a pattern without repeat counts.
func matchCost(n uint64, pattern string) uint64 {
	size, err := regexSize(pattern)
	if err != nil {
		size = MaxRegexProg
	}
	return 1 + n*uint64(max(size, len(pattern)))/40
}

var regexSizes sync.Map // pattern -> int

// regexSize returns the number of instructions a pattern compiles to.
func regexSize(pattern string) (int, error) {
	if n, ok := regexSizes.Load(pattern); ok {
		return n.(int), nil
	}
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0, err
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return 0, err
	}
	regexSizes.Store(pattern, len(prog.Inst))
	return len(prog.Inst), nil
}

// runtimeEstimator charges the helper functions for the work they really do.
type runtimeEstimator struct{}

func (runtimeEstimator) CallCost(function, overloadID string, args []ref.Val, result ref.Val) *uint64 {
	var cost uint64
	switch overloadID {
	case overloadListening, overloadNginxHas, overloadSetting, overloadSettingOn:
		cost = 1
		if len(args) > 0 {
			if sizer, ok := args[0].(traits.Sizer); ok {
				if n, ok := sizer.Size().(types.Int); ok && n > 0 {
					cost += 2 * uint64(n)
				}
			}
		}
	case overloadVercmp:
		cost = 64
	case overloads.Matches, overloads.MatchesString:
		if len(args) != 2 {
			return nil
		}
		text, ok1 := args[0].(types.String)
		pattern, ok2 := args[1].(types.String)
		if !ok1 || !ok2 {
			return nil
		}
		cost = matchCost(uint64(len(text)), string(pattern))
	default:
		return nil
	}
	return &cost
}
