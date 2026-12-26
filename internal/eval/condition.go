package eval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"

	"provaset/internal/model"
)

// truth is a three-valued (Kleene) result.
type truth int

const (
	isFalse truth = iota
	isTrue
	isUnknown
)

func (t truth) String() string {
	switch t {
	case isTrue:
		return "true"
	case isFalse:
		return "false"
	}
	return "unknown"
}

// outcome is the result of one expression on one target.
type outcome struct {
	value truth
	// missing lists the canonical paths an unknown value depended on,
	// sorted: the unknown facts, or, after a run-time error, the facts that
	// the failing part of the expression read. Empty when the value is
	// known. An unknown value with nothing here comes from an expression
	// that failed without reading any fact.
	missing []string
	// reason is the run-time error that made the value unknown, for example
	// a key that is not in a known map. Empty otherwise.
	reason string
	// cost is what CEL counted.
	cost uint64
}

// unknownSpec is one unknown path, split into the CEL variable and the
// literal qualifiers it covers.
type unknownSpec struct {
	path  string
	fact  string
	quals []string
}

// specFor turns a canonical unknown path into the variable and qualifiers
// it stands for. A path that is not canonical but starts with a fact name
// makes the whole fact unknown, which is the cautious reading.
func specFor(path string) (unknownSpec, bool) {
	ref, ok := model.ParseUnknownPath(path)
	if !ok {
		fact, _, _ := strings.Cut(path, ".")
		if !isFactVariable(fact) {
			return unknownSpec{}, false
		}
		return unknownSpec{path: path, fact: fact}, true
	}
	spec := unknownSpec{path: path, fact: ref.Fact}
	switch ref.Fact {
	case model.FactNginx:
		if ref.Field != "" {
			spec.quals = []string{ref.Field}
		}
	case model.FactUnit, model.FactKmod:
		spec.quals = []string{ref.Param, ref.Field}
	case model.FactKernel, model.FactHTTPD, model.FactIni, model.FactDirectives, model.FactXMLConf,
		model.FactJSONConf, model.FactYAMLConf:
		for _, q := range []string{ref.Param, ref.Field, ref.Key} {
			if q != "" {
				spec.quals = append(spec.quals, q)
			}
		}
	case model.FactKV, model.FactFile, model.FactSysctl, model.FactProc, model.FactProduct:
		spec.quals = []string{ref.Param}
	case model.FactInstances:
		spec.quals = []string{ref.Param}
		if ref.Field != "" {
			spec.quals = append(spec.quals, fieldComplete)
		}
	}
	return spec, true
}

// overlaps reports whether an unknown covers a read, or the read covers the
// unknown: one qualifier list is a prefix of the other. Reading the whole
// of unit["x"] touches the unknown unit.x.active, and reading nginx.version
// touches the unknown nginx.
func (s unknownSpec) overlaps(fact string, quals []string) bool {
	if s.fact != fact {
		return false
	}
	n := min(len(s.quals), len(quals))
	for i := 0; i < n; i++ {
		if quals[i] != "*" && s.quals[i] != quals[i] {
			return false
		}
	}
	return true
}

func (s unknownSpec) pattern() *cel.AttributePatternType {
	p := cel.AttributePattern(s.fact)
	for _, q := range s.quals {
		p = p.QualString(q)
	}
	return p
}

// implicitUnknown returns the canonical unknown paths of what the reference
// reads and the facts do not hold. This is the rule "a fact that was not
// collected is unknown": a nil group, a unit, file, kv path, sysctl key or
// process with no entry, a unit field that is nil, an nginx version that is
// empty.
//
// Two groups are different. pkg and product list what is installed, so a
// name that is missing from a collected group is known to be absent.
func implicitUnknown(f *model.Facts, r factRef) []string {
	key := ""
	if len(r.quals) > 0 {
		key = r.quals[0]
	}
	field := ""
	if len(r.quals) > 1 {
		field = r.quals[1]
	}
	switch r.fact {
	case model.FactOS:
		if f.OS == nil {
			return []string{model.UnknownOS}
		}
	case model.FactPkg:
		if f.Pkg == nil {
			return []string{model.UnknownPkg}
		}
	case model.FactListeners:
		if f.Listeners == nil {
			return []string{model.UnknownListeners}
		}
	case model.FactSSHD:
		if f.SSHD == nil {
			return []string{model.UnknownSSHD}
		}
	case model.FactNginx:
		if f.Nginx == nil {
			return []string{model.UnknownNginx}
		}
		var out []string
		if (key == "" || key == "version") && f.Nginx.Version == "" {
			out = append(out, model.UnknownNginxVersion)
		}
		if (key == "" || key == "modules") && f.Nginx.Modules == nil {
			out = append(out, model.UnknownNginxModules)
		}
		if (key == "" || key == "directives" || key == "named") && f.Nginx.Directives == nil {
			return []string{model.UnknownNginx}
		}
		return out
	case model.FactUnit:
		u, ok := f.Unit[key]
		var out []string
		if (field == "" || field == "enabled") && (!ok || u.Enabled == nil) {
			out = append(out, model.UnknownUnitEnabled(key))
		}
		if (field == "" || field == "active") && (!ok || u.Active == nil) {
			out = append(out, model.UnknownUnitActive(key))
		}
		return out
	case model.FactKV:
		if _, ok := f.KV[key]; !ok {
			return []string{model.UnknownKV(key)}
		}
	case model.FactFile:
		if _, ok := f.File[key]; !ok {
			return []string{model.UnknownFile(key)}
		}
	case model.FactSysctl:
		if _, ok := f.Sysctl[key]; !ok {
			return []string{model.UnknownSysctl(key)}
		}
	case model.FactProc:
		if _, ok := f.Proc[key]; !ok {
			return []string{model.UnknownProc(key)}
		}
	case model.FactProduct:
		if f.Product == nil {
			return []string{model.UnknownProduct(key)}
		}
	case model.FactInstances:
		return implicitUnknownInstances(f, key)
	default:
		return implicitUnknownSettings(f, r)
	}
	return nil
}

// session evaluates the expressions of one detection against one target.
type session struct {
	facts   *model.Facts
	compare model.CompareFunc // nil means the default comparator
	listed  []unknownSpec     // from facts.Unknown
	used    map[string]bool   // fact variables the expressions read
	// pkgNames lists the packages the expressions name. Nil when one of them
	// reads the inventory as a whole.
	pkgNames []string
	data     map[string]any // activation values, built on first use
}

// newSession prepares the evaluation of the given expressions. Only the
// fact groups they read are converted for CEL, so a detection that never
// reads pkg does not pay for the package inventory.
func newSession(facts *model.Facts, compare model.CompareFunc, exprs ...*compiled) *session {
	s := &session{facts: facts, compare: compare, used: map[string]bool{}, pkgNames: []string{}}
	for _, path := range facts.UnknownPaths() {
		if spec, ok := specFor(path); ok {
			s.listed = append(s.listed, spec)
		}
	}
	for _, c := range exprs {
		if c == nil {
			continue
		}
		for _, r := range c.refs {
			s.used[r.fact] = true
			if r.fact != model.FactPkg {
				continue
			}
			if len(r.quals) == 0 {
				s.pkgNames = nil
			} else if s.pkgNames != nil {
				s.pkgNames = append(s.pkgNames, r.quals[0])
			}
		}
	}
	return s
}

// unknownsFor returns every unknown that can affect the expression: the
// listed unknowns that overlap something the expression reads, and the
// unknowns implied by reads of facts that were not collected.
//
// Unknowns the expression does not read are left out on purpose. The test
// "nginx" in product reads the product map as a whole, and must not become
// unknown because product.httpd is.
func (s *session) unknownsFor(c *compiled) []unknownSpec {
	var out []unknownSpec
	seen := map[string]bool{}
	for _, spec := range s.listed {
		for _, r := range c.refs {
			if spec.overlaps(r.fact, r.quals) {
				seen[spec.path] = true
				out = append(out, spec)
				break
			}
		}
	}
	listed := len(out)
	for _, r := range c.refs {
		for _, path := range implicitUnknown(s.facts, r) {
			if seen[path] {
				continue
			}
			seen[path] = true
			spec, ok := specFor(path)
			if !ok {
				continue
			}
			// A listed unknown that already covers the path says it all:
			// "nginx" covers "nginx.version".
			covered := false
			for _, l := range out[:listed] {
				if l.fact == spec.fact && len(l.quals) <= len(spec.quals) && l.overlaps(spec.fact, spec.quals) {
					covered = true
					break
				}
			}
			if !covered {
				out = append(out, spec)
			}
		}
	}
	return out
}

// eval evaluates one compiled expression with three-valued logic.
//
// The facts are handed to CEL as a partial activation: every unknown path
// becomes an unknown attribute pattern. CEL then gives exactly the Kleene
// behaviour the contract asks for: "true || unknown" is true, "false &&
// unknown" is false, and any other operation on an unknown is unknown and
// remembers which attribute it came from.
//
// A run-time error (a key that is not in a known map, a string that is not
// a number, a version vercmp cannot parse) also makes the result unknown,
// with the error text as the reason and the facts the failing part read as
// the missing paths. It never makes it false. The only
// error eval returns is the cost limit: that is a failure of the
// evaluation, not a property of the target.
//
// ctx stops an evaluation that runs too long, which is an error too.
func (s *session) eval(ctx context.Context, c *compiled) (outcome, error) {
	program, err := c.programFor(s.compare)
	if err != nil {
		return outcome{}, fmt.Errorf("expression %q: %w", c.source, err)
	}
	unknowns := s.unknownsFor(c)
	patterns := make([]*cel.AttributePatternType, len(unknowns))
	for i, spec := range unknowns {
		patterns[i] = spec.pattern()
	}
	vars, err := cel.PartialVars(s.activation(), patterns...)
	if err != nil {
		return outcome{}, fmt.Errorf("expression %q: %w", c.source, err)
	}
	val, details, err := program.ContextEval(ctx, vars)
	var cost uint64
	if details != nil {
		if n := details.ActualCost(); n != nil {
			cost = *n
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return outcome{}, fmt.Errorf("expression %q was stopped: %w", c.source, context.Cause(ctx))
		}
		if isCostLimitError(err) {
			return outcome{}, fmt.Errorf("expression %q exceeded the cost limit of %d", c.source, CostLimit)
		}
		return outcome{value: isUnknown, missing: c.failedReads(err), reason: err.Error(), cost: cost}, nil
	}
	if unk, ok := val.(*types.Unknown); ok {
		missing := missingPaths(unk, unknowns)
		if len(missing) == 0 {
			// CEL did not say where the unknown came from. Every unknown
			// the expression reads is then a candidate.
			for _, spec := range unknowns {
				missing = append(missing, spec.path)
			}
			missing = sortedUnique(missing)
		}
		return outcome{value: isUnknown, missing: missing, cost: cost}, nil
	}
	switch val {
	case types.True:
		return outcome{value: isTrue, cost: cost}, nil
	case types.False:
		return outcome{value: isFalse, cost: cost}, nil
	}
	if cerr, ok := val.(*types.Err); ok {
		return outcome{value: isUnknown, missing: c.failedReads(cerr), reason: cerr.String(), cost: cost}, nil
	}
	return outcome{}, fmt.Errorf("expression %q returned %s, not a bool", c.source, val.Type().TypeName())
}

// failedReads returns the canonical paths of the facts that the failing part
// of an expression read, sorted. err is the run-time error CEL returned.
//
// CEL labels an error with the id of the syntax node that produced it. The
// facts read below that node are the answer. When there are none, for
// example because the node only uses a comprehension variable, the search
// widens to the enclosing nodes. An error without a usable label names every
// fact the expression reads. The result is empty only for an expression that
// reads no fact at all.
func (c *compiled) failedReads(err error) []string {
	refs := c.refs
	var cerr *types.Err
	// The "no such overload" error is one shared value whose label belongs
	// to whichever expression failed first in this process.
	if errors.As(err, &cerr) && cerr != types.NoSuchOverloadErr() {
		root := celast.NavigateAST(c.ast.NativeRep())
		found := celast.MatchDescendants(root, func(e celast.NavigableExpr) bool { return e.ID() == cerr.NodeID() })
		if len(found) > 0 {
			node, ok := found[0], true
			for ok {
				w := &walker{ast: c.ast.NativeRep(), out: &analysis{}, programs: c.programs}
				w.walk(node, 0)
				if len(w.out.refs) > 0 {
					refs = w.out.refs
					break
				}
				node, ok = node.Parent()
			}
		}
	}
	var out []string
	for _, r := range refs {
		out = append(out, r.canonical()...)
	}
	return sortedUnique(out)
}

// missingPaths maps the attribute trails of an unknown CEL value back to
// canonical unknown paths.
func missingPaths(unk *types.Unknown, unknowns []unknownSpec) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range unk.IDs() {
		trails, _ := unk.GetAttributeTrails(id)
		for _, trail := range trails {
			var quals []string
			for _, q := range trail.QualifierPath() {
				quals = append(quals, fmt.Sprint(q))
			}
			for _, spec := range unknowns {
				if spec.overlaps(trail.Variable(), quals) && !seen[spec.path] {
					seen[spec.path] = true
					out = append(out, spec.path)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// activation returns the fact values as CEL sees them: one entry per fact
// group that was collected and that an expression of this session reads.
// Struct facts are map[string]any keyed by field name. A part that is
// unknown is simply left out. Nothing reads it, because its unknown pattern
// matches first.
func (s *session) activation() map[string]any {
	if s.data != nil {
		return s.data
	}
	f := s.facts
	data := map[string]any{}
	if f.OS != nil && s.used[model.FactOS] {
		data[model.FactOS] = map[string]any{
			"id": f.OS.ID, "version_id": f.OS.VersionID, "family": f.OS.Family, "pretty_name": f.OS.PrettyName,
		}
	}
	if f.Pkg != nil && s.used[model.FactPkg] {
		data[model.FactPkg] = pkgMap(f.Pkg, s.pkgNames)
	}
	if f.Unit != nil && s.used[model.FactUnit] {
		units := make(map[string]any, len(f.Unit))
		for name, u := range f.Unit {
			entry := map[string]any{}
			if u.Enabled != nil {
				entry["enabled"] = *u.Enabled
			}
			if u.Active != nil {
				entry["active"] = *u.Active
			}
			units[name] = entry
		}
		data[model.FactUnit] = units
	}
	if f.Listeners != nil && s.used[model.FactListeners] {
		list := make([]any, len(f.Listeners))
		for i, l := range f.Listeners {
			list[i] = map[string]any{
				"proto": l.Proto, "address": l.Address, "port": int64(l.Port), "process": l.Process,
			}
		}
		data[model.FactListeners] = list
	}
	if f.SSHD != nil && s.used[model.FactSSHD] {
		data[model.FactSSHD] = f.SSHD
	}
	if f.Nginx != nil && s.used[model.FactNginx] {
		nginx := map[string]any{}
		if f.Nginx.Version != "" {
			nginx["version"] = f.Nginx.Version
		}
		if f.Nginx.Modules != nil {
			nginx["modules"] = f.Nginx.Modules
		}
		if f.Nginx.Directives != nil {
			list := make([]any, len(f.Nginx.Directives))
			for i, d := range f.Nginx.Directives {
				args := d.Args
				if args == nil {
					args = []string{}
				}
				entry := map[string]any{"name": d.Name, "args": args, "context": d.Context}
				addBlock(entry, d.Context != "main", d.Block, d.Blocks)
				list[i] = entry
			}
			nginx["directives"] = list
			nginx["named"] = directivesByName(f.Nginx.Directives, list)
		}
		data[model.FactNginx] = nginx
	}
	if f.KV != nil && s.used[model.FactKV] {
		kv := make(map[string]any, len(f.KV))
		for path, keys := range f.KV {
			entry := make(map[string]any, len(keys))
			for k, tokens := range keys {
				switch {
				case len(tokens) == 1 && tokens[0] == model.KVAmbiguous:
					entry[k] = types.NewErr("%s sets %q in more than one section: read \"section.key\" instead", path, k)
				case tokens == nil:
					entry[k] = []string{}
				default:
					entry[k] = tokens
				}
			}
			kv[path] = entry
		}
		data[model.FactKV] = kv
	}
	if f.File != nil && s.used[model.FactFile] {
		files := make(map[string]any, len(f.File))
		for path, file := range f.File {
			files[path] = map[string]any{"exists": file.Exists, "mode": file.Mode, "size": file.Size}
		}
		data[model.FactFile] = files
	}
	if f.Sysctl != nil && s.used[model.FactSysctl] {
		data[model.FactSysctl] = f.Sysctl
	}
	if f.Proc != nil && s.used[model.FactProc] {
		procs := make(map[string]any, len(f.Proc))
		for name, p := range f.Proc {
			procs[name] = map[string]any{"running": p.Running}
		}
		data[model.FactProc] = procs
	}
	if f.Product != nil && s.used[model.FactProduct] {
		products := make(map[string]any, len(f.Product))
		for name, p := range f.Product {
			products[name] = map[string]any{"version": p.Version}
		}
		data[model.FactProduct] = products
	}
	s.addSettingFacts(data)
	s.addInstances(data)
	s.data = data
	return data
}

// pkgMap exposes the package inventory to expressions: the named packages, or
// all of them when names is nil. An inventory can hold tens of thousands of
// packages, and most expressions ask about one. source and source_version are
// filled with their effective values, so an expression never sees an empty
// source_version for a package whose source and binary versions are the same.
func pkgMap(pkgs map[string]model.PkgFact, names []string) map[string]any {
	out := map[string]any{}
	add := func(name string, p model.PkgFact) {
		out[name] = map[string]any{
			"version":        p.Version,
			"source":         p.EffectiveSource(name),
			"source_version": p.EffectiveSourceVersion(),
			"manager":        p.Manager,
			"arch":           p.Arch,
		}
	}
	if names != nil {
		for _, name := range names {
			if p, ok := pkgs[name]; ok {
				add(name, p)
			}
		}
		return out
	}
	for name, p := range pkgs {
		add(name, p)
	}
	return out
}
