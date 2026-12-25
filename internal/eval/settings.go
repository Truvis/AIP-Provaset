package eval

import (
	"fmt"
	"slices"
	"strings"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"

	"provaset/internal/model"
)

// This file has the evaluator side of the facts of docs/COVERAGE.md section 3.
//
// The facts ini, directives, httpd, xmlconf, php, jsonconf and yamlconf hold
// settings: a map from each key that was asked for to the places that set
// it. Three rules keep a mistake from turning into "not exposed":
//
//   - A key that was not asked for is an error when it is read or tested with
//     "in", so the result is unknown. It is never "not set".
//   - The value of a secret is an error when it is read. A comparison with it
//     is unknown and never false.
//   - A place inside a block whose number is not given has no number, so that
//     two such places never look as if they shared a block.

// isSettingsFact reports whether the fact holds settings.
func isSettingsFact(fact string) bool { return model.UsesKeys(fact) }

// settingKey returns the key of a group of settings that the reference reads,
// or "".
func (r factRef) settingKey() string {
	switch r.fact {
	case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		if len(r.quals) > 1 {
			return r.quals[1]
		}
	case model.FactHTTPD:
		if len(r.quals) > 1 && r.quals[0] == "directives" {
			return r.quals[1]
		}
	case model.FactPHP:
		if len(r.quals) > 1 && r.quals[0] == "settings" {
			return r.quals[1]
		}
	case model.FactInstances:
		if len(r.quals) > 2 && r.quals[1] == "settings" {
			return r.quals[2]
		}
	}
	return ""
}

// checkSettingsKey refuses a reference that reads settings without naming the
// key as a literal: neither the lint nor the collector could know what is
// asked for.
func (r factRef) checkSettingsKey() error {
	switch r.fact {
	case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		if len(r.quals) < 2 {
			return fmt.Errorf("%s[%q] must be followed by a literal key: only the settings named in requires are collected", r.fact, r.quals[0])
		}
	case model.FactHTTPD:
		if len(r.quals) == 0 || r.quals[0] == "directives" && len(r.quals) < 2 {
			return fmt.Errorf("httpd.directives must be followed by a literal directive name: only the directives named in requires are collected")
		}
	case model.FactKernel:
		if len(r.quals) == 0 || r.quals[0] == "args" && len(r.quals) < 2 {
			return fmt.Errorf("kernel.args must be followed by the literal name of a boot argument")
		}
		if r.quals[0] == "args" && !model.IsKernelArg(r.quals[1]) {
			return fmt.Errorf("the kernel fact does not tell about the boot argument %q (write \"_\" for \"-\")", r.quals[1])
		}
	}
	return nil
}

// canonicalSettings returns the canonical unknown paths of a reference to a
// fact of this file. key and field are its first two qualifiers.
func (r factRef) canonicalSettings(key, field string) []string {
	switch r.fact {
	case model.FactKernel:
		if key != "" {
			return []string{model.FactKernel + "." + key}
		}
		return []string{model.UnknownKernel}
	case model.FactKmod:
		if field != "" {
			return []string{model.UnknownKmod(key, field)}
		}
		var out []string
		for _, f := range model.KmodFields() {
			out = append(out, model.UnknownKmod(key, f))
		}
		return out
	case model.FactHTTPD:
		switch key {
		case "version":
			return []string{model.UnknownHTTPDVersion}
		case "modules":
			return []string{model.UnknownHTTPDModules}
		}
		if k := r.settingKey(); k != "" {
			return []string{model.UnknownHTTPDDirective(k)}
		}
		return []string{model.UnknownHTTPD}
	}
	if k := r.settingKey(); k != "" {
		return []string{model.UnknownConfKey(r.fact, key, k)}
	}
	return []string{model.UnknownConf(r.fact, key)}
}

// implicitUnknownSettings is implicitUnknown for the facts of this file.
func implicitUnknownSettings(f *model.Facts, r factRef) []string {
	key, field := "", ""
	if len(r.quals) > 0 {
		key = r.quals[0]
	}
	if len(r.quals) > 1 {
		field = r.quals[1]
	}
	switch r.fact {
	case model.FactKernel:
		k := f.Kernel
		if k == nil {
			return []string{model.UnknownKernel}
		}
		missing := map[string]bool{
			"release": k.Release == "", "package": k.Package == "", "package_version": k.PackageVersion == "",
			"newer_installed": k.NewerInstalled == nil, "args": k.Args == nil,
		}
		if missing[key] {
			return r.canonical()
		}
	case model.FactKmod:
		m, ok := f.Kmod[key]
		var out []string
		for _, name := range model.KmodFields() {
			if (field == "" || field == name) && (!ok || m.Field(name) == nil) {
				out = append(out, model.UnknownKmod(key, name))
			}
		}
		return out
	case model.FactHTTPD:
		h := f.HTTPD
		if h == nil {
			return []string{model.UnknownHTTPD}
		}
		_, asked := h.Directives[r.settingKey()]
		if key == "version" && h.Version == "" || key == "modules" && h.Modules == nil || key == "directives" && !asked {
			return r.canonical()
		}
	case model.FactPHP:
		if f.PHP == nil {
			return []string{model.UnknownPHP}
		}
		if k := r.settingKey(); k != "" {
			for _, s := range f.PHP.SAPIs {
				if _, asked := s.Settings[k]; !asked {
					return []string{model.UnknownPHP}
				}
			}
		}
	case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		settings, ok := f.ConfByFact(r.fact)[key]
		if !ok {
			return []string{model.UnknownConf(r.fact, key)}
		}
		if k := r.settingKey(); k != "" {
			if _, asked := settings[k]; !asked {
				return []string{model.UnknownConfKey(r.fact, key, k)}
			}
		}
	}
	return nil
}

// addSettingFacts adds the facts of this file to the activation.
func (s *session) addSettingFacts(data map[string]any) {
	f := s.facts
	if k := f.Kernel; k != nil && s.used[model.FactKernel] {
		kernel := map[string]any{}
		for name, v := range map[string]string{"release": k.Release, "package": k.Package, "package_version": k.PackageVersion} {
			if v != "" {
				kernel[name] = v
			}
		}
		if k.NewerInstalled != nil {
			kernel["newer_installed"] = *k.NewerInstalled
		}
		if k.Args != nil {
			args := newAskedMap("the kernel fact does not tell about the boot argument %q")
			for _, name := range model.KernelArgs() {
				values, set := k.Args[name]
				args.put(name, values, set)
			}
			kernel["args"] = args.value()
		}
		data[model.FactKernel] = kernel
	}
	if f.Kmod != nil && s.used[model.FactKmod] {
		modules := make(map[string]any, len(f.Kmod))
		for name, m := range f.Kmod {
			entry := map[string]any{}
			for _, field := range model.KmodFields() {
				if v := m.Field(field); v != nil {
					entry[field] = *v
				}
			}
			modules[name] = entry
		}
		data[model.FactKmod] = modules
	}
	for _, fact := range []string{model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf} {
		byPath := f.ConfByFact(fact)
		if byPath == nil || !s.used[fact] {
			continue
		}
		files := make(map[string]any, len(byPath))
		for path, settings := range byPath {
			files[path] = settingsValue(settings)
		}
		data[fact] = files
	}
	if h := f.HTTPD; h != nil && s.used[model.FactHTTPD] {
		httpd := map[string]any{}
		if h.Version != "" {
			httpd["version"] = h.Version
		}
		if h.Modules != nil {
			httpd["modules"] = h.Modules
		}
		if h.Directives != nil {
			httpd["directives"] = settingsValue(h.Directives)
		}
		data[model.FactHTTPD] = httpd
	}
	if f.PHP != nil && s.used[model.FactPHP] {
		sapis := make([]any, len(f.PHP.SAPIs))
		for i, sapi := range f.PHP.SAPIs {
			sapis[i] = map[string]any{
				"name": sapi.Name, "pool": sapi.Pool, "version": sapi.Version, "settings": settingsValue(sapi.Settings),
			}
		}
		data[model.FactPHP] = map[string]any{"sapis": sapis}
	}
}

// settingsValue converts one group of settings for CEL.
func settingsValue(settings model.Settings) ref.Val {
	m := newAskedMap("the setting %q was not asked for in requires")
	fillSettings(m, settings)
	return m.value()
}

func fillSettings(m *askedMap, settings model.Settings) {
	for key, places := range settings {
		list := make([]any, len(places))
		for i, p := range places {
			entry := map[string]any{"context": p.Context}
			if p.Redacted {
				entry["value"] = types.NewErr("the value of %q is a secret and is not collected", key)
				entry["args"] = entry["value"]
			} else {
				entry["value"], entry["args"] = p.Value, settingArgs(p)
			}
			addBlock(entry, p.Context != "", p.Block, p.Blocks)
			list[i] = entry
		}
		m.put(key, list, len(places) > 0)
	}
}

// settingArgs returns the parts of a value: those the collector gave, else
// the words between white space and commas.
func settingArgs(p model.Setting) []string {
	if p.Args != nil {
		return p.Args
	}
	args := strings.FieldsFunc(p.Value, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
	if args == nil {
		return []string{}
	}
	return args
}

// addBlock sets the block numbers of a place. A place inside a block without
// a number (a facts document written by hand or by an older engine) gets
// none, and reading it is an error.
func addBlock(entry map[string]any, inBlock bool, block int, blocks []int) {
	if inBlock && block == 0 {
		return
	}
	entry["block"] = int64(block)
	list := make([]int64, len(blocks))
	for i, b := range blocks {
		list[i] = int64(b)
	}
	if len(list) == 0 && block != 0 {
		list = []int64{int64(block)}
	}
	entry["blocks"] = list
}

// askedMap is a CEL map that knows which keys were asked for. "in" is true
// for a key that is set. Reading a key that is not set gives an empty list. A
// key that was not asked for is an error either way.
type askedMap struct {
	traits.Mapper
	set    map[string]bool // every key that was asked for: whether it is set
	values map[string]any
	reason string // of the error, with one %q for the key
	open   bool   // every key counts as asked for
	// why holds the keys that were asked for and are not known, with the
	// reason. They are an error too.
	why map[string]string
}

func newAskedMap(reason string) *askedMap {
	return &askedMap{set: map[string]bool{}, values: map[string]any{}, reason: reason}
}

func (m *askedMap) put(key string, value any, set bool) {
	if v, ok := value.([]string); ok && v == nil {
		value = []string{}
	}
	m.set[key], m.values[key] = set, value
}

func (m *askedMap) value() ref.Val {
	m.Mapper = types.NewStringInterfaceMap(types.DefaultTypeAdapter, m.values)
	return m
}

func (m *askedMap) notAsked(key ref.Val) ref.Val {
	if k, ok := key.(types.String); ok {
		if why := m.why[string(k)]; why != "" {
			return types.NewErr("the setting %q is not known, %s", string(k), why)
		}
		if _, asked := m.set[string(k)]; asked || m.open {
			return nil
		}
	}
	return types.NewErr(m.reason, fmt.Sprint(key.Value()))
}

func (m *askedMap) Contains(key ref.Val) ref.Val {
	if err := m.notAsked(key); err != nil {
		return err
	}
	return types.Bool(m.set[string(key.(types.String))])
}

func (m *askedMap) Find(key ref.Val) (ref.Val, bool) {
	if err := m.notAsked(key); err != nil {
		return err, false
	}
	if v, found := m.Mapper.Find(key); found {
		return v, true
	}
	return types.DefaultTypeAdapter.NativeToValue([]string{}), true
}

func (m *askedMap) Get(key ref.Val) ref.Val {
	v, _ := m.Find(key)
	return v
}

// directivesByName groups the nginx directives by name. entries are their
// values for CEL, in the same order. Every directive of the configuration is
// known, so a name that is not there is not set.
func directivesByName(directives []model.NginxDirective, entries []any) ref.Val {
	m := newAskedMap("")
	groups := map[string][]any{}
	for i, d := range directives {
		groups[d.Name] = append(groups[d.Name], entries[i])
	}
	for name, group := range groups {
		m.put(name, group, true)
	}
	m.open = true
	return m.value()
}

// isSettings reports whether an expression is a group of settings.
func (w *walker) isSettings(e celast.Expr) bool {
	t := w.ast.GetType(e.ID())
	return t != nil && t.IsExactType(settingsType)
}

// settingsRead handles a read of a key of php.sapis[i].settings, which is not
// a chain that starts at the fact: the interface is a variable of a
// comprehension. It reports whether e was one.
func (w *walker) settingsRead(e celast.Expr, depth int) bool {
	if w.isSettings(e) && !w.rootedInFact(e) {
		w.failLiteral() // the group as a whole
		return true
	}
	var group celast.Expr
	key, literal := "", false
	switch e.Kind() {
	case celast.SelectKind:
		sel := e.AsSelect()
		group, key, literal = sel.Operand(), sel.FieldName(), true
	case celast.CallKind:
		call := e.AsCall()
		if call.FunctionName() != operators.Index || len(call.Args()) != 2 {
			return false
		}
		group = call.Args()[0]
		key, literal = literalString(call.Args()[1])
	default:
		return false
	}
	if !w.isSettings(group) {
		return false
	}
	return w.phpSetting(group, key, literal, false, depth)
}

// refuseHas refuses has() on settings, kernel.args and nginx.named. These maps have an
// answer for a key that is not set, so has() would be true for it.
func (w *walker) refuseHas(e celast.Expr) bool {
	sel := e.AsSelect()
	if !sel.IsTestOnly() {
		return false
	}
	group := sel.Operand()
	if t := w.ast.GetType(group.ID()); t != nil && t.IsExactType(cel.ObjectType(typeInstance)) {
		w.fail(model.IssueCELCompile, "has() cannot tell whether %q of an instance is known: read it, and the result is unknown when it is not", sel.FieldName())
		return true
	}
	field := func(fact, name string) bool {
		return group.Kind() == celast.SelectKind && group.AsSelect().FieldName() == name &&
			group.AsSelect().Operand().Kind() == celast.IdentKind && group.AsSelect().Operand().AsIdent() == fact
	}
	if !field(model.FactKernel, "args") && !field(model.FactNginx, "named") && !w.isSettings(group) {
		return false
	}
	w.fail(model.IssueCELCompile, "has() cannot tell whether %q is set: write %q in ...", sel.FieldName(), sel.FieldName())
	return true
}

func (w *walker) failLiteral() {
	w.fail(model.IssueRequiresMissing, "settings must be read with a literal key: only the settings named in requires are collected")
}

// settingsMember handles "key" in s.settings for a PHP interface s.
func (w *walker) settingsMember(key, group celast.Expr, depth int) bool {
	if !w.isSettings(group) || w.rootedInFact(group) {
		return false
	}
	name, literal := literalString(key)
	return w.phpSetting(group, name, literal, true, depth)
}

func (w *walker) phpSetting(group celast.Expr, key string, literal, membership bool, depth int) bool {
	if w.rootedInFact(group) {
		return false // the chain of the fact reports what is wrong with it
	}
	if w.instanceSetting(group, key, literal, membership) {
		return true
	}
	if !literal {
		w.failLiteral()
		return true
	}
	if group.Kind() != celast.SelectKind {
		w.failLiteral()
		return true
	}
	w.out.refs = append(w.out.refs, factRef{fact: model.FactPHP, quals: []string{"settings", key}, membership: membership})
	w.walk(group.AsSelect().Operand(), depth)
	return true
}

// rootedInFact reports whether a chain of selections and indexes starts at a
// fact variable that is keyed by file, or at httpd.
func (w *walker) rootedInFact(e celast.Expr) bool {
	for {
		switch e.Kind() {
		case celast.IdentKind:
			name := e.AsIdent()
			return isFactVariable(name) && name != model.FactPHP && name != model.FactInstances
		case celast.SelectKind:
			e = e.AsSelect().Operand()
		case celast.CallKind:
			call := e.AsCall()
			if call.FunctionName() != operators.Index || len(call.Args()) != 2 {
				return false
			}
			e = call.Args()[0]
		default:
			return false
		}
	}
}

// checkSettingCall notes a setting() or setting_on() call on a key that names
// a secret.
func (w *walker) checkSettingCall(name string, args []celast.Expr) {
	if len(args) != 2 {
		return
	}
	probe := &walker{ast: w.ast, out: &analysis{}, programs: w.programs}
	probe.walk(args[0], 0)
	for _, r := range probe.out.refs {
		if key := r.settingKey(); key != "" && model.SecretSetting(key) {
			w.out.secretReads = append(w.out.secretReads, key)
		}
	}
}

// expandKmodUsable rewrites kmod_usable(name): the code of the module runs, or
// an account can make the kernel load it.
func expandKmodUsable(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	name, ok := literalString(args[0])
	if !ok {
		return nil, eh.NewError(args[0].ID(), "kmod_usable: the module name must be a literal string")
	}
	if err := model.ValidateModuleName(name); err != nil {
		return nil, eh.NewError(args[0].ID(), "kmod_usable: "+err.Error())
	}
	field := func(field string) celast.Expr {
		module := eh.NewCall(operators.Index, eh.NewIdent(model.FactKmod), eh.NewLiteral(types.String(name)))
		return eh.NewSelect(module, field)
	}
	return eh.NewCall(operators.LogicalOr,
		eh.NewCall(operators.LogicalOr, field(model.KmodLoaded), field(model.KmodBuiltin)),
		eh.NewCall(operators.LogicalAnd, field(model.KmodAvailable),
			eh.NewCall(operators.LogicalNot, field(model.KmodBlocked)))), nil
}

// settingImpl returns the value of a setting, or the default the author names
// when it is not set. Several places with different values have no one value,
// which is an error.
func settingImpl(places, def ref.Val) ref.Val {
	list, ok := places.(traits.Lister)
	if !ok {
		return types.MaybeNoSuchOverloadErr(places)
	}
	var result ref.Val
	for it := list.Iterator(); it.HasNext() == types.True; {
		entry, ok := it.Next().(traits.Indexer)
		if !ok {
			return types.NewErr("setting: a place is not a struct")
		}
		value := entry.Get(types.String("value"))
		if types.IsUnknownOrError(value) {
			return value
		}
		if result != nil && result.Equal(value) != types.True {
			return types.NewErr("setting: the key is set in several places with different values")
		}
		result = value
	}
	if result == nil {
		return def
	}
	return result
}

// Words that switch a setting on or off. A collector gives a word outside of
// what its program accepts back as unknown, so that "t" is only seen here
// when the program reads it as true.
var (
	onWords  = []string{"1", "on", "yes", "true", "t", "y", "enable", "enabled"}
	offWords = []string{"0", "off", "no", "false", "f", "n", "disable", "disabled"}
)

// settingOnImpl reads a setting as a switch. A value that is neither on nor
// off is an error.
func settingOnImpl(places, def ref.Val) ref.Val {
	value := settingImpl(places, def)
	if types.IsUnknownOrError(value) {
		return value
	}
	text, ok := value.(types.String)
	if !ok {
		return value // the default
	}
	word := strings.ToLower(strings.TrimSpace(string(text)))
	switch {
	case slices.Contains(onWords, word):
		return types.True
	case slices.Contains(offWords, word):
		return types.False
	}
	return types.NewErr("setting_on: the value is neither on nor off")
}

// plainSections are sections that every installation has.
var plainSections = []string{"global", "homes", "printers", "print$", "netlogon", "sysvol", "ipc$", "default"}

// shownContext returns the context of a setting for a report. A section of an
// ini file can be the share of a person or a customer and have the name. Only a
// section that the detection itself names, and those that every installation
// has, are shown.
func shownContext(fact, key, context string) string {
	if fact != model.FactIni {
		return context
	}
	section, _, _ := strings.Cut(key, "/")
	if strings.EqualFold(section, context) || slices.Contains(plainSections, strings.ToLower(context)) {
		return context
	}
	return "another section"
}

// settingEvidence is evidence for the facts of this file.
func (s *session) settingEvidence(r factRef, add func(path string, value any)) {
	f := s.facts
	key, field := "", ""
	if len(r.quals) > 0 {
		key = r.quals[0]
	}
	if len(r.quals) > 1 {
		field = r.quals[1]
	}
	places := func(path string, settings model.Settings) {
		k := r.settingKey()
		list, asked := settings[k]
		switch {
		case !asked:
		case r.membership || len(list) == 0:
			add(path, len(list) > 0)
		default:
			items := make([]string, len(list))
			for i, p := range list {
				items[i] = truncate(p.Value, 512)
				if p.Redacted {
					items[i] = "<redacted>"
				}
				if p.Context != "" {
					items[i] += " [" + shownContext(r.fact, k, p.Context) + "]"
				}
			}
			add(path, capList(items))
		}
	}
	switch r.fact {
	case model.FactKernel:
		if f.Kernel == nil {
			return
		}
		switch key {
		case "release":
			add("kernel.release", f.Kernel.Release)
		case "package":
			add("kernel.package", f.Kernel.Package)
		case "package_version":
			add("kernel.package_version", f.Kernel.PackageVersion)
		case "newer_installed":
			if f.Kernel.NewerInstalled != nil {
				add("kernel.newer_installed", *f.Kernel.NewerInstalled)
			}
		case "args":
			values, set := f.Kernel.Args[field]
			if r.membership || !set {
				add("kernel.args."+field, set)
			} else {
				add("kernel.args."+field, capList(values))
			}
		}
	case model.FactKmod:
		m, ok := f.Kmod[key]
		if !ok {
			return
		}
		for _, name := range model.KmodFields() {
			if v := m.Field(name); v != nil && (field == "" || field == name) {
				add(model.UnknownKmod(key, name), *v)
			}
		}
	case model.FactHTTPD:
		if f.HTTPD == nil {
			return
		}
		switch key {
		case "version":
			add("httpd.version", f.HTTPD.Version)
		case "modules":
			add("httpd.modules", capList(f.HTTPD.Modules))
		case "directives":
			places(model.UnknownHTTPDDirective(field), f.HTTPD.Directives)
			// Which file was read: a server can be started with another one.
			if f.HTTPD.Config != "" {
				add("httpd.config", f.HTTPD.Config)
			}
		}
	case model.FactPHP:
		if f.PHP == nil || r.settingKey() == "" {
			return
		}
		for _, sapi := range f.PHP.SAPIs {
			name := sapi.Name
			if sapi.Version != "" {
				name += " " + sapi.Version
			}
			if sapi.Pool != "" {
				name += " pool " + sapi.Pool
			}
			places("php."+r.settingKey()+" ("+name+")", sapi.Settings)
			if sapi.Config != "" {
				add("php.config ("+name+")", sapi.Config)
			}
		}
	default:
		if settings, ok := f.ConfByFact(r.fact)[key]; ok {
			places(model.UnknownConfKey(r.fact, key, r.settingKey()), settings)
		}
	}
}
