package eval

import (
	"fmt"
	"sort"
	"strings"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/parser"

	"provaset/internal/model"
)

// This file has the evaluator side of the fact instances: every place that
// runs a program or can start it.
//
// An expression reaches the instances through three helpers and in no other
// way. "Not exposed" often rests on "no instance ...", and a list that misses
// one instance, or one instance that is only half understood, would make that
// wrong. The helpers have the answer "unknown" for both:
//
//	any_instance("sshd", i, <condition on i>)    one that is in use has it
//	every_instance("sshd", i, <condition on i>)  all that are in use have it
//	no_instance("sshd")                          none is in use
//
// An instance is in use when it runs or starts on its own.
//
//	any_instance is true when one instance in use has the condition, whatever is
//	unknown about the others. It is false only when the list is complete and
//	every instance in use is understood and does not have it.
//
//	every_instance(p, i, x) is !any_instance(p, i, !x), and no_instance(p) is
//	!any_instance(p, i, true).

const (
	typeInstances = "provaset.Instances"
	typeInstance  = "provaset.Instance"

	helperEveryInstance = "every_instance"
	helperAnyInstance   = "any_instance"
	helperNoInstance    = "no_instance"

	// Fields that only the helpers can name, because no expression can write
	// a name with "@".
	fieldInstanceList = "@list"
	fieldComplete     = "@complete"
	fieldInUse        = "@in_use"     // an error when that is not known
	fieldUnderstood   = "@understood" // true, or an error with the reason

	noInstanceVar = "@instance"

	// maxInstances is the number of instances of one program that the static
	// cost estimate counts on, and maxInstanceSettings the number of places
	// that set one key.
	maxInstances        = 16
	maxInstanceSettings = 64
)

// instanceMacros are the helpers.
func instanceMacros() []cel.Macro {
	return []cel.Macro{
		cel.GlobalMacro(helperEveryInstance, 3, expandEveryInstance),
		cel.GlobalMacro(helperAnyInstance, 3, expandAnyInstance),
		cel.GlobalMacro(helperNoInstance, 1, expandNoInstance),
	}
}

// expandInstances builds the expression of a helper. negate gives
// every_instance, which holds when no instance fails the condition.
func expandInstances(eh cel.MacroExprFactory, helper string, program, variable, condition celast.Expr, negate bool) (celast.Expr, *cel.Error) {
	name, ok := literalString(program)
	if !ok {
		return nil, eh.NewError(program.ID(), helper+": the program must be a literal string")
	}
	if _, known := model.ProgramByName(name); !known {
		return nil, eh.NewError(program.ID(), fmt.Sprintf("%s: the program %q is not one of %s", helper, name, strings.Join(model.ProgramNames(), ", ")))
	}
	if variable.Kind() != celast.IdentKind || variable.AsIdent() == "" {
		return nil, eh.NewError(variable.ID(), helper+": the second argument names the variable for one instance, for example i")
	}
	if isFactVariable(variable.AsIdent()) {
		return nil, eh.NewError(variable.ID(), fmt.Sprintf("%s: the variable %q hides the fact of the same name", helper, variable.AsIdent()))
	}
	fact := func(field string) celast.Expr {
		return eh.NewSelect(eh.NewCall(operators.Index, eh.NewIdent(model.FactInstances), eh.NewLiteral(types.String(name))), field)
	}
	field := func(field string) celast.Expr { return eh.NewSelect(eh.NewIdent(variable.AsIdent()), field) }
	not := func(e celast.Expr) celast.Expr { return eh.NewCall(operators.LogicalNot, e) }
	and := func(a, b celast.Expr) celast.Expr { return eh.NewCall(operators.LogicalAnd, a, b) }
	or := func(a, b celast.Expr) celast.Expr { return eh.NewCall(operators.LogicalOr, a, b) }
	if negate {
		// Every one that is in use is understood and has it.
		each, err := parser.MakeAll(eh, fact(fieldInstanceList), []celast.Expr{variable,
			or(not(field(fieldInUse)), and(field(fieldUnderstood), condition))})
		if err != nil {
			return nil, err
		}
		return and(each, fact(fieldComplete)), nil
	}
	some, err := parser.MakeExists(eh, fact(fieldInstanceList), []celast.Expr{variable,
		and(field(fieldInUse), or(not(field(fieldUnderstood)), condition))})
	if err != nil {
		return nil, err
	}
	return or(some, not(fact(fieldComplete))), nil
}

func expandEveryInstance(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	return expandInstances(eh, helperEveryInstance, args[0], args[1], args[2], true)
}

func expandAnyInstance(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	return expandInstances(eh, helperAnyInstance, args[0], args[1], args[2], false)
}

func expandNoInstance(eh cel.MacroExprFactory, target celast.Expr, args []celast.Expr) (celast.Expr, *cel.Error) {
	return expandInstances(eh, helperNoInstance, args[0], eh.NewIdent(noInstanceVar), eh.NewLiteral(types.False), true)
}

// instancesRange returns the program when e is the list of a helper.
func instancesRange(e celast.Expr) (string, bool) {
	if e.Kind() != celast.SelectKind || e.AsSelect().FieldName() != fieldInstanceList {
		return "", false
	}
	call := e.AsSelect().Operand()
	if call.Kind() != celast.CallKind || len(call.AsCall().Args()) != 2 {
		return "", false
	}
	return literalString(call.AsCall().Args()[1])
}

// bindPrograms notes, for every variable that stands for an instance, which
// program it is an instance of. The key is the id of the syntax node.
func bindPrograms(ast *celast.AST) map[int64]string {
	out := map[int64]string{}
	scope := map[string]string{}
	var walk func(e celast.Expr)
	walk = func(e celast.Expr) {
		switch e.Kind() {
		case celast.IdentKind:
			if program, ok := scope[e.AsIdent()]; ok {
				out[e.ID()] = program
			}
		case celast.SelectKind:
			walk(e.AsSelect().Operand())
		case celast.CallKind:
			call := e.AsCall()
			if call.IsMemberFunction() {
				walk(call.Target())
			}
			for _, a := range call.Args() {
				walk(a)
			}
		case celast.ListKind:
			for _, el := range e.AsList().Elements() {
				walk(el)
			}
		case celast.MapKind:
			for _, entry := range e.AsMap().Entries() {
				walk(entry.AsMapEntry().Key())
				walk(entry.AsMapEntry().Value())
			}
		case celast.ComprehensionKind:
			c := e.AsComprehension()
			walk(c.IterRange())
			walk(c.AccuInit())
			// The variable hides an outer one of the same name.
			outer, had := scope[c.IterVar()]
			delete(scope, c.IterVar())
			if program, ok := instancesRange(c.IterRange()); ok {
				scope[c.IterVar()] = program
			}
			walk(c.LoopCondition())
			walk(c.LoopStep())
			delete(scope, c.IterVar())
			if had {
				scope[c.IterVar()] = outer
			}
			walk(c.Result())
		}
	}
	walk(ast.Expr())
	return out
}

// instanceSetting handles a read of i.settings["key"] and the test "key" in
// i.settings, where i is an instance. It reports whether group was one.
func (w *walker) instanceSetting(group celast.Expr, key string, literal, membership bool) bool {
	if group.Kind() != celast.SelectKind {
		return false
	}
	owner := group.AsSelect().Operand()
	t := w.ast.GetType(owner.ID())
	if t == nil || !t.IsExactType(cel.ObjectType(typeInstance)) {
		return false
	}
	program, bound := w.programs[owner.ID()]
	if !literal || !bound {
		w.failLiteral()
		return true
	}
	w.out.refs = append(w.out.refs, factRef{fact: model.FactInstances, quals: []string{program, "settings", key}, membership: membership})
	return true
}

// instanceField notes a read of another field of an instance.
func (w *walker) instanceField(e celast.Expr) bool {
	if e.Kind() != celast.SelectKind {
		return false
	}
	owner := e.AsSelect().Operand()
	program, bound := w.programs[owner.ID()]
	if !bound {
		return false
	}
	w.out.refs = append(w.out.refs, factRef{fact: model.FactInstances, quals: []string{program, e.AsSelect().FieldName()}})
	return true
}

// implicitUnknownInstances is implicitUnknown for the fact instances.
func implicitUnknownInstances(f *model.Facts, program string) []string {
	if f.Instances[program] == nil {
		return []string{model.UnknownInstances(program)}
	}
	return nil
}

// addInstances adds the fact instances to the activation.
func (s *session) addInstances(data map[string]any) {
	if s.facts.Instances == nil || !s.used[model.FactInstances] {
		return
	}
	out := make(map[string]any, len(s.facts.Instances))
	for program, list := range s.facts.Instances {
		items := make([]any, len(list))
		for n := range list {
			items[n] = instanceValue(program, &list[n])
		}
		out[program] = map[string]any{fieldInstanceList: items, fieldComplete: true}
	}
	data[model.FactInstances] = out
}

// instanceLabel names an instance in an error, a note and the evidence.
func instanceLabel(program string, i *model.Instance) string {
	if i.Name == "" {
		return "a running " + program
	}
	return printableLabel(i.Name)
}

func printableLabel(s string) string { return truncate(s, 160) }

// instanceValue converts one instance for CEL. What is not known is an error,
// so an expression that needs it is unknown.
func instanceValue(program string, i *model.Instance) map[string]any {
	label := instanceLabel(program, i)
	missing := func(part string) ref.Val {
		why := i.WhyUnknown(part)
		if why == "" {
			why = "it was not collected"
		}
		return types.NewErr("%s of %s: %s", part, label, why)
	}
	entry := map[string]any{"start": i.Start, "name": i.Name}
	set := func(name string, known bool, value any) {
		if known && i.WhyUnknown(name) == "" {
			entry[name] = value
		} else {
			entry[name] = missing(name)
		}
	}
	flag := func(name string, v *bool) {
		if v == nil {
			set(name, false, nil)
		} else {
			set(name, true, *v)
		}
	}
	flag(model.InstanceEnabled, i.Enabled)
	flag(model.InstanceRunning, i.Running)
	flag(model.InstanceReplaced, i.Replaced)
	set(model.InstanceExe, i.Exe != "", i.Exe)
	set(model.InstanceArgs, i.Args != nil, i.Args)
	set(model.InstanceConfig, i.Config != nil, i.Config)
	listen := make([]any, len(i.Listen))
	for n, l := range i.Listen {
		listen[n] = map[string]any{"proto": l.Proto, "address": l.Address, "port": int64(l.Port), "process": l.Process}
	}
	set(model.InstanceListen, i.Listen != nil, listen)

	if i.WhyUnknown(model.InstanceSettings) != "" || i.Settings == nil {
		entry["settings"] = missing(model.InstanceSettings)
	} else {
		entry["settings"] = instanceSettings(label, i)
	}

	if used := i.InUse(); used != nil {
		entry[fieldInUse] = *used
	} else {
		entry[fieldInUse] = types.NewErr("whether %s runs or starts on its own is not known: %s", label, firstReason(i, model.InstanceRunning, model.InstanceEnabled))
	}
	if why := i.NotUnderstood(); why != "" {
		entry[fieldUnderstood] = types.NewErr("how %s starts %s is not known in full: %s", label, program, why)
	} else {
		entry[fieldUnderstood] = true
	}
	return entry
}

func firstReason(i *model.Instance, parts ...string) string {
	for _, part := range parts {
		if why := i.WhyUnknown(part); why != "" {
			return why
		}
	}
	return "it was not collected"
}

// instanceSettings is settingsValue with the reasons of the instance.
func instanceSettings(label string, i *model.Instance) ref.Val {
	m := newAskedMap("the setting %q was not asked for in requires")
	m.why = map[string]string{}
	for _, u := range i.Unknown {
		if key, ok := strings.CutPrefix(u.Path, model.InstanceSettings+"#"); ok {
			m.why[key] = label + ": " + u.Reason
		}
	}
	fillSettings(m, i.Settings)
	return m.value()
}

// instanceEvidence is evidence for the fact instances: one line for each
// instance, and the settings that the expression read.
func (s *session) instanceEvidence(r factRef, add func(path string, value any)) {
	if len(r.quals) == 0 {
		return
	}
	program := r.quals[0]
	list, ok := s.facts.Instances[program]
	if !ok {
		return
	}
	key := r.settingKey()
	if key == "" {
		if len(r.quals) > 1 && r.quals[1] != fieldInstanceList {
			return // the line of the instance has it
		}
		lines := make([]string, len(list))
		for n := range list {
			lines[n] = describeInstance(program, &list[n])
		}
		sort.Strings(lines)
		add(model.UnknownInstances(program), capList(lines))
		return
	}
	reader := ""
	if p, ok := model.ProgramByName(program); ok {
		reader = p.Fact
	}
	var items []string
	for n := range list {
		i := &list[n]
		label := instanceLabel(program, i)
		why := i.WhyUnknown(model.InstanceSetting(key))
		if why == "" {
			why = i.WhyUnknown(model.InstanceSettings)
		}
		places, asked := i.Settings[key]
		switch {
		case why != "" || !asked:
			items = append(items, label+": unknown")
		case len(places) == 0:
			items = append(items, label+": not set")
		}
		if why != "" {
			continue
		}
		for _, p := range places {
			value := truncate(p.Value, 512)
			switch {
			case p.Redacted:
				value = "<redacted>"
			case r.membership:
				value = "set"
			case reader == model.FactNginx:
				// The words of "if", "set" and "rewrite" are free text and can hold a
				// token that no name gives away. The fact nginx shows no words either.
				value = "present, its words are not shown"
			}
			if p.Context != "" {
				value += " [" + shownContext(reader, key, p.Context) + "]"
			}
			if p.At != "" {
				value += ", " + p.At
			}
			items = append(items, label+": "+value)
		}
	}
	add(model.UnknownInstances(program)+"."+key, capList(items))
}

// describeInstance is the line of one instance in the evidence.
func describeInstance(program string, i *model.Instance) string {
	word := func(v *bool, yes, no, unknown string) string {
		switch {
		case v == nil:
			return unknown
		case *v:
			return yes
		}
		return no
	}
	parts := []string{
		i.Start,
		word(i.Running, "running", "not running", "running or not is unknown"),
		word(i.Enabled, "starts on its own", "does not start on its own", "whether it starts on its own is unknown"),
	}
	if len(i.Config) > 0 {
		parts = append(parts, "reads "+strings.Join(capList(i.Config), ", "))
	}
	if i.Replaced != nil && *i.Replaced {
		parts = append(parts, "its program file was replaced after the start")
	}
	if i.NotUnderstood() != "" {
		parts = append(parts, "not understood in full")
	}
	return truncate(instanceLabel(program, i)+": "+strings.Join(parts, "; "), 1024)
}
