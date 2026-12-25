package collect

import (
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file works out which programs a shell script can start, without
// running it. Where the script asks something that cannot be known from the
// files of the target (the output of a command, whether a process runs), both
// answers are followed. So the result holds every program that the script can
// reach, with every argument that can be known.

const (
	maxShellWorlds = 64    // states that are followed at one time
	maxShellSteps  = 20000 // commands in all
	maxShellCalls  = 24    // functions inside functions, files inside files
	maxShellLoop   = 100   // turns of a loop over a known list
	maxShellValue  = 16 << 10
)

// shText is text that is known or not.
type shText struct {
	text  string
	known bool
	// glob is true for a pattern that is known and has not been replaced by the
	// names of files. It counts as not known.
	glob bool
}

func shKnown(s string) shText { return shText{text: s, known: true} }

type shValue struct {
	shText
	exported bool
	// unset is true for a variable that the script has taken away. "${x-y}"
	// tells it from an empty one.
	unset bool
	// list has the elements of an array. text and known are then those of the
	// first one.
	list []shText
}

// shTruth is the result of a command.
type shTruth int

const (
	shUnsure shTruth = iota
	shTrue
	shFalse
)

func (t shTruth) not() shTruth {
	switch t {
	case shTrue:
		return shFalse
	case shFalse:
		return shTrue
	}
	return shUnsure
}

func shBool(b bool) shTruth {
	if b {
		return shTrue
	}
	return shFalse
}

// shWorld is one state that the script can be in.
type shWorld struct {
	vars   map[string]shValue
	args   []shText // $1 and so on
	status shTruth
	// left is 0 while the script goes on, else 'r' after return, 'x' after
	// exit, 'b' after break and 'c' after continue.
	left byte
	// outer holds what the function that runs now has to put back when it
	// returns: the variables that are local to it. nil outside of functions.
	outer map[string]*shValue
	// ways says which way this state went at the conditions that cannot be
	// decided: condition -> branch. Two commands from two branches of one
	// condition cannot both be started by one run of the script.
	ways map[int]int
}

func (w *shWorld) copy() *shWorld {
	out := *w
	out.vars, out.outer = maps.Clone(w.vars), maps.Clone(w.outer)
	return &out
}

// goes returns the state as it is in one branch of a condition.
func (w *shWorld) goes(condition, way int) *shWorld {
	if condition > 0 {
		w.ways = maps.Clone(w.ways)
		if w.ways == nil {
			w.ways = map[int]int{}
		}
		w.ways[condition] = way
	}
	return w
}

// common returns the branches that two states have in common.
func common(a, b map[int]int) map[int]int {
	out := map[int]int{}
	for condition, way := range a {
		if other, ok := b[condition]; ok && other == way {
			out[condition] = way
		}
	}
	return out
}

// condition returns a number for a condition that cannot be decided, 0 in a
// loop: its body runs again, and may go the other way then.
func (r *shRunner) condition() int {
	if r.loops > 0 {
		return 0
	}
	r.conditions++
	return r.conditions
}

func (w *shWorld) key() string {
	var b strings.Builder
	fmt.Fprint(&b, w.status, w.left, w.args, "\x00")
	for _, name := range sortedKeys(w.vars) {
		v := w.vars[name]
		fmt.Fprint(&b, name, "=", v.known, v.exported, v.unset, v.text, "\x00")
		if v.list != nil {
			fmt.Fprint(&b, "(", v.list, ")\x00")
		}
	}
	for _, name := range sortedKeys(w.outer) {
		fmt.Fprint(&b, "\x01", name, "=")
		if v := w.outer[name]; v != nil {
			fmt.Fprint(&b, *v)
		}
	}
	return b.String()
}

func (w *shWorld) set(name string, v shText) {
	if len(v.text) > maxShellValue {
		v = shText{}
	}
	w.vars[name] = shValue{shText: v, exported: w.vars[name].exported}
}

// local makes a variable one of the function that runs now.
func (w *shWorld) local(name string) {
	if w.outer == nil {
		return
	}
	if _, already := w.outer[name]; already {
		return
	}
	w.outer[name] = nil
	if v, ok := w.vars[name]; ok {
		w.outer[name] = &v
	}
}

// back leaves a function: its variables get their old values.
func (w *shWorld) back(args []shText, outer map[string]*shValue) {
	for name, v := range w.outer {
		if delete(w.vars, name); v != nil {
			w.vars[name] = *v
		}
	}
	w.args, w.outer = args, outer
}

// shCommand is a program that the script starts.
type shCommand struct {
	words []shText
	env   map[string]shText // variables that it gets from the script
	ways  map[int]int       // as in shWorld
	dir   string            // the working directory, "" when it is not known
}

// shRunner follows one script.
type shRunner struct {
	c   *collector
	ctx context.Context
	// name is the path of the script, "$0".
	name string
	// openEnv is true when the script may get variables that are not known.
	openEnv  bool
	funcs    map[string]*shNode
	commands []shCommand
	seen     map[string]int // index in commands
	files    []string       // files that the script reads as a part of itself
	steps    int
	calls    int
	err      error

	aliases map[string]string
	// before and after are directories that the script puts in front of the usual
	// ones for commands, and behind them.
	before, after []string

	conditions int // how many could not be decided
	loops      int // how many loops around the place that is read now have an unknown number of turns
}

func (c *collector) newShell(ctx context.Context, name string) *shRunner {
	return &shRunner{c: c, ctx: ctx, name: name, funcs: map[string]*shNode{}, seen: map[string]int{}, aliases: map[string]string{}}
}

// inherit takes the directories for commands from the variables that a script
// gets.
func (r *shRunner) inherit(vars map[string]string) *shRunner {
	if v := vars["PATH"]; v != "" {
		r.path(shWord{{kind: 'l', text: v}}, nil)
	}
	return r
}

func newWorld(vars map[string]string, args ...string) *shWorld {
	w := &shWorld{vars: map[string]shValue{}, status: shTrue}
	for name, value := range vars {
		w.vars[name] = shValue{shText: shKnown(value), exported: true}
	}
	for _, a := range args {
		w.args = append(w.args, shKnown(a))
	}
	return w
}

// text runs the text of a script in one state.
func (r *shRunner) text(text string, w *shWorld) ([]*shWorld, error) {
	if err := r.c.countText(r.ctx, len(text)); err != nil {
		return nil, err
	}
	node, err := parseShell(text)
	if err != nil {
		return nil, err
	}
	out := r.run(node, w)
	return out, r.err
}

func (r *shRunner) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format+": %w", append(args, errShell)...)
	}
}

// merge drops states that are the same as another one.
func (r *shRunner) merge(worlds []*shWorld) []*shWorld {
	if len(worlds) < 2 {
		return worlds
	}
	seen := map[string]*shWorld{}
	out := worlds[:0:0]
	for _, w := range worlds {
		key := w.key()
		if first := seen[key]; first != nil {
			first.ways = common(first.ways, w.ways)
			continue
		}
		seen[key] = w
		out = append(out, w)
	}
	if len(out) > maxShellWorlds {
		r.fail("the script has more ways to run than this engine follows")
		return out[:1]
	}
	return out
}

// each runs a function on every state that goes on.
func (r *shRunner) each(worlds []*shWorld, do func(w *shWorld) []*shWorld) []*shWorld {
	var out []*shWorld
	for _, w := range worlds {
		if w.left != 0 || r.err != nil {
			out = append(out, w)
			continue
		}
		out = append(out, do(w)...)
	}
	return r.merge(out)
}

// branch splits a state on its status.
func (r *shRunner) branch(w *shWorld, yes, no func(w *shWorld) []*shWorld) []*shWorld {
	switch w.status {
	case shTrue:
		return yes(w)
	case shFalse:
		return no(w)
	}
	other, c := w.copy(), r.condition()
	w.status, other.status = shTrue, shFalse // from here on it is known in each
	return append(yes(w.goes(c, 1)), no(other.goes(c, 0))...)
}

func same(w *shWorld) []*shWorld { return []*shWorld{w} }

func (r *shRunner) run(n *shNode, w *shWorld) []*shWorld {
	if r.err != nil || n == nil {
		return []*shWorld{w}
	}
	if r.steps++; r.steps > maxShellSteps {
		r.fail("the script has more commands than this engine follows")
		return []*shWorld{w}
	}
	if r.steps%256 == 0 && r.ctx.Err() != nil {
		r.err = r.ctx.Err()
		return []*shWorld{w}
	}
	switch n.kind {
	case "list":
		worlds := []*shWorld{w}
		for i, part := range n.parts {
			worlds = r.each(worlds, func(w *shWorld) []*shWorld {
				do := func(w *shWorld) []*shWorld { return r.run(part, w) }
				if i > 0 && n.ops[i-1] == "&&" {
					return r.branch(w, do, same)
				}
				if i > 0 && n.ops[i-1] == "||" {
					return r.branch(w, same, do)
				}
				return do(w)
			})
		}
		return worlds
	case "pipe":
		if len(n.parts) == 1 {
			out := r.run(n.parts[0], w)
			for _, w := range out {
				w.status = w.status.not()
			}
			return out
		}
		for i, part := range n.parts {
			if i > 0 && r.readsCommands(part, w) {
				r.stdin(n.parts[i-1], w)
				continue
			}
			r.run(part, w.copy())
		}
		w.status = shUnsure
		return []*shWorld{w}
	case "group":
		return r.run(n.body, w)
	case "subshell":
		r.run(n.body, w.copy())
		w.status = shUnsure
		return []*shWorld{w}
	case "func":
		r.funcs[n.name] = n.body
		w.status = shTrue
		return []*shWorld{w}
	case "if":
		return r.ifNode(n, 0, w)
	case "case":
		return r.caseNode(n, w)
	case "for":
		return r.forNode(n, w)
	case "while":
		return r.whileNode(n, w)
	}
	return r.simple(n, w)
}

func (r *shRunner) ifNode(n *shNode, i int, w *shWorld) []*shWorld {
	if i == len(n.conds) {
		w.status = shTrue
		if n.last == nil {
			return []*shWorld{w}
		}
		return r.run(n.last, w)
	}
	return r.each(r.run(n.conds[i], w), func(w *shWorld) []*shWorld {
		return r.branch(w,
			func(w *shWorld) []*shWorld { return r.run(n.bodies[i], w) },
			func(w *shWorld) []*shWorld { return r.ifNode(n, i+1, w) })
	})
}

func (r *shRunner) caseNode(n *shNode, w *shWorld) []*shWorld {
	value := joined(r.fields(n.word, w, true))
	var out []*shWorld
	c := -1
	condition := func() int {
		if c < 0 {
			c = r.condition()
		}
		return c
	}
	for i, patterns := range n.patterns {
		matches := shFalse
		for _, p := range patterns {
			re, known := r.pattern(p, w)
			switch {
			case !known || !value.known:
				if matches == shFalse {
					matches = shUnsure
				}
				if re != nil && re.String() == anyPattern {
					matches = shTrue
				}
			case re.MatchString(value.text):
				matches = shTrue
			}
			if matches == shTrue {
				break
			}
		}
		switch matches {
		case shTrue:
			if len(out) > 0 {
				w.goes(condition(), i+1)
			}
			return r.merge(append(out, r.run(n.bodies[i], w)...))
		case shUnsure:
			out = append(out, r.run(n.bodies[i], w.copy().goes(condition(), i+1))...)
		}
	}
	w.status = shTrue
	if len(out) > 0 {
		w.goes(condition(), 0)
	}
	return r.merge(append(out, w))
}

// assigned returns the names of the variables that commands may set.
func assigned(n *shNode, into map[string]bool) {
	if n == nil {
		return
	}
	for _, a := range n.assigns {
		into[a.name] = true
	}
	if n.kind == "for" {
		into[n.name] = true
	}
	if n.kind == "simple" && len(n.words) > 1 && len(n.words[0]) == 1 {
		switch n.words[0][0].text {
		case "read", "export", "local", "readonly", "typeset", "declare", "unset":
			for _, w := range n.words[1:] {
				if len(w) > 0 && w[0].kind == 'l' {
					name, _, _ := strings.Cut(w[0].text, "=")
					into[name] = true
				}
			}
		}
	}
	for _, list := range [][]*shNode{n.parts, n.conds, n.bodies, {n.last, n.body}} {
		for _, m := range list {
			assigned(m, into)
		}
	}
}

// turn runs the body of a loop once from a state in which nothing that the
// loop sets is known.
func (r *shRunner) turn(body *shNode, w *shWorld) []*shWorld {
	names := map[string]bool{}
	assigned(body, names)
	for name := range names {
		w.set(name, shText{})
	}
	r.loops++
	out := r.run(body, w)
	r.loops--
	for _, w := range out {
		if w.left == 'b' || w.left == 'c' {
			w.left = 0
		}
		w.status = shUnsure
		if w.left == 0 {
			for name := range names {
				w.set(name, shText{})
			}
		}
	}
	return out
}

func (r *shRunner) forNode(n *shNode, w *shWorld) []*shWorld {
	var items []shText
	if !n.listed {
		items = slices.Clone(w.args)
	}
	for _, word := range n.words {
		items = append(items, r.fields(word, w, false)...)
	}
	if len(items) > maxShellLoop || slices.ContainsFunc(items, func(t shText) bool { return !t.known }) {
		none := w.copy()
		w.set(n.name, shText{})
		return r.merge(append(r.turn(&shNode{kind: "group", body: n.body, assigns: []shAssign{{name: n.name}}}, w), none))
	}
	worlds := []*shWorld{w}
	for _, item := range items {
		worlds = r.each(worlds, func(w *shWorld) []*shWorld {
			w.set(n.name, item)
			out := r.run(n.body, w)
			for _, w := range out {
				if w.left == 'c' {
					w.left = 0
				}
			}
			return out
		})
	}
	for _, w := range worlds {
		if w.left == 'b' {
			w.left = 0
		}
	}
	return worlds
}

func (r *shRunner) whileNode(n *shNode, w *shWorld) []*shWorld {
	return r.each(r.run(n.conds[0], w), func(w *shWorld) []*shWorld {
		none := w.copy()
		none.status = shTrue
		first := w.status
		if n.negate {
			first = first.not()
		}
		if first == shFalse {
			return []*shWorld{none}
		}
		return append(r.turn(n.body, w), none)
	})
}

// shLibraries are files of functions that many scripts read. The functions
// that start a program are known by name (runners).
var shLibraries = wordSet("/lib/lsb/init-functions", "/etc/rc.d/init.d/functions", "/etc/init.d/functions", "/etc/init.d/functions.sh",
	"/lib/init/vars.sh", "/etc/rc.status", "/lib/rc/sh/functions.sh")

// shQuiet are commands that start nothing and whose result is known.
var shQuiet = wordSet(":", "true", "echo", "printf", "umask", "ulimit", "cd", "einfo", "einfon", "ewarn", "eerror", "ebegin",
	"log_daemon_msg", "log_progress_msg", "log_end_msg", "log_action_msg", "log_warning_msg", "sleep", "wait", "hash", "need", "use",
	"want", "after", "before", "provide", "keyword", "config")

func (r *shRunner) simple(n *shNode, w *shWorld) []*shWorld {
	env := map[string]shText{}
	unsure := false
	seen := w // each assignment in front of a command sees those before it
	if len(n.words) > 0 && len(n.assigns) > 0 {
		seen = w.copy()
	}
	for _, a := range n.assigns {
		if a.array {
			r.setArray(a, seen)
			continue
		}
		v := joined(r.fields(a.value, seen, true))
		if old, ok := seen.vars[a.name]; a.more && ok {
			switch {
			case old.list != nil:
				v = shText{} // it goes behind the first element
			case !old.known || !v.known:
				v = shText{}
			default:
				v = shKnown(old.text + v.text)
			}
		} else if a.more && (r.openEnv || shOutside[a.name]) {
			v = shText{}
		}
		if a.name == "PATH" {
			r.path(a.value, seen)
		}
		seen.set(a.name, v)
		unsure = unsure || slices.ContainsFunc(a.value, func(p shPart) bool { return p.kind == 'c' })
		env[a.name] = v
	}
	if len(n.words) == 0 {
		w.status = shTrue
		if unsure {
			w.status = shUnsure
		}
		return []*shWorld{w}
	}
	var words []shText
	for _, word := range n.words {
		words = append(words, r.fields(word, w, false)...)
		if a, ok := assignment(word); ok && a.name == "PATH" && words[0].text == "export" {
			r.path(a.value, w)
		}
	}
	if n.hasText && r.shellWithoutScript(words) {
		// The document is a script for another shell. Variables are filled in
		// before, or in there.
		r.more(n.stdin, w)
		w.status = shUnsure
		return []*shWorld{w}
	}
	return r.command(words, env, w)
}

// setArray gives a variable the elements of an array.
func (r *shRunner) setArray(a shAssign, w *shWorld) {
	list := []shText{}
	if a.more {
		if old, ok := w.vars[a.name]; ok && old.list != nil {
			list = slices.Clone(old.list)
		} else if ok && !old.unset {
			list = append(list, old.shText)
		}
	}
	for _, word := range a.list {
		list = append(list, r.fields(word, w, false)...)
	}
	v := shValue{list: list, shText: shKnown("")}
	if len(list) > 0 {
		v.shText = list[0]
	}
	w.vars[a.name] = v
}

// path notes the directories that a script adds to the ones for commands. The
// value itself mostly is not known, because it goes on with $PATH.
func (r *shRunner) path(value shWord, w *shWorld) {
	list := &r.before
	for _, p := range value {
		text := p.text
		switch {
		case p.kind == 'p' && p.text == "PATH":
			list = &r.after
			continue
		case p.kind != 'l':
			v, _ := r.value(p, w)
			if text = v.text; !v.known {
				continue
			}
		}
		for _, dir := range strings.Split(text, ":") {
			if strings.HasPrefix(dir, "/") && !slices.Contains(strings.Split(commandPath, ":"), cleanAbs(dir)) && len(*list) < 20 {
				*list = append(*list, cleanAbs(dir))
			}
		}
	}
}

// find returns the file that a shell takes for the name of a command, "" when
// there is none.
func (r *shRunner) find(name string) string {
	if strings.Contains(name, "/") {
		return ""
	}
	try := func(dirs []string) string {
		for _, dir := range dirs {
			if fi, err := r.c.stat(r.ctx, dir+"/"+name); err == nil && !fi.IsDir {
				return dir + "/" + name
			}
		}
		return ""
	}
	if file := try(r.before); file != "" {
		return file
	}
	if file := try(strings.Split(commandPath, ":")); file != "" {
		return file
	}
	return try(r.after)
}

// shellWithoutScript reports whether a command is a shell that reads its
// commands from the standard input.
func (r *shRunner) shellWithoutScript(words []shText) bool {
	if len(words) == 0 || !words[0].known || !shells[path.Base(words[0].text)] || path.Base(words[0].text) == "busybox" {
		return false
	}
	for _, w := range words[1:] {
		switch {
		case !w.known:
			return false
		case strings.HasPrefix(w.text, "--") && w.text != "--":
		case strings.HasPrefix(w.text, "-") && len(w.text) > 1:
			if strings.Contains(w.text, "c") {
				return false
			}
			if strings.Contains(w.text, "s") {
				return true
			}
		case w.text != "-" && w.text != "--":
			return false // a script
		}
	}
	return true
}

func (r *shRunner) readsCommands(n *shNode, w *shWorld) bool {
	if n.kind != "simple" || n.hasText || len(n.words) == 0 {
		return false
	}
	var words []shText
	for _, word := range n.words {
		words = append(words, r.fields(word, w.copy(), false)...)
	}
	return r.shellWithoutScript(words)
}

// stdin follows the text that one command writes for a shell behind it.
func (r *shRunner) stdin(from *shNode, w *shWorld) {
	if from.kind == "simple" && len(from.assigns) == 0 {
		var words []shText
		for _, word := range from.words {
			words = append(words, r.fields(word, w, false)...)
		}
		if from.hasText && len(words) == 1 && words[0].known && path.Base(words[0].text) == "cat" {
			r.more(from.stdin, w)
			return
		}
		if text := r.printed(words); text.known {
			r.more(text.text, w)
			return
		}
	}
	r.run(from, w.copy())
	r.record([]shText{{}}, nil, w) // it can start anything
}

// more runs a text as a script of its own.
func (r *shRunner) more(text string, w *shWorld) {
	if r.calls++; r.calls > maxShellCalls {
		r.fail("scripts start each other too often")
		return
	}
	node, err := parseShell(text)
	if err != nil {
		if r.err == nil {
			r.err = err
		}
		return
	}
	r.run(node, w.copy())
	r.calls--
}

// command runs one command whose words are expanded.
func (r *shRunner) command(words []shText, env map[string]shText, w *shWorld) []*shWorld {
	if r.err != nil {
		return []*shWorld{w}
	}
	if len(words) == 0 {
		w.status = shTrue
		return []*shWorld{w}
	}
	if !words[0].known {
		r.record(words, env, w)
		w.status = shUnsure
		return []*shWorld{w}
	}
	name, args := words[0].text, words[1:]
	if text, ok := r.aliases[name]; ok && r.calls < maxShellCalls {
		// Its text stands in the place of the name.
		node, err := parseShell(text)
		if err != nil {
			r.err = err
			return []*shWorld{w}
		}
		if last := len(node.parts) - 1; last >= 0 && node.parts[last].kind == "simple" && len(node.parts[last].words) > 0 {
			simple := *node.parts[last]
			simple.words = slices.Clone(simple.words)
			for _, a := range args {
				if !a.known {
					simple.words = append(simple.words, shWord{{kind: 'c', text: ":", quoted: true}})
					continue
				}
				simple.words = append(simple.words, shWord{{kind: 'l', text: a.text, quoted: true}})
			}
			node.parts[last] = &simple
		}
		delete(r.aliases, name) // it does not stand for itself
		r.calls++
		out := r.run(node, w)
		r.calls--
		r.aliases[name] = text
		return out
	}
	if body, ok := r.funcs[name]; ok {
		if r.calls++; r.calls > maxShellCalls {
			r.fail("functions call each other too often")
			return []*shWorld{w}
		}
		outerArgs, outer := w.args, w.outer
		w.args, w.outer = args, map[string]*shValue{}
		for name, v := range env {
			w.local(name)
			w.vars[name] = shValue{shText: v, exported: true}
		}
		out := r.run(body, w)
		r.calls--
		for _, w := range out {
			w.back(outerArgs, maps.Clone(outer))
			if w.left == 'r' {
				w.left = 0
			}
		}
		return out
	}
	if name == "." || name == "source" || name == "eval" {
		for v, value := range env {
			w.vars[v] = shValue{shText: value, exported: true}
		}
	}
	result := func(t shTruth) []*shWorld {
		w.status = t
		return []*shWorld{w}
	}
	switch name {
	case "[", "test":
		if name == "[" {
			if len(args) == 0 || !args[len(args)-1].known || args[len(args)-1].text != "]" {
				return result(shUnsure)
			}
			args = args[:len(args)-1]
		}
		return result(r.test(args))
	case "false":
		return result(shFalse)
	case "return", "exit":
		if len(args) > 0 {
			w.status = shUnsure
			if args[0].known {
				w.status = shBool(args[0].text == "0")
			}
		}
		w.left = name[0]
		if name == "exit" {
			w.left = 'x'
		}
		return []*shWorld{w}
	case "break", "continue":
		if len(args) > 0 && !(args[0].known && args[0].text == "1") {
			r.fail("the script leaves more than one loop at once")
		}
		w.left = name[0]
		return result(shTrue)
	case "export", "readonly", "local", "typeset", "declare":
		own := name != "export" && name != "readonly"
		for _, a := range args {
			if !a.known {
				if at := strings.IndexByte(a.text, '='); at > 0 && isEnvName(a.text[:at]) {
					if own {
						w.local(a.text[:at])
					}
					w.vars[a.text[:at]] = shValue{shText: shText{}, exported: name == "export"}
					continue
				}
				r.fail("the script sets a variable whose name is not known")
				break
			}
			v, value, sets := strings.Cut(a.text, "=")
			if !isEnvName(v) {
				continue // an option
			}
			if own {
				w.local(v)
			}
			old, there := w.vars[v]
			switch {
			case sets:
				old.shText, old.unset = shKnown(value), false
			case !there:
				old.unset = true
				old.shText = shKnown("")
			case own && old.text != "":
				old.shText = shText{} // some shells keep the value here and some do not
			}
			old.exported = old.exported || name == "export"
			w.vars[v] = old
		}
		return result(shTrue)
	case "unset":
		for _, a := range args {
			if a.known && isEnvName(a.text) {
				w.vars[a.text] = shValue{shText: shKnown(""), unset: true}
			}
		}
		return result(shTrue)
	case "read":
		for _, a := range args {
			if a.known && isEnvName(a.text) {
				w.set(a.text, shText{})
			}
		}
		return result(shUnsure)
	case "shift":
		n := 1
		if len(args) == 1 && args[0].known {
			n, _ = strconv.Atoi(args[0].text)
		}
		if n >= 0 && n <= len(w.args) {
			w.args = w.args[n:]
		}
		return result(shTrue)
	case "set":
		for i, a := range args {
			if a.known && a.text == "--" {
				w.args = slices.Clone(args[i+1:])
				break
			}
		}
		return result(shTrue)
	case "eval":
		all := make([]string, len(args))
		for i, a := range args {
			if !a.known {
				r.fail("the script puts a command together that is not known")
				return []*shWorld{w}
			}
			all[i] = a.text
		}
		node, err := parseShell(strings.Join(all, " "))
		if err != nil {
			r.err = err
			return []*shWorld{w}
		}
		return r.run(node, w)
	case ".", "source":
		return r.source(args, w)
	case "exec":
		for len(args) > 0 && args[0].known && strings.HasPrefix(args[0].text, "-") {
			if args[0].text == "-a" && len(args) > 1 {
				args = args[1:]
			}
			args = args[1:]
		}
		if len(args) == 0 {
			return result(shTrue)
		}
		out := r.command(args, env, w)
		for _, w := range out {
			w.left = 'x'
		}
		return out
	case "command":
		if len(args) > 0 && args[0].known && !strings.HasPrefix(args[0].text, "-") {
			return r.command(args, env, w)
		}
		return result(shUnsure)
	case "cd":
		to := shText{}
		if len(args) == 1 && args[0].known {
			switch text := args[0].text; {
			case strings.HasPrefix(text, "/"):
				to = shKnown(cleanAbs(text))
			case w.vars["PWD"].known && text != "-" && text != "":
				to = shKnown(cleanAbs(w.vars["PWD"].text + "/" + text))
			}
		}
		w.vars["PWD"] = shValue{shText: to}
		return result(shTrue)
	case "alias":
		for _, a := range args {
			if v, value, ok := strings.Cut(a.text, "="); ok && a.known && len(r.aliases) < 100 {
				r.aliases[v] = value
			}
		}
		return result(shTrue)
	case "trap":
		// The command can run at the end, whatever happens.
		if len(args) > 1 {
			switch text := args[0]; {
			case !text.known:
				r.record([]shText{{}}, env, w)
			case text.text != "" && text.text != "-" && strings.Trim(text.text, "0123456789") != "":
				r.more(text.text, w)
			}
		}
		return result(shTrue)
	case "yesno":
		if len(args) == 1 && args[0].known {
			value := args[0].text
			if v, ok := w.vars[value]; ok && !slices.Contains(onOff, strings.ToLower(value)) {
				if !v.known {
					return result(shUnsure)
				}
				value = v.text
			}
			return result(shBool(slices.Contains(onOff[:4], strings.ToLower(value))))
		}
		return result(shUnsure)
	case "eend", "log_end_msg":
		if len(args) > 0 && args[0].known {
			return result(shBool(args[0].text == "0"))
		}
		return result(shUnsure)
	}
	if shQuiet[name] {
		return result(shTrue)
	}
	r.record(words, env, w)
	return result(shUnsure)
}

var onOff = []string{"yes", "true", "on", "1", "no", "false", "off", "0"}

func (r *shRunner) source(args []shText, w *shWorld) []*shWorld {
	if len(args) == 0 || !args[0].known {
		r.fail("the script reads another file whose name is not known")
		return []*shWorld{w}
	}
	file := args[0].text
	if shLibraries[file] {
		w.status = shTrue
		return []*shWorld{w}
	}
	if !strings.HasPrefix(file, "/") {
		r.fail("the script reads the file %s, whose directory is not known", printable(file, 80))
		return []*shWorld{w}
	}
	data, err := r.c.readFile(r.ctx, file, maxShellBytes)
	if isNotExist(err) {
		w.status = shFalse
		return []*shWorld{w}
	}
	if err != nil {
		r.err = fmt.Errorf("%s: %w", file, err)
		return []*shWorld{w}
	}
	r.files = append(r.files, cleanAbs(file))
	if r.calls++; r.calls > maxShellCalls {
		r.fail("files read each other too often")
		return []*shWorld{w}
	}
	out, err := r.text(string(data), w)
	r.calls--
	if err != nil {
		if r.err == nil || r.err == err {
			r.err = fmt.Errorf("%s: %w", file, err)
		}
		return []*shWorld{w}
	}
	for _, w := range out {
		if w.left == 'r' {
			w.left = 0
		}
	}
	return out
}

// record notes a program that the script starts.
func (r *shRunner) record(words []shText, env map[string]shText, w *shWorld) {
	if first := words[0]; first.known && (len(r.before) > 0 || len(r.after) > 0) && !strings.Contains(first.text, "/") {
		if file := r.find(first.text); file != "" {
			words = append([]shText{shKnown(file)}, words[1:]...)
		}
	}
	all := maps.Clone(env)
	if all == nil {
		all = map[string]shText{}
	}
	for name, v := range w.vars {
		if _, own := all[name]; v.exported && !v.unset && !own {
			all[name] = v.shText
		}
	}
	dir := w.vars["PWD"]
	if first := words[0]; first.known && dir.known && strings.Contains(first.text, "/") && !strings.HasPrefix(first.text, "/") {
		words = append([]shText{shKnown(cleanAbs(dir.text + "/" + first.text))}, words[1:]...)
	}
	key := fmt.Sprint(words, dir.shText)
	for _, name := range sortedKeys(all) {
		key += "\x00" + name + fmt.Sprint(all[name])
	}
	if at, ok := r.seen[key]; ok && at < len(r.commands) {
		r.commands[at].ways = common(r.commands[at].ways, w.ways)
		return
	}
	r.seen[key] = len(r.commands)
	r.commands = append(r.commands, shCommand{slices.Clone(words), all, maps.Clone(w.ways), dir.text})
}

// joined puts the words of a value into one text.
func joined(fields []shText) shText {
	texts := make([]string, len(fields))
	for i, f := range fields {
		if !f.known {
			return shText{}
		}
		texts[i] = f.text
	}
	return shKnown(strings.Join(texts, " "))
}

// fields expands a word. whole keeps it one word, as in an assignment. A word
// that is not known has what is known of its beginning as its text.
func (r *shRunner) fields(word shWord, w *shWorld, whole bool) []shText {
	out := r.expand(word, w, whole, false)
	for i := 0; i < len(out); i++ {
		if out[i].glob {
			files := r.glob(out[i].text)
			out = append(out[:i:i], append(files, out[i+1:]...)...)
			i += len(files) - 1
		}
	}
	return out
}

// glob replaces a pattern by the files that it matches.
func (r *shRunner) glob(pattern string) []shText {
	unknown := []shText{{}}
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "\\{") || slices.ContainsFunc(shVolatile, func(dir string) bool { return strings.HasPrefix(cleanAbs(pattern)+"/", dir) }) {
		return unknown
	}
	files, err := r.c.glob(r.ctx, pattern)
	switch {
	case err != nil || len(files) > maxShellLoop:
		return unknown
	case len(files) == 0:
		return []shText{shKnown(pattern)} // a shell leaves it as it is
	}
	out := make([]shText, len(files))
	for i, f := range files {
		out[i] = shKnown(f)
	}
	return out
}

// expand is fields, and splits also what stands in the word itself when it is
// the default value of a parameter: ${x:-a b} are two words.
func (r *shRunner) expand(word shWord, w *shWorld, whole, inside bool) []shText {
	var out []shText
	cur, started := shKnown(""), false
	add := func(t shText) {
		started = true
		if cur.known {
			cur.text += t.text
		}
		cur.known = cur.known && (t.known || t.glob)
		cur.glob = cur.glob || t.glob
	}
	flush := func() {
		if started {
			if cur.glob = cur.glob && cur.known; cur.glob {
				cur.known = false
			}
			out = append(out, cur)
		}
		cur, started = shKnown(""), false
	}
	blank := func(ch byte) bool { return strings.IndexByte(" \t\n", ch) >= 0 }
	split := func(value shText) {
		if !value.known || r.oddSplit(value.text, w) {
			add(shText{})
			return
		}
		if value.text == "" {
			return
		}
		parts := strings.FieldsFunc(value.text, func(c rune) bool { return c == ' ' || c == '\t' || c == '\n' })
		if blank(value.text[0]) {
			flush()
		}
		for i, f := range parts {
			if i > 0 {
				flush()
			}
			add(shText{text: f, known: !shGlob(f), glob: shGlob(f)})
		}
		if len(parts) > 0 && blank(value.text[len(value.text)-1]) {
			flush()
		}
	}
	if !whole && r.nothing(word, w) {
		return nil
	}
	for _, p := range word {
		if p.kind == 'l' {
			switch {
			case inside && !p.quoted && !whole:
				split(shKnown(p.text))
			case p.quoted || p.text != "":
				add(shText{text: p.text, known: true, glob: !p.quoted && !whole && shGlob(p.text)})
			}
			continue
		}
		if p.kind == 'a' {
			v, ok := w.vars[p.text]
			if !ok || v.list == nil {
				add(shText{})
				continue
			}
			if whole {
				add(joined(v.list))
				continue
			}
			for i, a := range v.list {
				if i > 0 {
					flush()
				}
				if p.quoted {
					add(a)
				} else {
					split(a)
				}
			}
			continue
		}
		if p.kind == 'p' && (p.text == "@" || p.text == "*" && !p.quoted) && p.op == "" && !whole {
			for i, a := range w.args {
				if i > 0 {
					flush()
				}
				if p.quoted {
					add(a)
				} else {
					split(a)
				}
			}
			continue
		}
		value, isDefault := r.value(p, w)
		switch {
		case p.quoted || whole:
			add(value)
		case isDefault:
			for i, f := range r.expand(p.arg, w, false, true) {
				if i > 0 {
					flush()
				}
				add(f)
			}
		default:
			split(value)
		}
	}
	flush()
	if whole && len(out) == 0 {
		return []shText{shKnown("")}
	}
	return out
}

// nothing reports whether a word is "$@" or "${a[@]}" of an empty list, which is
// no word at all.
func (r *shRunner) nothing(word shWord, w *shWorld) bool {
	lists := 0
	for _, p := range word {
		switch {
		case p.kind == 'l' && p.text == "":
		case p.kind == 'p' && p.text == "@" && p.op == "" && len(w.args) == 0:
			lists++
		case p.kind == 'a' && w.vars[p.text].list != nil && len(w.vars[p.text].list) == 0:
			lists++
		default:
			return false
		}
	}
	return lists > 0
}

// oddSplit reports whether the script has changed what separates words, and the
// text has something that this concerns.
func (r *shRunner) oddSplit(text string, w *shWorld) bool {
	ifs, ok := w.vars["IFS"]
	if !ok || ifs.unset || ifs.known && ifs.text == " \t\n" {
		return false
	}
	return !ifs.known || strings.ContainsAny(text, ifs.text+" \t\n")
}

// shGlob reports whether a word is a pattern that a shell replaces by the names
// of files. "[" on its own is the name of a command.
func shGlob(s string) bool {
	if strings.ContainsAny(s, "*?") {
		return true
	}
	at := strings.IndexByte(s, '[')
	return at >= 0 && strings.IndexByte(s[at:], ']') > 1
}

// shOutside are variables that a script often has from outside. When it does
// not set them, their value is not known.
var shOutside = wordSet("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "HOSTNAME", "PWD", "OLDPWD", "UID", "EUID", "PPID", "IFS",
	"INVOCATION_ID", "NOTIFY_SOCKET", "RC_RUNLEVEL", "RUNLEVEL", "PREVLEVEL", "runlevel", "previous")

// value returns the value of a parameter or of the output of a command.
// isDefault is true when it is the word that stands behind the name, as in
// ${x:-word}.
func (r *shRunner) value(p shPart, w *shWorld) (v shText, isDefault bool) {
	if p.kind == 'c' {
		return r.output(p.text, w), false
	}
	set := true
	switch name := p.text; name {
	case "@", "*":
		if v = joined(w.args); r.oddSplit("  ", w) && len(w.args) > 1 {
			v = shText{}
		}
	case "#":
		v = shKnown(strconv.Itoa(len(w.args)))
	case "?":
		switch w.status {
		case shTrue:
			v = shKnown("0")
		}
	case "0":
		v = shText{text: r.name, known: r.name != ""}
	case "$", "!", "-":
	default:
		if name[0] >= '1' && name[0] <= '9' {
			n, _ := strconv.Atoi(name)
			if set = n <= len(w.args); set {
				v = w.args[n-1]
			} else {
				v = shKnown("")
			}
			break
		}
		if have, ok := w.vars[name]; ok {
			v, set = have.shText, !have.unset
			break
		}
		set = false
		v = shText{known: !r.openEnv && !shOutside[name]}
	}
	arg := func() shText { return joined(r.fields(p.arg, w, true)) }
	switch p.op {
	case "", ":?", "?":
		return v, false
	case "len":
		if !v.known {
			return shText{}, false
		}
		return shKnown(strconv.Itoa(len(v.text))), false
	case "sub":
		from, _ := strconv.Atoi(p.arg[0].text)
		if !v.known {
			return shText{}, false
		}
		text := v.text[min(from, len(v.text)):]
		if n, err := strconv.Atoi(p.arg[1].text); err == nil {
			text = text[:min(n, len(text))]
		}
		return shKnown(text), false
	case ":-", "-", ":=", "=":
		if !v.known {
			// Without a colon it only matters whether there is one.
			return shText{}, false
		}
		if v.text != "" || set && p.op[0] != ':' {
			return v, false
		}
		v = arg()
		if strings.HasSuffix(p.op, "=") {
			if isEnvName(p.text) {
				w.set(p.text, v)
			}
			return v, false
		}
		return v, true
	case ":+", "+":
		switch {
		case p.op == "+" && set:
			return arg(), true
		case !v.known:
			return shText{}, false
		case v.text == "":
			return shKnown(""), false
		}
		return arg(), true
	}
	re, known := r.pattern(p.arg, w)
	if !v.known || !known || len(v.text) > 4096 {
		return shText{}, false
	}
	return shKnown(cutPattern(v.text, re, p.op)), false
}

// cutPattern removes the shortest or longest part at one end that matches.
func cutPattern(s string, re *regexp.Regexp, op string) string {
	found := -1
	for n := 0; n <= len(s); n++ {
		part, rest := s[:n], s[n:]
		if op[0] == '%' {
			part, rest = s[len(s)-n:], s[:len(s)-n]
		}
		if re.MatchString(part) {
			found = len(rest)
			if len(op) == 1 {
				break
			}
		}
	}
	switch {
	case found < 0:
		return s
	case op[0] == '%':
		return s[:found]
	}
	return s[len(s)-found:]
}

const anyPattern = `^(?s:.*)$`

// pattern turns a word into the expression of a shell pattern.
func (r *shRunner) pattern(word shWord, w *shWorld) (*regexp.Regexp, bool) {
	var b strings.Builder
	b.WriteString("^")
	for _, p := range word {
		text := p.text
		if p.kind != 'l' {
			v, _ := r.value(p, w)
			if !v.known {
				return nil, false
			}
			text = v.text
		}
		if p.quoted {
			b.WriteString(regexp.QuoteMeta(text))
			continue
		}
		for i := 0; i < len(text); i++ {
			switch ch := text[i]; ch {
			case '*':
				b.WriteString("(?s:.*)")
			case '?':
				b.WriteString("(?s:.)")
			case '[':
				end := strings.IndexByte(text[i+1:], ']')
				if end < 1 || strings.ContainsAny(text[i+1:i+1+end], `[\`) {
					return nil, false
				}
				set := text[i+1 : i+1+end]
				if set[0] == '!' {
					set = "^" + set[1:]
				}
				b.WriteString("[" + set + "]")
				i += end + 1
			default:
				b.WriteString(regexp.QuoteMeta(string(ch)))
			}
		}
	}
	b.WriteString("$")
	if b.Len() > 4096 {
		return nil, false
	}
	re, err := regexp.Compile(b.String())
	return re, err == nil
}

// output returns the output of a command where that is known without running
// it.
func (r *shRunner) output(text string, w *shWorld) shText {
	node, err := parseShell(text)
	if err != nil {
		r.err = err
		return shText{}
	}
	if len(node.parts) == 1 && node.parts[0].kind == "simple" && len(node.parts[0].assigns) == 0 {
		var words []shText
		for _, word := range node.parts[0].words {
			words = append(words, r.fields(word, w, false)...)
		}
		known := !slices.ContainsFunc(words, func(t shText) bool { return !t.known })
		if known && len(words) > 1 {
			switch words[0].text {
			case "echo":
				if text := r.printed(words); text.known {
					return text
				}
			case "cat":
				if len(words) == 2 {
					return r.content(words[1].text)
				}
			case "command", "which", "type":
				name := words[len(words)-1].text
				if words[0].text != "which" && !slices.Contains([]string{"-v", "-p", "-P"}, words[1].text) || strings.HasPrefix(name, "-") {
					break
				}
				if strings.HasPrefix(name, "/") {
					return shKnown(name)
				}
				if file := r.find(name); file != "" && r.funcs[name] == nil {
					return shKnown(file)
				}
			case "dirname":
				if len(words) == 2 {
					return shKnown(path.Dir(words[1].text))
				}
			case "basename":
				if len(words) <= 3 {
					base := path.Base(words[1].text)
					if len(words) == 3 && base != words[2].text {
						base = strings.TrimSuffix(base, words[2].text)
					}
					return shKnown(base)
				}
			}
		}
	}
	r.run(node, w.copy())
	return shText{}
}

// printed returns what echo and printf write, without the end of the line.
func (r *shRunner) printed(words []shText) shText {
	if len(words) < 2 || slices.ContainsFunc(words, func(t shText) bool { return !t.known }) {
		return shText{}
	}
	switch path.Base(words[0].text) {
	case "echo":
		if !strings.HasPrefix(words[1].text, "-") {
			return joined(words[1:])
		}
	case "printf":
		if len(words) == 2 && !strings.ContainsAny(strings.ReplaceAll(words[1].text, `\n`, ""), `%\`) {
			return shKnown(strings.TrimRight(strings.ReplaceAll(words[1].text, `\n`, "\n"), "\n"))
		}
		if len(words) == 3 && slices.Contains([]string{"%s", `%s\n`}, words[1].text) {
			return words[2]
		}
	}
	return shText{}
}

// content returns what a file holds, for $(cat file).
func (r *shRunner) content(file string) shText {
	if !strings.HasPrefix(file, "/") || slices.ContainsFunc(shVolatile, func(dir string) bool { return strings.HasPrefix(cleanAbs(file), dir) }) {
		return shText{}
	}
	data, err := r.c.readFile(r.ctx, file, maxShellValue)
	if err != nil || strings.IndexByte(string(data), 0) >= 0 {
		return shText{}
	}
	r.files = append(r.files, cleanAbs(file))
	return shKnown(strings.TrimRight(string(data), "\n"))
}

// shVolatile are directories whose content depends on what runs.
var shVolatile = []string{"/run/", "/var/run/", "/proc/", "/sys/", "/dev/", "/tmp/", "/var/lock/", "/var/tmp/", "/var/log/"}

// test evaluates the words of "[" without the last one.
func (r *shRunner) test(args []shText) shTruth {
	split := func(op string) (shTruth, shTruth, bool) {
		for i := len(args) - 2; i > 0; i-- {
			if args[i].known && args[i].text == op {
				// "-a" as the operand of a comparison is not an operator.
				if i >= 2 && args[i-1].known && (args[i-1].text == "=" || args[i-1].text == "!=") {
					continue
				}
				return r.test(args[:i]), r.test(args[i+1:]), true
			}
		}
		return 0, 0, false
	}
	if len(args) > 3 {
		if a, b, ok := split("-o"); ok {
			switch {
			case a == shTrue || b == shTrue:
				return shTrue
			case a == shFalse && b == shFalse:
				return shFalse
			}
			return shUnsure
		}
		if a, b, ok := split("-a"); ok {
			switch {
			case a == shFalse || b == shFalse:
				return shFalse
			case a == shTrue && b == shTrue:
				return shTrue
			}
			return shUnsure
		}
	}
	if len(args) > 1 && args[0].known && args[0].text == "!" {
		return r.test(args[1:]).not()
	}
	for _, a := range args {
		if !a.known {
			return shUnsure
		}
	}
	switch len(args) {
	case 0:
		return shFalse
	case 1:
		return shBool(args[0].text != "")
	case 2:
		return r.testFile(args[0].text, args[1].text)
	case 3:
		a, b := args[0].text, args[2].text
		switch op := args[1].text; op {
		case "=", "==":
			return shBool(a == b)
		case "!=":
			return shBool(a != b)
		case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
			x, err1 := strconv.Atoi(a)
			y, err2 := strconv.Atoi(b)
			if err1 != nil || err2 != nil {
				return shFalse
			}
			return shBool(map[string]bool{"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op])
		}
	}
	return shUnsure
}

func (r *shRunner) testFile(op, file string) shTruth {
	switch op {
	case "-z":
		return shBool(file == "")
	case "-n":
		return shBool(file != "")
	case "-e", "-f", "-d", "-r", "-x", "-s":
	default:
		return shUnsure
	}
	if !strings.HasPrefix(file, "/") {
		return shUnsure
	}
	file = cleanAbs(file)
	for _, dir := range shVolatile {
		if strings.HasPrefix(file+"/", dir) {
			return shUnsure
		}
	}
	fi, err := r.c.stat(r.ctx, file)
	switch {
	case isNotExist(err):
		return shFalse
	case err != nil:
		return shUnsure
	case op == "-d":
		return shBool(fi.IsDir)
	case op == "-f":
		return shBool(!fi.IsDir)
	case op == "-s":
		return shBool(fi.Size > 0)
	case op == "-x":
		return shBool(fi.Mode&0o111 != 0)
	}
	return shTrue
}
