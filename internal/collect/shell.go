package collect

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Many services are started by shell scripts: the services of OpenRC, the
// scripts in /etc/init.d, rc.local, the start script of Webmin, a line of
// cron. What such a script starts, and with which options, depends on
// variables and conditions. This file reads the language, and shellrun.go works
// out what a script can start. No shell runs, on no machine.
//
// The reader knows the language of POSIX and the few extensions that init
// scripts use. Text that it does not follow is an error, and then nothing is
// known about what the script starts.

// errShell marks a script that the reader does not follow.
var errShell = errors.New("the shell script is not one that this engine can follow")

const (
	maxShellBytes = 256 << 10
	maxShellDepth = 40
	maxShellNodes = 20000
)

// shPart is a piece of a word.
type shPart struct {
	kind   byte   // 'l' text, 'p' parameter, 'c' output of a command, 'a' every element of an array
	text   string // the text, the name of the parameter or the command
	quoted bool   // inside quotes, or escaped: it is not split and matches itself
	op     string // of a parameter: ":-", "-", ":=", "=", ":+", "+", ":?", "?", "#", "##", "%", "%%", "len", "sub"
	arg    shWord // what follows the operator
}

type shWord []shPart

type shAssign struct {
	name  string
	value shWord
	more  bool     // "+=": the value goes behind the one that is there
	list  []shWord // of an array: name=(...)
	array bool
}

// shNode is a command. kind says which of the fields count.
type shNode struct {
	kind string // "simple", "pipe", "if", "case", "for", "while", "group", "subshell", "func", "list"
	// simple
	assigns []shAssign
	words   []shWord
	// stdin is the document that the command reads: <<EOF.
	stdin   string
	hasText bool
	// pipe: the commands. negate is "!".
	parts  []*shNode
	negate bool
	// list: parts joined by ops: ";", "&", "&&", "||". ops[i] stands behind
	// parts[i].
	ops []string
	// if: conditions and bodies in pairs, and the last body. while: cond and
	// body. until is negate.
	conds, bodies []*shNode
	last          *shNode
	// case: the word, and for each body its patterns. for: name and words.
	word     shWord
	patterns [][]shWord
	name     string
	listed   bool // for: "in" stands there
	body     *shNode
}

type shParser struct {
	s     string
	pos   int
	depth int
	nodes int
	// heredocs are the documents that start on the next line.
	heredocs []heredoc
}

type heredoc struct {
	end  string
	node *shNode // the command that reads it
}

// parseShell reads a script.
func parseShell(text string) (node *shNode, err error) {
	if len(text) > maxShellBytes {
		return nil, fmt.Errorf("the script is larger than %d bytes: %w", maxShellBytes, errShell)
	}
	if strings.IndexByte(text, 0) >= 0 {
		return nil, fmt.Errorf("not a text file: %w", errShell)
	}
	p := &shParser{s: strings.ReplaceAll(text, "\r\n", "\n")}
	node, err = p.list(nil)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.s) {
		return nil, p.fail("a word or a sign where none can stand")
	}
	return node, nil
}

func (p *shParser) fail(what string) error {
	line := 1 + strings.Count(p.s[:min(p.pos, len(p.s))], "\n")
	return fmt.Errorf("line %d has %s: %w", line, what, errShell)
}

// blanks skips white space inside a line, continued lines and a comment.
func (p *shParser) blanks() {
	for p.pos < len(p.s) {
		switch {
		case p.s[p.pos] == ' ' || p.s[p.pos] == '\t':
			p.pos++
		case strings.HasPrefix(p.s[p.pos:], "\\\n"):
			p.pos += 2
		case p.s[p.pos] == '#':
			for p.pos < len(p.s) && p.s[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

// newlines skips the ends of lines, with the documents that follow them.
func (p *shParser) newlines() error {
	for {
		p.blanks()
		if p.pos >= len(p.s) || p.s[p.pos] != '\n' {
			return nil
		}
		if err := p.endLine(); err != nil {
			return err
		}
	}
}

func (p *shParser) endLine() error {
	p.pos++
	for _, doc := range p.heredocs {
		var text strings.Builder
		for {
			if p.pos >= len(p.s) {
				break // a shell warns and goes on
			}
			line, _, _ := strings.Cut(p.s[p.pos:], "\n")
			p.pos = min(p.pos+len(line)+1, len(p.s))
			if strings.TrimLeft(line, "\t") == doc.end {
				break
			}
			text.WriteString(line + "\n")
		}
		if doc.node != nil {
			doc.node.stdin, doc.node.hasText = text.String(), true
		}
	}
	p.heredocs = nil
	return nil
}

// operator returns the operator at the position, "" when there is none.
func (p *shParser) operator() string {
	rest := p.s[p.pos:]
	for _, op := range []string{"&&", "||", ";;&", ";&", ";;", "|&", ";", "&", "|", "(", ")"} {
		if strings.HasPrefix(rest, op) {
			if op == "&" && strings.HasPrefix(rest, "&>") {
				return ""
			}
			return op
		}
	}
	return ""
}

// peekToken returns the word or operator at the position, for a reserved word
// or a message.
func (p *shParser) peekToken() string {
	if op := p.operator(); op != "" {
		return op
	}
	end := p.pos
	for end < len(p.s) && strings.IndexByte(" \t\n;&|()<>\"'\\$`", p.s[end]) < 0 {
		end++
	}
	if end < len(p.s) && strings.IndexByte("\"'\\$`", p.s[end]) >= 0 {
		return "" // a word with more to it is no reserved word
	}
	return p.s[p.pos:end]
}

var shReservedEnd = wordSet("then", "else", "elif", "fi", "do", "done", "esac", "}", ")", ";;", ";&", ";;&")

// list reads commands up to one of the reserved words, which stays unread. nil
// means up to the end of the text.
func (p *shParser) list(until map[string]bool) (*shNode, error) {
	if p.depth++; p.depth > maxShellDepth {
		return nil, p.fail("commands that are nested too deep")
	}
	defer func() { p.depth-- }()
	out := &shNode{kind: "list"}
	for {
		if err := p.newlines(); err != nil {
			return nil, err
		}
		if p.pos >= len(p.s) {
			if until != nil {
				return nil, p.fail("a command that does not end")
			}
			return out, nil
		}
		token := p.peekToken()
		if until[token] {
			return out, nil
		}
		if shReservedEnd[token] {
			return nil, p.fail("an unexpected " + token)
		}
		cmd, err := p.pipeline()
		if err != nil {
			return nil, err
		}
		p.blanks()
		op := ";"
		if p.pos < len(p.s) {
			switch p.operator() {
			case ";":
				p.pos++
			case "&":
				p.pos++
				op = "&"
			case "&&", "||":
				op = p.operator()
				p.pos += 2
				if err := p.newlines(); err != nil {
					return nil, err
				}
				if p.pos >= len(p.s) {
					return nil, p.fail("a command that does not end")
				}
			case "":
				if p.s[p.pos] != '\n' {
					return nil, p.fail("text behind a command")
				}
			case ")", ";;", ";&", ";;&":
			default:
				return nil, p.fail("an unexpected operator")
			}
		}
		out.parts, out.ops = append(out.parts, cmd), append(out.ops, op)
	}
}

func (p *shParser) pipeline() (*shNode, error) {
	out := &shNode{kind: "pipe"}
	p.blanks()
	for p.peekToken() == "!" {
		out.negate = !out.negate
		p.pos++
		p.blanks()
	}
	for {
		cmd, err := p.command()
		if err != nil {
			return nil, err
		}
		out.parts = append(out.parts, cmd)
		p.blanks()
		op := ""
		if p.pos < len(p.s) {
			op = p.operator()
		}
		if op != "|" && op != "|&" {
			if len(out.parts) == 1 && !out.negate {
				return out.parts[0], nil
			}
			return out, nil
		}
		p.pos += len(op)
		if err := p.newlines(); err != nil {
			return nil, err
		}
	}
}

func (p *shParser) expect(word string) error {
	if err := p.newlines(); err != nil {
		return err
	}
	if p.pos >= len(p.s) || p.peekToken() != word {
		return p.fail("no " + word)
	}
	p.pos += len(word)
	return nil
}

func (p *shParser) block(until ...string) (*shNode, error) { return p.list(wordSet(until...)) }

func (p *shParser) command() (*shNode, error) {
	if p.nodes++; p.nodes > maxShellNodes {
		return nil, p.fail("more commands than this engine reads")
	}
	p.blanks()
	if p.pos >= len(p.s) {
		return nil, p.fail("a command that does not end")
	}
	var out *shNode
	var err error
	switch token := p.peekToken(); token {
	case "(":
		if strings.HasPrefix(p.s[p.pos:], "((") {
			return nil, p.fail("arithmetic")
		}
		p.pos++
		out = &shNode{kind: "subshell"}
		if out.body, err = p.block(")"); err != nil {
			return nil, err
		}
		p.pos++
	case "{":
		p.pos++
		out = &shNode{kind: "group"}
		if out.body, err = p.block("}"); err != nil {
			return nil, err
		}
		p.pos++
	case "if":
		p.pos += 2
		out = &shNode{kind: "if"}
		for {
			cond, err := p.block("then")
			if err != nil {
				return nil, err
			}
			p.pos += len("then")
			body, err := p.block("elif", "else", "fi")
			if err != nil {
				return nil, err
			}
			out.conds, out.bodies = append(out.conds, cond), append(out.bodies, body)
			next := p.peekToken()
			p.pos += len(next)
			if next == "elif" {
				continue
			}
			if next == "else" {
				if out.last, err = p.block("fi"); err != nil {
					return nil, err
				}
				p.pos += len("fi")
			}
			break
		}
	case "while", "until":
		p.pos += len(token)
		out = &shNode{kind: "while", negate: token == "until"}
		cond, err := p.block("do")
		if err != nil {
			return nil, err
		}
		p.pos += len("do")
		if out.body, err = p.block("done"); err != nil {
			return nil, err
		}
		p.pos += len("done")
		out.conds = []*shNode{cond}
	case "for":
		p.pos += len("for")
		p.blanks()
		out = &shNode{kind: "for", name: p.peekToken()}
		if !isEnvName(out.name) {
			return nil, p.fail("a loop without a name")
		}
		p.pos += len(out.name)
		if err := p.newlines(); err != nil {
			return nil, err
		}
		if p.peekToken() == "in" {
			out.listed = true
			p.pos += 2
			for p.blanks(); p.pos < len(p.s) && p.operator() == "" && p.s[p.pos] != '\n'; p.blanks() {
				w, err := p.readWord()
				if err != nil {
					return nil, err
				}
				out.words = append(out.words, w)
			}
		}
		p.blanks()
		if p.pos < len(p.s) && p.s[p.pos] == ';' {
			p.pos++
		}
		if err := p.expect("do"); err != nil {
			return nil, err
		}
		if out.body, err = p.block("done"); err != nil {
			return nil, err
		}
		p.pos += len("done")
	case "case":
		p.pos += len("case")
		p.blanks()
		out = &shNode{kind: "case"}
		if out.word, err = p.readWord(); err != nil {
			return nil, err
		}
		if err := p.expect("in"); err != nil {
			return nil, err
		}
		if err := p.caseItems(out); err != nil {
			return nil, err
		}
	case "function":
		p.pos += len("function")
		p.blanks()
		name := p.peekToken()
		p.pos += len(name)
		p.blanks()
		if strings.HasPrefix(p.s[p.pos:], "()") {
			p.pos += 2
		}
		return p.function(name)
	case "[[", "select", "coproc":
		return nil, p.fail("a " + token)
	default:
		if name := token; name != "" && isFunctionName(name) {
			rest := strings.TrimLeft(p.s[p.pos+len(name):], " \t")
			if strings.HasPrefix(rest, "(") {
				inside := strings.TrimLeft(rest[1:], " \t")
				if !strings.HasPrefix(inside, ")") {
					return nil, p.fail("an unexpected (")
				}
				p.pos = len(p.s) - len(inside) + 1
				return p.function(name)
			}
		}
		return p.simple()
	}
	// Redirections of the whole command.
	for {
		p.blanks()
		more, err := p.redirection()
		if err != nil {
			return nil, err
		}
		if !more {
			return out, nil
		}
	}
}

func isFunctionName(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r == '_' || r == '-' || r == '.' || r == ':' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) < 0
}

func (p *shParser) function(name string) (*shNode, error) {
	if err := p.newlines(); err != nil {
		return nil, err
	}
	if token := p.peekToken(); token != "{" && token != "(" && token != "if" && token != "case" {
		return nil, p.fail("a function without a body")
	}
	body, err := p.command()
	if err != nil {
		return nil, err
	}
	return &shNode{kind: "func", name: name, body: body}, nil
}

func (p *shParser) caseItems(out *shNode) error {
	for {
		if err := p.newlines(); err != nil {
			return err
		}
		if p.pos >= len(p.s) {
			return p.fail("a case that does not end")
		}
		if p.peekToken() == "esac" {
			p.pos += len("esac")
			return nil
		}
		if p.s[p.pos] == '(' {
			p.pos++
		}
		var patterns []shWord
		for {
			p.blanks()
			w, err := p.readWord()
			if err != nil {
				return err
			}
			patterns = append(patterns, w)
			p.blanks()
			if p.pos >= len(p.s) {
				return p.fail("a case that does not end")
			}
			ch := p.s[p.pos]
			p.pos++
			if ch == ')' {
				break
			}
			if ch != '|' {
				return p.fail("a pattern without a )")
			}
		}
		body, err := p.block(";;", "esac")
		if err != nil {
			return err
		}
		if p.peekToken() == ";;" {
			p.pos += 2
		}
		out.patterns, out.bodies = append(out.patterns, patterns), append(out.bodies, body)
	}
}

func (p *shParser) simple() (*shNode, error) {
	out := &shNode{kind: "simple"}
	for {
		p.blanks()
		if p.pos >= len(p.s) || p.s[p.pos] == '\n' || p.operator() != "" {
			break
		}
		docs := len(p.heredocs)
		if more, err := p.redirection(); err != nil {
			return nil, err
		} else if more {
			for i := docs; i < len(p.heredocs); i++ {
				p.heredocs[i].node = out
			}
			continue
		}
		w, err := p.readWord()
		if err != nil {
			return nil, err
		}
		if len(out.words) == 0 {
			if a, ok := assignment(w); ok {
				if len(a.value) == 0 && p.pos < len(p.s) && p.s[p.pos] == '(' {
					if a.list, err = p.elements(); err != nil {
						return nil, err
					}
					a.array = true
				}
				out.assigns = append(out.assigns, a)
				continue
			}
		}
		out.words = append(out.words, w)
	}
	if len(out.words) == 0 && len(out.assigns) == 0 {
		// Only a redirection, or an operator where a command should be.
		if p.pos < len(p.s) && p.operator() != "" && p.operator() != ";" && p.operator() != "&" && p.operator() != ")" {
			return nil, p.fail("an operator without a command")
		}
	}
	return out, nil
}

// elements reads the words of an array: (a "b c" $d).
func (p *shParser) elements() ([]shWord, error) {
	p.pos++
	var out []shWord
	for {
		if err := p.newlines(); err != nil {
			return nil, err
		}
		if p.pos >= len(p.s) {
			return nil, p.fail("an array that does not end")
		}
		if p.s[p.pos] == ')' {
			p.pos++
			return out, nil
		}
		w, err := p.readWord()
		if err != nil {
			return nil, err
		}
		if len(w) > 0 && w[0].kind == 'l' && !w[0].quoted && strings.HasPrefix(w[0].text, "[") && strings.Contains(w[0].text, "]=") {
			return nil, p.fail("an array with keys")
		}
		out = append(out, w)
	}
}

// assignment splits a word of the form NAME=value or NAME+=value.
func assignment(w shWord) (shAssign, bool) {
	if len(w) == 0 || w[0].kind != 'l' || w[0].quoted {
		return shAssign{}, false
	}
	name, rest, ok := strings.Cut(w[0].text, "=")
	name, more := strings.CutSuffix(name, "+")
	if !ok || !isEnvName(name) {
		return shAssign{}, false
	}
	value := append(shWord{}, w[1:]...)
	if rest != "" {
		value = append(shWord{{kind: 'l', text: rest}}, value...)
	}
	return shAssign{name: name, value: value, more: more}, true
}

// redirection skips one redirection. What a script writes and reads does not
// count here.
func (p *shParser) redirection() (bool, error) {
	at := p.pos
	for at < len(p.s) && p.s[at] >= '0' && p.s[at] <= '9' {
		at++
	}
	rest := p.s[at:]
	op := ""
	for _, o := range []string{"<<<", "<<-", "<<", "<&", "<>", "<", "&>>", "&>", ">>", ">&", ">|", ">"} {
		if strings.HasPrefix(rest, o) {
			op = o
			break
		}
	}
	if op == "" || strings.HasPrefix(op, "&") && at != p.pos {
		return false, nil
	}
	if strings.HasPrefix(rest, "<(") || strings.HasPrefix(rest, ">(") {
		return false, p.fail("a process as a file")
	}
	p.pos = at + len(op)
	p.blanks()
	w, err := p.readWord()
	if err != nil {
		return false, err
	}
	if op == "<<" || op == "<<-" {
		end := ""
		for _, part := range w {
			end += part.text
		}
		p.heredocs = append(p.heredocs, heredoc{end: end})
	}
	return true, nil
}

// readWord reads one word. It must not be empty.
func (p *shParser) readWord() (shWord, error) {
	var out shWord
	start := p.pos
	for p.pos < len(p.s) {
		ch := p.s[p.pos]
		if strings.IndexByte(" \t\n;&|()<>", ch) >= 0 {
			break
		}
		if strings.HasPrefix(p.s[p.pos:], "\\\n") {
			p.pos += 2
			continue
		}
		parts, err := p.part(false)
		if err != nil {
			return nil, err
		}
		out = append(out, parts...)
	}
	if p.pos == start {
		return nil, p.fail("no word where one is needed")
	}
	if out == nil {
		out = shWord{}
	}
	return out, nil
}

// part reads the next piece of a word. inQuotes is true between double quotes.
func (p *shParser) part(inQuotes bool) (shWord, error) {
	switch ch := p.s[p.pos]; {
	case ch == '\\':
		if p.pos+1 >= len(p.s) {
			p.pos++
			return shWord{{kind: 'l', text: "\\", quoted: true}}, nil
		}
		next := p.s[p.pos+1]
		p.pos += 2
		if inQuotes && strings.IndexByte("$`\"\\\n", next) < 0 {
			return shWord{{kind: 'l', text: "\\" + string(next), quoted: true}}, nil
		}
		if next == '\n' {
			return nil, nil
		}
		return shWord{{kind: 'l', text: string(next), quoted: true}}, nil
	case ch == '\'' && !inQuotes:
		end := strings.IndexByte(p.s[p.pos+1:], '\'')
		if end < 0 {
			return nil, p.fail("a quote that does not end")
		}
		text := p.s[p.pos+1 : p.pos+1+end]
		p.pos += end + 2
		return shWord{{kind: 'l', text: text, quoted: true}}, nil
	case ch == '"' && !inQuotes:
		p.pos++
		out := shWord{{kind: 'l', quoted: true}} // "" is a word
		for {
			if p.pos >= len(p.s) {
				return nil, p.fail("a quote that does not end")
			}
			if p.s[p.pos] == '"' {
				p.pos++
				return out, nil
			}
			parts, err := p.part(true)
			if err != nil {
				return nil, err
			}
			out = append(out, parts...)
		}
	case ch == '`':
		end := p.pos + 1
		for end < len(p.s) && p.s[end] != '`' {
			if p.s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(p.s) {
			return nil, p.fail("a command between backquotes that does not end")
		}
		text := p.s[p.pos+1 : end]
		p.pos = end + 1
		plain := []string{"\\`", "`", "\\$", "$", "\\\\", "\\"}
		if inQuotes {
			plain = append(plain, "\\\"", "\"")
		}
		return shWord{{kind: 'c', text: strings.NewReplacer(plain...).Replace(text), quoted: inQuotes}}, nil
	case ch == '$':
		return p.dollar(inQuotes)
	}
	// Plain text.
	end := p.pos
	stop := " \t\n;&|()<>\"'\\$`"
	if inQuotes {
		stop = "\"\\$`"
	}
	for end < len(p.s) && strings.IndexByte(stop, p.s[end]) < 0 {
		end++
	}
	text := p.s[p.pos:end]
	p.pos = end
	return shWord{{kind: 'l', text: text, quoted: inQuotes}}, nil
}

func (p *shParser) dollar(inQuotes bool) (shWord, error) {
	rest := p.s[p.pos+1:]
	switch {
	case strings.HasPrefix(rest, "(("):
		end := strings.Index(rest, "))")
		if end < 0 {
			return nil, p.fail("arithmetic that does not end")
		}
		p.pos += 1 + end + 2
		return shWord{{kind: 'c', text: ":", quoted: inQuotes}}, nil // a value that is not known
	case strings.HasPrefix(rest, "("):
		start := p.pos + 2
		p.pos = start
		if _, err := p.block(")"); err != nil {
			return nil, err
		}
		text := p.s[start:p.pos]
		p.pos++
		return shWord{{kind: 'c', text: text, quoted: inQuotes}}, nil
	case strings.HasPrefix(rest, "{"):
		p.pos += 2
		return p.brace(inQuotes)
	case !inQuotes && strings.HasPrefix(rest, "'"):
		return nil, p.fail("a $'...' string")
	}
	name := ""
	if len(rest) > 0 && strings.IndexByte("@*#?-$!0123456789", rest[0]) >= 0 {
		name = rest[:1]
	} else {
		name = rest[:envNameLen(rest)]
	}
	p.pos += 1 + len(name)
	if name == "" {
		return shWord{{kind: 'l', text: "$", quoted: inQuotes}}, nil
	}
	return shWord{{kind: 'p', text: name, quoted: inQuotes}}, nil
}

// brace reads what follows "${".
func (p *shParser) brace(inQuotes bool) (shWord, error) {
	out := shPart{kind: 'p', quoted: inQuotes}
	if strings.HasPrefix(p.s[p.pos:], "#") && !strings.HasPrefix(p.s[p.pos:], "#}") {
		out.op = "len"
		p.pos++
	}
	rest := p.s[p.pos:]
	n := envNameLen(rest)
	if n == 0 && len(rest) > 0 && strings.IndexByte("@*#?-$!", rest[0]) >= 0 {
		n = 1
	}
	if n == 0 {
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
	}
	if n == 0 {
		return nil, p.fail("a parameter without a name")
	}
	out.text = rest[:n]
	p.pos += n
	if out.op == "" {
		for _, op := range []string{":-", ":=", ":+", ":?", "##", "%%", "-", "=", "+", "?", "#", "%"} {
			if strings.HasPrefix(p.s[p.pos:], op) {
				out.op = op
				p.pos += len(op)
				break
			}
		}
	}
	if out.op == "" || out.op == "len" {
		if m := shElementsRE.FindString(p.s[p.pos:]); m != "" && out.op == "" && isEnvName(out.text) {
			out.kind = 'a'
			p.pos += len(m)
			return shWord{out}, nil
		}
		if m := shPieceRE.FindStringSubmatch(p.s[p.pos:]); m != nil && out.op == "" {
			out.op, out.arg = "sub", shWord{{kind: 'l', text: m[1]}, {kind: 'l', text: m[2]}}
			p.pos += len(m[0])
			return shWord{out}, nil
		}
		if !strings.HasPrefix(p.s[p.pos:], "}") {
			// ${x: -1}, ${x/a/b} and ${x[1]}: a value that is not known.
			end := strings.IndexByte(p.s[p.pos:], '}')
			if end < 0 {
				return nil, p.fail("a parameter that does not end")
			}
			p.pos += end + 1
			return shWord{{kind: 'c', text: ":", quoted: inQuotes}}, nil
		}
		p.pos++
		return shWord{out}, nil
	}
	if out.op[0] == '#' || out.op[0] == '%' {
		inQuotes = false // quotes around the whole do not reach into a pattern
	}
	for {
		if p.pos >= len(p.s) {
			return nil, p.fail("a parameter that does not end")
		}
		if p.s[p.pos] == '}' {
			p.pos++
			return shWord{out}, nil
		}
		if p.s[p.pos] == '"' {
			// Quotes inside ${...} work also between double quotes.
			parts, err := p.part(false)
			if err != nil {
				return nil, err
			}
			out.arg = append(out.arg, parts...)
			continue
		}
		if ch := p.s[p.pos]; ch == '\\' || ch == '`' || ch == '$' || ch == '\'' && !inQuotes {
			parts, err := p.part(inQuotes)
			if err != nil {
				return nil, err
			}
			out.arg = append(out.arg, parts...)
			continue
		}
		end := p.pos + 1
		for end < len(p.s) && strings.IndexByte("}\"\\'`$", p.s[end]) < 0 {
			end++
		}
		out.arg = append(out.arg, shPart{kind: 'l', text: p.s[p.pos:end], quoted: inQuotes})
		p.pos = end
	}
}

var (
	shElementsRE = regexp.MustCompile(`^\[[@*]\]\}`)
	shPieceRE    = regexp.MustCompile(`^:([0-9]{1,5})(?::([0-9]{1,5}))?\}`)
)

// envNameLen returns the length of the name of a variable that s begins with.
func envNameLen(s string) int {
	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= 'A' && s[n] <= 'Z' || s[n] >= 'a' && s[n] <= 'z' || n > 0 && s[n] >= '0' && s[n] <= '9') {
		n++
	}
	return n
}
