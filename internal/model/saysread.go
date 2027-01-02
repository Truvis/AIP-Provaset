package model

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// What a detection has read on a machine, in the words of a person. The scanner makes the
// reason of an answer with it, and the pages show the same values, so both say one thing.

// Which of the values that a condition has read have decided.
type Decided int

const (
	DecidedThere  Decided = iota // the condition holds: what is there
	DecidedAbsent                // it does not hold: what is not there
	DecidedAll                   // a setting that stands in the way, or could
)

// said is one fact in words, or one setting that several facts have read.
type said struct {
	name   string   // of a setting, in small letters
	values []string // what it is set to, each once
	text   string   // of anything else
	set    bool     // it is there, or set
	rank   int      // settings first, then ports, then what runs
}

const (
	rankSetting = iota
	rankPort
	rankRuns
)

// ValueNotShown stands for a value that may be a secret, in what a detection has read that no person
// has looked at.
const ValueNotShown = "(set, not shown)"

// maxSaid is how many facts a reason names.
const maxSaid = 2

// SayRead puts what a condition has read into one short text: "LoginGraceTime 120",
// "cups-browsed does not run". The system, the packages and the versions are not in it: they say
// that the flaw is there, and the question is what lets somebody get at it. code is true when
// all of it stands there as on the machine. The text is "" when nothing of the kind was read.
func SayRead(reads []FactValue, det *Detection, decided Decided) (text string, code bool) {
	var list []said
	for _, r := range reads {
		x, ok := sayFact(r.Path, r.Value)
		if !ok {
			continue
		}
		if i := slices.IndexFunc(list, func(y said) bool { return x.name != "" && y.name == x.name }); i >= 0 {
			for _, v := range x.values {
				if !slices.Contains(list[i].values, v) {
					list[i].values = append(list[i].values, v)
				}
			}
			list[i].set = list[i].set || x.set
			continue
		}
		list = append(list, x)
	}
	slices.SortStableFunc(list, func(a, b said) int { return a.rank - b.rank })
	first := slices.DeleteFunc(slices.Clone(list), func(x said) bool { return decided != DecidedAll && x.set != (decided == DecidedThere) })
	if len(first) == 0 {
		first = list
	}
	if len(first) > 0 && first[0].rank < rankRuns { // that a program runs says little beside its setting
		first = slices.DeleteFunc(slices.Clone(first), func(x said) bool { return x.rank == rankRuns })
	}
	code = len(first) > 0
	var out []string
	for _, x := range first[:min(len(first), maxSaid)] {
		if x.name == "" {
			out, code = append(out, x.text), false
			continue
		}
		out = append(out, x.setting(det))
		code = code && !strings.Contains(out[len(out)-1], " in /")
	}
	return strings.Join(out, ", "), code
}

// setting is a setting with its values: "LoginGraceTime 120", "rewrite in /etc/nginx/nginx.conf line 9".
func (x said) setting(det *Detection) string {
	name := asWritten(x.name, det)
	values := slices.DeleteFunc(slices.Clone(x.values), func(v string) bool { return v == "" || v == ValueNotShown })
	switch {
	case !x.set:
		return name + " is not set"
	case len(values) == 0:
		return name + " is set"
	}
	if strings.HasPrefix(values[0], "in /") {
		if more := len(values) - 1; more > 0 {
			return fmt.Sprintf("%s %s and %d more", name, values[0], more)
		}
		return name + " " + values[0]
	}
	return name + " " + strings.Join(values, ", ")
}

// windowsNames are the names of what is read on Windows under a word of our own.
var windowsNames = map[string]string{
	"winreg.wintrust_padding_check":    "EnableCertPaddingCheck",
	"winreg.wintrust_padding_check_32": "EnableCertPaddingCheck",
	"winreg.ldap_channel_binding":      "LdapEnforceChannelBinding",
	"secureboot.enabled":               "Secure Boot",
	"secureboot.ca2011_revoked":        "The old certificate for Secure Boot",
}

var (
	// helperRE is a question of an expression with its words: nginx_has("mp4").
	helperRE = regexp.MustCompile(`^([a-z_]+)\((.*)\)$`)
	wordRE   = regexp.MustCompile(`[A-Za-z0-9_./-]+`)
	// placeRE is the file and the line behind the value of a directive, contextRE the blocks around it.
	placeRE   = regexp.MustCompile(`, (/\S+ line \d+)$`)
	contextRE = regexp.MustCompile(`(?:^| )\[[^\]]*\]$`)
)

// sayFact is one fact in words. ok is false for one that is no reason: the system, a package, a
// version, and a value that nobody knows.
func sayFact(path string, value any) (x said, ok bool) {
	kind, rest, _ := strings.Cut(path, ".")
	set, isBool := value.(bool)
	list, isList := TextList(value)
	runs := func(name, yes, no string) (said, bool) {
		if name = strings.TrimSuffix(name, ".service"); set {
			no = yes
		}
		return said{text: name + " " + no, set: set, rank: rankRuns}, true
	}
	switch {
	case value == nil, kind == FactOS, kind == FactPkg, kind == FactProduct, kind == "part", kind == FactKernel && !strings.Contains(path, ".args."):
		return x, false
	case strings.HasSuffix(path, ".version") && (kind == FactNginx || kind == FactHTTPD || kind == FactPHP), path == "nginx.modules", path == "httpd.modules", path == "httpd.config", path == "nginx.directives":
		return x, false
	case kind == FactUnit && strings.HasSuffix(rest, ".enabled") && isBool:
		return runs(strings.TrimSuffix(rest, ".enabled"), "is set to start", "does not start by itself")
	case kind == FactUnit && strings.HasSuffix(rest, ".active") && isBool, kind == FactProc && strings.HasSuffix(rest, ".running") && isBool:
		return runs(strings.TrimSuffix(strings.TrimSuffix(rest, ".active"), ".running"), "runs", "does not run")
	case kind == FactListeners:
		return x, false
	}
	if m := helperRE.FindStringSubmatch(path); m != nil {
		words := wordRE.FindAllString(m[2], -1)
		switch {
		case len(words) == 0 || !isBool:
			return x, false
		case m[1] == "listening":
			state := " is not open"
			if set {
				state = " is open"
			}
			return said{text: "Port " + words[len(words)-1] + state, set: set, rank: rankPort}, true
		}
		return said{name: strings.ToLower(words[len(words)-1]), set: set}, true
	}
	if kind == FactInstances {
		program, key, hasKey := strings.Cut(rest, ".")
		if !isList {
			return x, false
		}
		if !hasKey {
			if !slices.ContainsFunc(list, func(item string) bool { return !strings.Contains(item, "; not running; does not start on its own") }) {
				return said{text: program + " does not run", rank: rankRuns}, true // none is there, or none is in use
			}
			return said{text: program + " runs", set: true, rank: rankRuns}, true
		}
		x = said{name: settingName(key)}
		known, notSet := false, false
		for _, item := range list { // "sshd: 120", "nginx: set [http/server], /etc/nginx/nginx.conf line 9"
			_, v, _ := strings.Cut(item, ": ")
			switch v = strings.TrimSpace(v); v {
			case "unknown", "":
				continue
			case "not set":
				known, notSet = true, true
				continue
			}
			known, x.set = true, true
			v = plainValue(v)
			if !slices.Contains(x.values, v) {
				x.values = append(x.values, v)
			}
		}
		if x.set && notSet { // one of several servers has it from nowhere
			x.values = append(x.values, "not set")
		}
		return x, known
	}
	x = said{name: settingName(rest), set: true}
	if kind == FactSysctl {
		x.name = rest
	}
	if name := windowsNames[path]; name != "" {
		x.name = name
		if kind == FactSecureBoot {
			if isBool && path == "secureboot.enabled" {
				return said{text: name + map[bool]string{true: " is on", false: " is off"}[set], set: set}, true
			}
			return said{text: name + map[bool]string{true: " is revoked", false: " is not revoked"}[set], set: set}, isBool
		}
	}
	switch {
	case isBool:
		x.set = set
	case isList:
		if strings.HasPrefix(path, FactKV+".") { // the words of one line
			x.values = []string{strings.Join(list, " ")}
			break
		}
		for _, v := range list {
			x.values = append(x.values, plainValue(v))
		}
	default:
		text := strings.TrimSpace(fmt.Sprint(value))
		if x.values = []string{text}; text == "" {
			x.values, x.set = nil, kind != FactWinReg
		}
	}
	return x, x.name != ""
}

// plainValue is the value of a setting without the blocks around it. Of a directive whose words
// are not shown its place stays.
func plainValue(v string) string {
	if m := placeRE.FindStringSubmatch(v); m != nil {
		return "in " + m[1]
	}
	v = contextRE.ReplaceAllString(v, "")
	if v == "set" || strings.HasPrefix(v, "present, ") {
		return ""
	}
	return v
}

// settingName is the last part of a path: "/etc/ssh/ssh_config.verifyhostkeydns",
// "/etc/samba/smb.conf.global/server role".
func settingName(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 && !strings.Contains(path[i:], ".") {
		return path[i+1:]
	}
	return path[strings.LastIndex(path, ".")+1:]
}

// TextList is a list value of a fact as texts, as the engine makes it or as JSON gives it back.
func TextList(v any) ([]string, bool) {
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = fmt.Sprint(e)
		}
		return out, true
	}
	return nil, false
}

// asWritten is the name of a setting with the letters that the detection uses for it. The
// scanner reads all of them in small ones.
func asWritten(name string, det *Detection) string {
	if det == nil || name == "" {
		return name
	}
	var texts []string
	for _, m := range det.Mitigations {
		texts = append(texts, m.Setting, m.NotMet, m.Description)
	}
	if det.Exposure != nil {
		texts = append(texts, det.Exposure.Met, det.Exposure.Description)
	}
	word := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\b`)
	for _, t := range append(texts, det.Title, det.Summary) {
		if x := word.FindString(t); x != "" && x != name {
			return x
		}
	}
	return name
}

// Reason says for a finding of a detection what has decided, when somebody asks whether it
// applies on the machine. The engine makes it where it knows the detection.
type Reason struct {
	// Read is what was read: "LoginGraceTime 0".
	Read string
	// Takes is what the flaw takes, as a statement: "LoginGraceTime is not 0 for every ssh
	// server". Behind "Only if" it is what would have to be so, and never what is so.
	Takes string
	// Means is what it means that it is not there: "LoginGraceTime is 0 for every ssh server, so
	// the unsafe code is not reached".
	Means string
	// Unread is why the question is open, when something that it asks could not be known.
	Unread string
	// Shut is true when everything was read and it is not as the flaw takes it, while nobody says
	// that this protects. The verdict is "not known" then, and nothing is left to read.
	Shut bool
}

// ReasonOf makes the reason from a finding and its detection.
func ReasonOf(f *Finding, det *Detection) (r Reason) {
	decided := DecidedThere
	if det != nil && det.Exposure != nil {
		if r.Takes = FirstSentence(det.Exposure.Met); r.Takes == "" {
			r.Takes = FirstSentence(det.Exposure.Description)
		}
	}
	switch f.Basis {
	case BasisMitigationApplied:
		if decided = DecidedAll; det == nil {
			break
		}
		for _, m := range det.Mitigations {
			if !slices.Contains(f.MitigationsApplied, m.ID) {
				continue
			}
			if r.Takes = FirstSentence(m.NotMet); r.Takes == "" && m.Setting != "" {
				r.Takes = m.Setting + " is not set"
			}
			r.Means = FirstSentence(m.Met)
			break
		}
	case BasisPreconditionFalse:
		if decided = DecidedAbsent; det != nil && det.Exposure != nil {
			r.Means = FirstSentence(det.Exposure.NotMet)
		}
	case BasisConditionMet:
		if det != nil && len(det.Mitigations) > 0 && !slices.ContainsFunc(f.Evidence, func(e FactValue) bool { x, ok := sayFact(e.Path, e.Value); return ok && x.rank == rankSetting && x.set }) {
			decided = DecidedAll // the setting that would stand in the way is not set
		}
	}
	if r.Shut = f.readAndFalse(det); r.Shut {
		decided = DecidedAbsent
	}
	r.Read, _ = SayRead(f.Evidence, det, decided)
	if len(f.NotRead()) > 0 && !r.Shut {
		r.Unread = f.notReadWords(det)
	}
	return r
}

// readAndFalse reports whether the condition of a detection was judged to the end and is not so.
// A condition of the form {true: true}[...] says "not known" in the place of "no", because nobody
// has shown that "no" protects. The engine says then that there is no key "false". Where one of the
// settings is not set, its default counts, and that is not known.
func (f *Finding) readAndFalse(det *Detection) bool {
	return det != nil && det.Exposure != nil && f.Verdict == VerdictAffectedExposureUnknown && strings.HasPrefix(det.Exposure.Expr, "{true: true}[") &&
		slices.ContainsFunc(f.Notes, func(note string) bool {
			return strings.HasPrefix(note, "exposure could not be evaluated: no such key: false")
		}) &&
		!slices.ContainsFunc(f.Evidence, settingOpen)
}

// settingOpen reports whether a value that was read is a setting that is not set, or that nobody knows.
func settingOpen(e FactValue) bool {
	kind, rest, _ := strings.Cut(e.Path, ".")
	list, isList := TextList(e.Value)
	if _, _, ofProgram := strings.Cut(rest, "."); kind == FactInstances {
		return ofProgram && slices.ContainsFunc(list, func(item string) bool {
			_, v, _ := strings.Cut(item, ": ")
			return slices.Contains([]string{"", "unknown", "not set"}, strings.TrimSpace(v))
		})
	}
	x, ok := sayFact(e.Path, e.Value)
	return ok && x.rank == rankSetting && (!x.set || isList && len(list) == 0)
}

// FirstSentence is the first sentence of a text of a detection without its full stop, as a
// statement: "True when sshd runs" is "Sshd runs".
func FirstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 {
		s = s[:i]
	}
	for _, begin := range []string{"True when ", "True if ", "True: "} { // a description of the expression
		if rest, ok := strings.CutPrefix(s, begin); ok && rest != "" {
			s = strings.ToUpper(rest[:1]) + rest[1:]
		}
	}
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

// NotReadText says in words why a question about a finding is open: the facts that could not
// be read.
func NotReadText(missing []string) string {
	if len(missing) == 0 {
		return "Could not be read"
	}
	first := max(0, slices.IndexFunc(missing, func(path string) bool { return FactFilePath(path) != "" })) // the one that a person can open to the scanner
	return notReadWords(missing[first])
}

func notReadWords(path string) string {
	if file := FactFilePath(path); file != "" {
		return file + " could not be opened"
	}
	kind, rest, _ := strings.Cut(path, ".")
	name, _, _ := strings.Cut(rest, ".")
	switch {
	case kind == FactInstances && name != "", kind == FactProc && name != "":
		return "Whether " + name + " runs, and with which settings, could not be read"
	case kind == FactUnit && rest != "":
		rest = strings.TrimSuffix(strings.TrimSuffix(rest, ".enabled"), ".active")
		return "Whether " + strings.TrimSuffix(rest, ".service") + " starts by itself could not be read"
	case strings.HasPrefix(path, "listening"), kind == FactListeners, kind == "ports":
		return "The open ports could not be read"
	case kind == FactSysctl && rest != "":
		return rest + " could not be read"
	}
	return settingName(path) + " could not be read"
}

// fileEnds are the ends of names of files that are no key of a setting.
var fileEnds = []string{"conf", "cnf", "cf", "cfg", "defs", "ini", "json", "xml", "yaml", "yml"}

// unitEnds are those of the files in a folder "systemd/system". Elsewhere they can be a setting.
var unitEnds = []string{"service", "socket", "timer", "target", "mount", "path", "slice"}

// isFileEnd reports whether the last part of a path belongs to the name of its file.
func isFileEnd(path, end string) bool {
	return slices.Contains(fileEnds, end) || strings.Contains(path, "/systemd/system/") && slices.Contains(unitEnds, end)
}

// NotReadWords says why the question about a result is open. A file that was read and is not
// enough to know, such as one that a person can overrule, is not called unread.
func (f *Finding) NotReadWords() string {
	if f.Reason.Unread != "" {
		return f.Reason.Unread
	}
	return f.notReadWords(nil)
}

// NotSetWords says that a setting is not in its file. Nobody has to open anything then: what
// counts depends on a default or on another place.
func NotSetWords(path string, det *Detection) string {
	return asWritten(settingName(path), det) + " is not set in " + FactFilePath(path) + ". What counts then is not known"
}

func (f *Finding) notReadWords(det *Detection) string {
	missing := f.NotRead()
	for _, path := range missing {
		if strings.HasPrefix(path, FactInstances+".") { // the settings of a program that were read, one of them as "not set"
			for _, e := range f.Evidence {
				if list, _ := TextList(e.Value); strings.HasPrefix(e.Path, path+".") && settingOpen(e) && !slices.ContainsFunc(list, func(item string) bool { return strings.HasSuffix(item, ": unknown") || strings.HasSuffix(item, ": ") }) {
					return asWritten(settingName(e.Path), det) + " is not set. What counts then is not known"
				}
			}
		}
		file := FactFilePath(path)
		if i := slices.IndexFunc(f.Evidence, func(e FactValue) bool { return e.Value == false && file != "" && strings.HasPrefix(e.Path, path+".") }); i >= 0 {
			return NotSetWords(f.Evidence[i].Path, det)
		}
		if file != "" && slices.ContainsFunc(f.Evidence, func(e FactValue) bool { return FactFilePath(e.Path) == file }) {
			return file + " was read, and it does not settle this"
		}
	}
	return NotReadText(missing)
}

// FactFilePath is the file behind a fact that stands for one: kv./etc/ssh/ssh_config.x.
func FactFilePath(path string) string {
	for _, fact := range []string{FactKV, FactIni, FactJSONConf, FactYAMLConf, FactXMLConf} {
		if rest, ok := strings.CutPrefix(path, fact+"."); ok && strings.HasPrefix(rest, "/") {
			if file, _, keyed := strings.Cut(rest, "#"); keyed {
				return file
			}
			if i := strings.LastIndex(rest, "."); i > strings.LastIndex(rest, "/") && !isFileEnd(rest, rest[i+1:]) {
				return rest[:i]
			}
			return rest
		}
	}
	if strings.HasPrefix(path, FactSSHD+".") {
		return "/etc/ssh/sshd_config"
	}
	return ""
}

// names are words that keep their capital letter inside of a sentence.
var names = map[string]bool{"Apache": true, "Debian": true, "Docker": true, "Java": true, "Kerberos": true, "Linux": true, "Perl": true, "Python": true, "Redis": true, "Samba": true, "Squid": true, "Tomcat": true, "Webmin": true, "Windows": true}

// Lower makes a sentence one that can go on behind other words: "Only if somebody opens it".
func Lower(s string) string {
	word, _, _ := strings.Cut(s, " ")
	if word == "" || len(word) > 1 && strings.ToLower(word[1:]) != word[1:] || names[word] { // QEMU, IPv6
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
