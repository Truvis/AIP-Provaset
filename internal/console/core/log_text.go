package core

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"provaset/internal/model"
)

// The words of a log. A line says in a sentence what happened, and the command or
// the path stands beside it. Everything that comes from a machine goes through
// Visible, and whoever shows it escapes it on top.

// FactTitle is what a fact is about, for people. name has the form of a fact in a
// log or of an entry in the list of unknown facts: "sshd", "kv./etc/x.conf".
func FactTitle(name string) string {
	switch name {
	case "os":
		return "System and release"
	case "pkg":
		return "Installed packages"
	case "unit":
		return "Services: enabled and running"
	case "proc":
		return "Running programs"
	case "listeners", "listening":
		return "Open ports"
	case "sshd":
		return "Settings of the ssh server"
	case "nginx":
		return "Settings of nginx"
	case "httpd":
		return "Settings of Apache"
	case "php":
		return "Settings of PHP"
	case "product":
		return "Versions of programs"
	case "file":
		return "Files: owner and rights"
	case "sysctl":
		return "Settings of the kernel"
	case "kernel":
		return "Running kernel"
	case "kmod":
		return "Modules of the kernel"
	case "http":
		return "Name and version of the web server"
	case "instances":
		return "Places that start a server"
	}
	if program, ok := strings.CutPrefix(name, "instances."); ok {
		if of, other := strings.CutSuffix(program, ".complete"); other {
			return "Whether another " + Visible(of, 60) + " runs"
		}
		return "How " + Visible(program, 60) + " is started"
	}
	file, ok := FactFile(name)
	if !ok {
		if head, _, found := strings.Cut(name, "."); found && head != name {
			if title := FactTitle(head); title != head {
				return title + ", " + Visible(strings.TrimPrefix(name, head+"."), 100)
			}
		}
		return Visible(name, 100)
	}
	if file == "/etc/ssh/ssh_config" {
		return "Settings of the ssh client"
	}
	base := path.Base(file)
	if name, ok := strings.CutSuffix(base, ".conf"); ok && name != "" {
		return "Settings of " + Visible(name, 60)
	}
	return "Settings in " + Visible(file, 120)
}

// FactFile is the file whose settings a fact has, if it is one of a file.
func FactFile(name string) (file string, ok bool) {
	kind, file, _ := strings.Cut(name, ".")
	switch kind {
	case model.FactKV, model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		return file, strings.HasPrefix(file, "/")
	}
	return "", false
}

// FactPlain is FactTitle without the directory of a file.
func FactPlain(name string) string {
	if file, ok := FactFile(name); ok {
		return strings.Replace(FactTitle(name), "Settings in "+Visible(file, 120), "Settings in "+Visible(path.Base(file), 60), 1)
	}
	// A fact about a file, or about a program in a place of its own.
	if head, place, ok := strings.Cut(name, "."); ok && strings.ContainsAny(place, `/\`) {
		return FactTitle(head) + ", " + Visible(place[strings.LastIndexAny(place, `/\`)+1:], 60)
	}
	return FactTitle(name)
}

// OpenAgain are the commands that make a fact readable for an account, and a
// sentence about them. They are empty when nobody knows one.
func OpenAgain(account, name string) (commands []Command, text string) {
	if file, ok := FactFile(name); ok {
		// A value in a file and the file itself have one remedy.
		if i := strings.LastIndexByte(file, '.'); i > strings.LastIndexByte(file, '/') && !settingsFileName(file) {
			file = file[:i]
		}
		if c := ReadCommand(account, file); c != "" && !model.DeniedPath(file) {
			return []Command{{About: "Let the account read this one file.", Text: c}}, "This lets the account read this one file. The package acl has the command."
		}
		return nil, ""
	}
	if head, _, _ := strings.Cut(name, "."); head != "sshd" {
		return nil, ""
	}
	list, err := ReadSSHDConfig(account)
	if err != nil {
		return nil, ""
	}
	return list, "Only root may open the settings of the ssh server on Red Hat systems. These two lines let the account read them and nothing else. RHEL 7 has no second path: leave that line out there."
}

// settingsFileName tells the name of a file from a value in it: the usual ends of a
// file name.
func settingsFileName(file string) bool {
	return slices.Contains([]string{".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".xml", ".config", ".env", ".cf"}, path.Ext(file))
}

// StageTitle is the name of a stage for people.
func StageTitle(stage string) string {
	switch stage {
	case model.StageConnect:
		return "Connect"
	case model.StageLogin:
		return "Log in"
	case model.StageRead:
		return "Read"
	case model.StageAsk:
		return "Ask"
	case model.StageDecide:
		return "Decide"
	case model.StageStore:
		return "Store"
	}
	return sentenceCase(stage)
}

// LogKindTitle is the name of a kind of run.
func LogKindTitle(k LogKind) string {
	switch k {
	case LogSSH:
		return "Scans over SSH"
	case LogWeb:
		return "Web checks"
	case LogRootfs:
		return "Offline, mounted disks"
	case LogAccess:
		return "Access checks"
	case LogDiscovery:
		return "Searches of networks"
	case LogContent:
		return "Content updates"
	}
	return sentenceCase(string(k))
}

// LogCauseTitle is a cause in words, next what a person can do about it.
func LogCauseTitle(cause string) (title, next string) {
	switch cause {
	case "":
		return "Nothing to look at", ""
	case CauseReadLess:
		return "Read less well than before", "The login works. The account may no longer open something. The log names it, with the command that repairs it."
	case CauseNotRead:
		return "Something could not be read", "It could not be read before either. The log names it, with the command that opens it."
	case CauseDetection:
		return "A detection failed", "Its answer is not known on these machines. A support bundle has what its author needs."
	case string(ErrorUnreachable):
		return ErrorKindLabel(ErrorUnreachable), "Look whether the machine runs, and whether a firewall lets the console through."
	case string(ErrorHostKey):
		return ErrorKindLabel(ErrorHostKey), "Compare the key with the one on the machine, and approve it."
	case string(ErrorLogin):
		return ErrorKindLabel(ErrorLogin), "Put the public key back, and check the rights of the file that holds it."
	case string(ErrorTimeout):
		return ErrorKindLabel(ErrorTimeout), "The machine or the line is slow. The log says which question took how long."
	}
	return ErrorKindLabel(ErrorKind(cause)), "The log says how far it came."
}

// WhyLabel is a word of model.TraceCauses for people. It ends a sentence.
func WhyLabel(why string) string {
	switch why {
	case "":
		return ""
	case model.WhyPermission:
		return "permission denied"
	case model.WhyNotInstalled:
		return "it is not installed"
	case model.WhyNotThere:
		return "it is not there"
	case model.WhyTooLarge:
		return "it is larger than Provaset reads"
	case model.WhyDenied:
		return "a rule forbids it"
	case model.WhyTimeout:
		return "no answer in time"
	case model.WhyLinkLeaves:
		return "a link leads to a place that Provaset does not read"
	case model.WhyLinkLoop:
		return "its links go round in a circle"
	case model.WhyNotRunning:
		return "it is not running"
	case model.WhyOffline:
		return "nothing runs on a mounted disk"
	case model.WhySyntax:
		return "it has a form that Provaset does not read"
	case model.WhyNoFile:
		return "it is no ordinary file"
	case model.WhyExit:
		return "the command ended with an error"
	case model.WhySignal:
		return "the command was ended"
	case model.WhyLost:
		return "the connection was lost"
	case model.WhyCancelled:
		return "somebody ended it"
	case model.WhyRefused:
		return "the address answers, and the port is closed"
	case model.WhyNoAnswer:
		return "nothing answered"
	case model.WhyNoName:
		return "the name leads to no address"
	case model.WhyKeyChanged:
		return "it is not the approved one"
	case model.WhyKeyWaits:
		return "nobody has approved it yet"
	case model.WhyKeyRefused:
		return "the machine did not accept it"
	case model.WhyNoSSH:
		return "what answers is no ssh server"
	case model.WhyCertificate:
		return "its certificate is not trusted"
	case model.WhyNoRow:
		return "there is no statement for this release"
	case model.WhyNoData:
		return "the content has no version data for it"
	case model.WhyNoVersion:
		return "it shows no version"
	case model.WhyNoProbe:
		return "no detection can ask it"
	case model.WhyNotCompared:
		return "the version could not be compared"
	case model.WhyNotAsked:
		return "nobody asked for it in this scan"
	case model.WhyInternal:
		return "a fault of Provaset"
	}
	return "another reason"
}

// What stands in the place of a verdict in a line about a change.
const (
	LogNotFound  = "not_found"  // the last good scan had no such finding
	LogTakenBack = "taken_back" // the content makes no statement any more
)

// verdictPlain are the verdicts of the scanner in a sentence about a machine.
func verdictPlain(v string) string {
	switch model.Verdict(v) {
	case model.VerdictExposed:
		return "exposed"
	case ExposedByVersion:
		return "exposed by version"
	case model.VerdictPotential:
		return "possible, by what the server says"
	case model.VerdictAffectedExposureUnknown:
		return "affected, and whether it is exposed is not known"
	case model.VerdictAffectedNotExposed:
		return "affected and not exposed"
	case model.VerdictVersionUnknown:
		return "not known"
	case model.VerdictNotAffected:
		return "not affected"
	case model.VerdictNotApplicable:
		return "not installed here"
	case LogNotFound:
		return "not found"
	case LogTakenBack:
		return "taken back by the content"
	}
	return strings.ReplaceAll(Visible(v, 60), "_", " ")
}

func byteCount(n int64) string {
	switch {
	case n == 1:
		return "1 byte"
	case n < 10_000:
		return fmt.Sprintf("%d bytes", n)
	case n < 1_000_000:
		return fmt.Sprintf("%d kB", (n+500)/1000)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1e6)
}

// commandLine writes the words of a command for people. A word that a shell would
// take apart stands between quotes. It is for reading and not for a shell.
func commandLine(argv []string, more int) string {
	var b strings.Builder
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		if a = Visible(a, 300); a == "" || strings.ContainsAny(a, " '\"\\$`;&|<>()*?[]{}") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		b.WriteString(a)
	}
	if more > 0 {
		fmt.Fprintf(&b, " and %d more", more)
	}
	return b.String()
}

// countNoun is what the number of a fact counts.
func countNoun(fact string, n int) string {
	kind, _, _ := strings.Cut(fact, ".")
	for _, x := range []struct{ kind, one, many string }{
		{"pkg", "package", "packages"}, {"listeners", "open port", "open ports"}, {"instances", "place that starts it", "places that start it"},
	} {
		if x.kind == kind {
			return Plural(n, x.one, x.many)
		}
	}
	switch kind {
	case "os", "unit", "proc", "file", "kernel", "kmod", "product", "sysctl", "httpd", "php":
		return ""
	}
	return Plural(n, "setting", "settings")
}

// LogText writes a line for people: a sentence, and the command, the path or the
// comparison beside it. The sentence has no command and no path in it, so that
// every role may read it.
func LogText(e *model.TraceEvent) (text, code string) {
	why := WhyLabel(e.Why)
	fail := func(what string) string {
		if why == "" {
			return what
		}
		return what + ": " + why
	}
	id := Visible(e.Detection, 60)
	switch e.Event {
	case model.TraceDial:
		if e.Result == model.TraceOK {
			return "The address is allowed, and it answered", Visible(e.Addr, 100)
		}
		return fail("No connection"), Visible(e.Addr, 100)
	case model.TraceHostKey:
		code = strings.TrimSpace(Visible(e.KeyType, 40) + " " + Visible(e.Fingerprint, 80))
		switch {
		case e.Result == model.TraceOK:
			return "The host key is the approved one", code
		case e.Fingerprint == "":
			return fail("No host key was shown"), ""
		}
		return fail("The host key was refused, and nothing was sent"), code
	case model.TraceHandshake:
		return "What both sides have agreed on", Visible(strings.Join(append([]string{e.KeyType}, e.Reads...), ", "), 300)
	case model.TraceLogin:
		key := "The key"
		if e.Key != "" {
			key += " " + Visible(e.Key, 60)
		}
		if e.Result == model.TraceOK {
			return key + " was accepted", Visible(e.Server, 80)
		}
		return fail(key + " did not open the machine"), Visible(e.Server, 80)
	case model.TraceCommand:
		code = commandLine(e.Argv, e.More)
		switch e.Result {
		case model.TraceRead, model.TraceOK:
			return byteCount(e.Out), code
		case model.TraceAbsent:
			return "Not there", code
		}
		if e.Exit != 0 && e.Why == model.WhyExit {
			return fmt.Sprintf("Ended with code %d", e.Exit), code
		}
		return sentenceCase(why), code
	case model.TraceFile, model.TraceDir, model.TraceStat, model.TraceLink:
		code = Visible(e.Path, 300)
		switch {
		case e.Result == model.TraceAbsent:
			return "Not there", code
		case e.Result != model.TraceRead:
			return sentenceCase(why), code
		case e.State == "memory":
			return byteCount(e.Out) + ", read before", code
		case e.Event == model.TraceFile:
			return byteCount(e.Out), code
		case e.Event == model.TraceDir:
			return Plural(e.Count, "name", "names"), code
		case e.Event == model.TraceLink:
			return "Looked where it leads", code
		}
		return "It is there", code
	case model.TraceFact:
		name := FactPlain(e.Fact)
		switch e.Result {
		case model.TraceRead:
			if n := countNoun(e.Fact, e.Count); n != "" {
				return name + ": " + n, ""
			}
			return name, ""
		case model.TraceAbsent:
			return name + ": not there", ""
		}
		text = name + " could not be read"
		if e.Was == model.TraceRead {
			text += " any more"
		}
		if text = fail(text); e.Since != "" && e.Was == model.TraceRead {
			text += ". It could be read until " + DayInWords(Visible(e.Since, 20))
		}
		return text, Visible(e.Msg, 300)
	case model.TraceRow, model.TracePackage, model.TraceCompare:
		about := id
		if e.Event == model.TracePackage || about == "" {
			about = Plural(max(e.Count, 1), "CVE", "CVEs")
		}
		code = comparison(e)
		switch e.Result {
		case string(model.ApplicabilityAffected):
			if e.Basis == model.TraceSubscription {
				return about + ": the installed version has it, and the fix is for subscribers only", code
			}
			return about + ": the installed version has it", code
		case string(model.ApplicabilityNotAffected):
			if e.Basis == string(model.StatusNotAffected) {
				return about + ": the vendor says that this release is not affected", code
			}
			return about + ": the installed version does not have it", code
		case "undetermined":
			return about + ": the vendor has not decided", code
		case model.TraceOK:
			return "Two versions were compared", code
		}
		return fail(about + ": not decided"), code
	case model.TraceCondition:
		what := "The condition"
		if m, ok := strings.CutPrefix(e.ID, model.MitigationPrefix); ok {
			what = "The setting " + Visible(m, 60) + " that prevents it"
			if n, numbered := strings.CutPrefix(m, "m"); numbered && strings.Trim(n, "0123456789") == "" {
				// The detection has counted them only.
				if what = "The setting that prevents it"; n != "1" {
					what = "Setting " + n + " that prevents it"
				}
			}
		}
		code = Visible(strings.Join(e.Reads, ", "), 300)
		switch e.Result {
		case model.TraceTrue:
			return what + " holds", code
		case model.TraceFalse:
			return what + " does not hold", code
		}
		return fail(what + " could not be decided"), code
	case model.TraceVerdict:
		switch e.Result {
		case model.TraceFailed, model.TraceTimeout:
			return fail(id + " did not run"), Visible(e.Msg, 300)
		case model.TraceAbsent:
			return id + ": no answer, because the server shows no version", ""
		}
		text = id + ": " + verdictPlain(e.Result)
		if e.Was == e.Result {
			text += ", as before"
		} else if e.Was != "" {
			text += ". Before it was " + verdictPlain(e.Was)
		}
		return text, comparison(e)
	case model.TraceChecks:
		text = Plural(e.Count, "detection", "detections") + " had an answer"
		if e.Failed > 0 {
			text += fmt.Sprintf(", %d failed", e.Failed)
		}
		if e.NoProbe > 0 {
			text += fmt.Sprintf(", %d cannot ask a web address", e.NoProbe)
		}
		return text, ""
	case model.TraceRows:
		if e.Result != model.TraceOK {
			return "There is no version data for this release: only single detections were checked", ""
		}
		text = fmt.Sprintf("Version data: %s, %s, %d affected", Plural(e.Packages, "package", "packages"), Plural(e.Compared, "comparison", "comparisons"), e.Affected)
		if e.Undetermined > 0 {
			text += fmt.Sprintf(", %d not decided by the vendor", e.Undetermined)
		}
		if e.NoRow > 0 {
			text += fmt.Sprintf(", %d without a statement for this release", e.NoRow)
		}
		if n := len(e.NotCompared); n > 0 {
			text += ", " + Plural(n, "package", "packages") + " could not be compared"
		}
		return text, Visible(strings.Join(e.NotCompared, ", "), 300)
	case model.TraceRequest:
		code = strings.TrimSpace(Visible(e.Method, 10) + " " + Visible(e.Addr, 100) + Visible(e.Path, 200))
		if e.Result != model.TraceOK {
			return fail("The server gave no answer"), code
		}
		text = fmt.Sprintf("Status %d, %s", e.Status, Plural(e.Count, "header", "headers"))
		if e.TLS != "" {
			text += ", " + Visible(e.TLS, 20)
		}
		return text, code
	case model.TraceProbe:
		what := id + ", header " + Visible(strings.Join(e.Headers, ", "), 60)
		switch e.Result {
		case model.TraceTrue:
			return what + ": the version is one with the flaw", comparison(e)
		case model.TraceFalse:
			return what + ": the version is another one. That proves no fix", comparison(e)
		case model.TraceAbsent:
			return what + ": no version shown", ""
		}
		return fail(what), ""
	case model.TraceContent:
		name := Visible(e.Path, 200)
		switch e.Result {
		case model.TraceOK, model.TraceRead:
			if e.Stage == model.StageStore {
				return fmt.Sprintf("Stored: %s, %d of them new or changed", Plural(e.Count, "detection", "detections"), e.Changed), ""
			}
			if e.Detection != "" {
				return id + " is new or has changed", name
			}
			return "Loaded", name
		}
		if e.Detection != "" {
			return id + " was left out", Visible(e.Msg, 300)
		}
		return "Not used", strings.TrimSpace(name + " " + Visible(e.Msg, 300))
	case model.TraceHost:
		if e.Result == model.TraceAbsent {
			return "No answer", Visible(e.Addr, 100)
		}
		return "Answered", strings.TrimSpace(Visible(e.Addr, 100) + " " + Visible(strings.Join(e.Reads, ", "), 200))
	case model.TraceWarn:
		return "The scanner says something", Visible(e.Msg, 300)
	case model.TraceDropped:
		return Plural(e.Lines, "more line", "more lines") + " did not fit into the log", ""
	case model.TraceStored:
		if e.Result != model.TraceOK {
			return fail("Not stored"), ""
		}
		if e.Opened+e.Closed+e.Changed == 0 {
			return "Stored. Nothing opened, nothing closed", ""
		}
		return fmt.Sprintf("Stored. %d opened, %d closed, %d changed", e.Opened, e.Closed, e.Changed), ""
	}
	return sentenceCase(strings.ReplaceAll(Visible(e.Event, 40), "_", " ")), Visible(e.Msg, 300)
}

// comparison writes "openssh-server 1:9.2p1-2+deb12u2 < 1:9.2p1-2+deb12u3".
func comparison(e *model.TraceEvent) string {
	out := strings.TrimSpace(Visible(e.Package, 100) + " " + Visible(e.Have, 100))
	switch {
	case e.Fixed != "" && e.Op != "":
		out += " " + e.Op + " " + Visible(e.Fixed, 100)
	case e.Fixed != "":
		out += ", fixed in " + Visible(e.Fixed, 100)
	}
	if e.From != "" {
		out += ", since " + Visible(e.From, 100)
	}
	return strings.TrimSpace(strings.TrimPrefix(out, ", "))
}

// sentenceCase writes the first letter large.
func sentenceCase(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// CureOf says what to do about a line, nil when nothing is wrong or nobody knows. m
// is the machine as it is now.
func CureOf(e *model.TraceEvent, m Machine) *LogCure {
	if !e.Problem() {
		return nil
	}
	c := &LogCure{Commands: []Command{}}
	page := func(sub string) string {
		if m.ID == "" {
			return ""
		}
		return "/settings/logins/" + sub + "/" + m.ID
	}
	const one = "This lets the account read this one file. The package acl has the command."
	switch e.Event {
	case model.TraceFact:
		if n := max(e.AskedN, len(e.Asked)); n > 0 {
			first := e.Asked[:min(len(e.Asked), 5)]
			who := Visible(strings.Join(first, ", "), 300)
			if n > len(first) {
				who += fmt.Sprintf(" and %d more", n-len(first))
			}
			c.Text = "Asked for by " + who + ". What depends on it is not known."
		}
		if e.Why != model.WhyPermission || m.Kind != AccessSSH {
			break
		}
		// The reason begins with the path that could not be opened. The name of the fact
		// is the second way: it can stand for more than one file.
		if file, _, ok := strings.Cut(e.Msg, ": permission denied"); ok && strings.HasPrefix(file, "/etc/") && !model.DeniedPath(file) && !strings.HasPrefix(file, "/etc/ssh/") {
			if line := ReadCommand(m.Account(), file); line != "" {
				c.Commands, c.How = []Command{{About: "Let the account read this one file.", Text: line}}, one
				break
			}
		}
		for _, name := range append(slices.Clone(e.Missing), e.Fact) {
			if commands, text := OpenAgain(m.Account(), name); len(commands) > 0 {
				c.Commands, c.How = commands, text
				break
			}
		}
	case model.TraceHostKey:
		switch e.Why {
		case model.WhyKeyChanged, model.WhyKeyWaits:
			c.How, c.Path = "Provaset stopped before the login. Compare the two keys, and approve the one of the machine.", page("host-keys")
		default:
			c.How = "Look whether an ssh server listens at this port."
		}
	case model.TraceLogin:
		c.How, c.Path = "The usual causes: the account is gone, or the file with the public key has wrong rights. Settings, Logins and keys has the commands that put the key back.", page("refused")
	case model.TraceDial:
		switch e.Why {
		case model.WhyDenied:
			c.How = "The configuration of the console does not allow this address: see network.allowed_networks and network.denied_networks."
		case model.WhyNoName:
			c.How = "Look whether the name is written correctly, and whether the console can ask the name server."
		case model.WhyRefused:
			c.How = "Look whether the server runs, and at which port it listens."
		default:
			c.How = "Look whether the machine runs, and whether a firewall lets the console through."
		}
	case model.TraceVerdict:
		c.Text, c.How = "The answer of this detection is not known here.", "A support bundle has what its author needs."
	case model.TraceRows:
		c.Text = "The content has no list of flaws for this release. What the packages have is not known."
	case model.TraceRequest:
		if e.Why == model.WhyCertificate {
			c.How = "The certificate of the server is not one that the console trusts."
		}
	}
	if c.Text == "" && c.How == "" {
		return nil
	}
	return c
}
