package model

import (
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// This file has the log of a scan: what was asked, what came back, and why a
// detection decided as it did (docs/research/audiences.md section 3).
//
// Store what was read, compute what was decided. An event has names, sizes,
// times and results. It has no field for the output of a command, the content of
// a file, the value of a variable or the value of a setting, so nobody can write
// one by accident. A higher level shows more steps and never more secrets.

// TraceLevel says how much of a scan is written down.
type TraceLevel int

const (
	// TraceOff writes nothing.
	TraceOff TraceLevel = iota
	// TraceSteps has the stages, what could not be read and why, detections
	// that failed and verdicts that changed. The console always has it.
	TraceSteps
	// TraceNormal adds every command and file, and the rows and conditions of
	// each detection whose software is installed.
	TraceNormal
	// TraceEverything adds the full list of paths in a batch, repeated reads
	// from memory, every comparison of a package, the cost of each expression
	// and the details of the handshake.
	TraceEverything
)

var traceLevels = []string{"off", "steps", "normal", "everything"}

func (l TraceLevel) String() string {
	if l < 0 || int(l) >= len(traceLevels) {
		return "unknown"
	}
	return traceLevels[l]
}

// ParseTraceLevel reads the name of a level.
func ParseTraceLevel(s string) (TraceLevel, bool) {
	i := slices.Index(traceLevels, s)
	return TraceLevel(max(i, 0)), i >= 0
}

// Stages of a run.
const (
	StageConnect = "connect"
	StageLogin   = "login"
	StageRead    = "read"
	StageAsk     = "ask" // in the place of read for a web address
	StageDecide  = "decide"
	StageStore   = "store"
)

// TraceStages returns every stage in the order in which a run gets to them.
func TraceStages() []string {
	return []string{StageConnect, StageLogin, StageRead, StageAsk, StageDecide, StageStore}
}

// Kinds of an event.
const (
	TraceDial      = "dial"
	TraceHostKey   = "host_key"
	TraceHandshake = "handshake"
	TraceLogin     = "login"
	TraceCommand   = "command"
	TraceFile      = "file"
	TraceDir       = "dir"
	TraceStat      = "stat"
	TraceLink      = "link"
	TraceRequest   = "request"
	TraceFact      = "fact"
	TraceRow       = "row"
	TraceCondition = "condition"
	TraceCompare   = "compare" // one comparison of two versions
	TraceVerdict   = "verdict"
	TraceChecks    = "checks"  // how many detections were evaluated
	TraceRows      = "rows"    // the version data for the whole machine
	TracePackage   = "package" // one installed package next to the version data
	TraceProbe     = "probe"
	TraceContent   = "content" // a file of the detection content
	TraceHost      = "host"    // an address of a search
	TraceWarn      = "warn"
	TraceDropped   = "dropped"
	TraceStored    = "store"
)

// Results of an event. A verdict has the name of the verdict, a condition true,
// false or unknown, and a row that of the applicability.
const (
	TraceOK        = "ok"
	TraceRead      = "read"
	TraceAbsent    = "absent" // it is not there, which is no problem
	TraceUnknown   = "unknown"
	TraceFailed    = "failed"
	TraceRefused   = "refused"
	TraceTimeout   = "timeout"
	TraceCancelled = "cancelled"
	TraceTrue      = "true"
	TraceFalse     = "false"
)

// Causes: the closed list of TraceEvent.Why.
const (
	WhyPermission   = "permission"
	WhyNotInstalled = "not_installed"
	WhyNotThere     = "not_there"
	WhyTooLarge     = "too_large"
	WhyDenied       = "denied_by_rule"
	WhyTimeout      = "timeout"
	WhyLinkLeaves   = "link_leaves"
	WhyLinkLoop     = "link_loop"
	WhyNotRunning   = "not_running"
	WhyOffline      = "offline"
	WhySyntax       = "syntax"
	WhyNoFile       = "no_regular_file"
	WhyExit         = "exit_code"
	WhySignal       = "signal"
	WhyLost         = "connection_lost"
	WhyCancelled    = "cancelled"
	WhyRefused      = "refused"
	WhyNoAnswer     = "no_answer"
	WhyNoName       = "no_name"
	WhyKeyChanged   = "key_changed"
	WhyKeyWaits     = "key_waits"
	WhyKeyRefused   = "key_refused"
	WhyNoSSH        = "no_ssh"
	WhyCertificate  = "certificate"
	WhyNoRow        = "no_row"
	WhyNoData       = "no_data"
	WhyNoVersion    = "no_version"
	WhyNoProbe      = "no_probe"
	WhyNotCompared  = "not_compared"
	WhyNotAsked     = "not_asked"
	WhyInternal     = "internal"
	WhyOther        = "other"
)

// TraceCauses returns the closed list.
func TraceCauses() []string {
	return []string{WhyPermission, WhyNotInstalled, WhyNotThere, WhyTooLarge, WhyDenied, WhyTimeout, WhyLinkLeaves, WhyLinkLoop, WhyNotRunning, WhyOffline,
		WhySyntax, WhyNoFile, WhyExit, WhySignal, WhyLost, WhyCancelled, WhyRefused, WhyNoAnswer, WhyNoName, WhyKeyChanged, WhyKeyWaits, WhyKeyRefused,
		WhyNoSSH, WhyCertificate, WhyNoRow, WhyNoData, WhyNoVersion, WhyNoProbe, WhyNotCompared, WhyNotAsked, WhyInternal, WhyOther}
}

// TraceEvent is one line of a log. A reader must accept fields that it does not
// know. A field never changes its meaning.
//
// There is no field for the output of a command or for a value on purpose.
type TraceEvent struct {
	// N is the number of the line, from 1. A gap means that lines were left out.
	N int `json:"n"`
	// T is the start in milliseconds after the start of the run.
	T      int64  `json:"t"`
	Stage  string `json:"st,omitempty"`
	Event  string `json:"ev"`
	Result string `json:"res,omitempty"`
	// Why is a word of the closed list TraceCauses.
	Why string `json:"why,omitempty"`
	// Msg is one line of text of the scanner itself, never of the machine.
	Msg string `json:"msg,omitempty"`
	// MS is how long it took, US the same in microseconds for a condition.
	MS int64 `json:"ms,omitempty"`
	US int64 `json:"us,omitempty"`

	// Connect and login. Key is the name of a stored key and nothing else of it.
	Addr        string `json:"addr,omitempty"`
	KeyType     string `json:"type,omitempty"`
	Fingerprint string `json:"fp,omitempty"`
	State       string `json:"state,omitempty"`
	Key         string `json:"key,omitempty"`
	Server      string `json:"server,omitempty"`

	// Reading. Fact is the request that a command belongs to, Argv the command
	// without the fixed environment, More how many arguments were left out, Out
	// and Err how many bytes came.
	Fact string   `json:"fact,omitempty"`
	Argv []string `json:"argv,omitempty"`
	More int      `json:"more,omitempty"`
	Path string   `json:"path,omitempty"`
	Exit int      `json:"exit,omitempty"`
	Out  int64    `json:"out,omitempty"`
	Err  int64    `json:"err,omitempty"`
	// Count is a number of settings, services or packages, never a value.
	Count    int `json:"count,omitempty"`
	Commands int `json:"cmds,omitempty"`
	// Rest is how long the scan waited so that the machine could rest.
	Rest int64 `json:"rest,omitempty"`
	// Missing are the names of the facts that are not known because of it, and
	// Asked the detections that wanted it, the first of AskedN.
	Missing []string `json:"missing,omitempty"`
	Asked   []string `json:"asked,omitempty"`
	AskedN  int      `json:"asked_n,omitempty"`
	// Idle says for an access check that no detection needs the fact on this machine.
	Idle bool `json:"idle,omitempty"`
	// Was is what the last good scan had, Since when that was.
	Was   string `json:"was,omitempty"`
	Since string `json:"since,omitempty"`

	// Decisions.
	Detection string   `json:"det,omitempty"`
	Row       string   `json:"row,omitempty"`
	Package   string   `json:"pkg,omitempty"`
	Have      string   `json:"have,omitempty"`
	Op        string   `json:"op,omitempty"`
	Fixed     string   `json:"fixed,omitempty"`
	From      string   `json:"from,omitempty"` // the first version that has the flaw
	ID        string   `json:"id,omitempty"`
	Reads     []string `json:"reads,omitempty"`
	Basis     string   `json:"basis,omitempty"`
	Cost      uint64   `json:"cost,omitempty"`

	// Numbers of the detections.
	Failed  int `json:"failed,omitempty"`
	NoProbe int `json:"no_probe,omitempty"`

	// Numbers of the version data.
	Packages     int      `json:"pkgs,omitempty"`
	Compared     int      `json:"compared,omitempty"`
	Affected     int      `json:"affected,omitempty"`
	Undetermined int      `json:"undetermined,omitempty"`
	NotAffected  int      `json:"not_affected,omitempty"`
	NoRow        int      `json:"no_row,omitempty"`
	NotCompared  []string `json:"not_compared,omitempty"`

	// Web. Headers are the names of the headers and never a value.
	Method  string   `json:"method,omitempty"`
	Status  int      `json:"status,omitempty"`
	TLS     string   `json:"tls,omitempty"`
	Headers []string `json:"headers,omitempty"`

	// Storing.
	Opened  int `json:"opened,omitempty"`
	Closed  int `json:"closed,omitempty"`
	Changed int `json:"changed,omitempty"`
	// Lines is how many lines were left out.
	Lines int `json:"lines,omitempty"`
}

// Problem reports whether somebody should look at the event. What is not there
// is no problem: a scanner has to look in many places.
func (e *TraceEvent) Problem() bool {
	if e.Idle {
		return false
	}
	switch e.Event {
	case TraceCondition, TraceRow, TraceCompare, TraceCommand, TraceFile, TraceDir, TraceStat, TraceLink, TracePackage:
		return false // the fact or the verdict that follows says whether it matters
	}
	switch e.Result {
	case TraceUnknown, TraceFailed, TraceRefused, TraceTimeout:
		return true
	}
	return e.Event == TraceWarn
}

// maxima of what one event can hold.
const (
	maxTraceText = 300
	maxTraceName = 256
	maxTraceList = 70 // a command has at most 64 words
	maxAsked     = 20 // detections that wanted a fact
	// maxTraceEvent bounds the lists of an event together, in bytes. A machine gives its
	// files the longest names there are, and each one is looked through for secrets.
	maxTraceEvent = 8 << 10
)

// Tracer takes the events of one run. Nil writes nothing and costs one
// comparison. Its methods can be called from several goroutines when the
// function that it was made with can.
type Tracer struct {
	level TraceLevel
	write func(level TraceLevel, begin time.Time, e TraceEvent)
	fact  atomic.Pointer[string]
	asked atomic.Pointer[map[string][]string]
	hide  atomic.Pointer[[]string]
	done  atomic.Int64 // commands
	rest  atomic.Int64 // nanoseconds
	full  atomic.Bool
}

// NewTracer makes a tracer. write gets every event up to level, with the level
// that it belongs to and the time at which it began.
func NewTracer(level TraceLevel, write func(level TraceLevel, begin time.Time, e TraceEvent)) *Tracer {
	if level <= TraceOff || write == nil {
		return nil
	}
	return &Tracer{level: level, write: write}
}

// On reports whether events of a level are written. What costs time to put
// together asks first.
func (t *Tracer) On(level TraceLevel) bool { return t != nil && level <= t.level }

// Full says that whoever keeps the events has no place for more of them but for the
// steps. Each later one is then handed over empty, to be counted: to make a line safe
// that nobody keeps would cost a scan the time that a machine wants it to cost.
func (t *Tracer) Full() {
	if t != nil {
		t.full.Store(true)
	}
}

// Add writes an event that began at begin. The duration is filled in unless the
// event has one, and every text is made safe: see TraceText.
func (t *Tracer) Add(level TraceLevel, begin time.Time, e TraceEvent) {
	if !t.On(level) {
		return
	}
	if level > TraceSteps && t.full.Load() {
		if e.Event == TraceCommand {
			t.done.Add(1)
		}
		t.write(level, begin, TraceEvent{})
		return
	}
	if e.MS == 0 && e.US == 0 {
		switch e.Event {
		case TraceRow, TracePackage: // said by something that has a time of its own
		case TraceCondition, TraceVerdict:
			e.US = time.Since(begin).Microseconds()
		default:
			e.MS = time.Since(begin).Milliseconds()
		}
	}
	switch e.Event {
	case TraceCommand:
		t.done.Add(1)
		fallthrough
	case TraceFile, TraceDir, TraceStat, TraceLink:
		if e.Fact == "" {
			if f := t.fact.Load(); f != nil {
				e.Fact = *f
			}
		}
	case TraceFact:
		if m := t.asked.Load(); m != nil && len(e.Asked) == 0 {
			who := (*m)[e.Fact]
			e.AskedN = len(who)
			e.Asked = slices.Clone(who[:min(len(who), maxAsked)])
		}
	}
	e.trim()
	if h := t.hide.Load(); h != nil {
		e.each(func(s *string) {
			for _, secret := range *h {
				*s = without(*s, secret)
			}
		})
	}
	e.clean()
	t.write(level, begin, e)
}

// longHidden is where a value is too long to be looked for as a whole: the text that
// has it can be cut in the middle of it.
const longHidden = 200

// without takes a value out of a text.
func without(s, secret string) string {
	if len(secret) <= longHidden {
		return strings.ReplaceAll(s, secret, Masked)
	}
	if i := strings.Index(s, secret[:longHidden]); i >= 0 {
		return s[:i] + Masked
	}
	return s
}

// maxHidden bounds the values that a tracer looks for in every line.
const maxHidden = 50

// Hide takes a value out of every later line. It is for a secret that a collector
// has met by its name, such as a variable of a program, and that can turn up in the
// name of a file. The value stays in memory for the time of the scan and is
// written nowhere.
func (t *Tracer) Hide(value string) {
	if t == nil || len(value) < 4 {
		return
	}
	for {
		old := t.hide.Load()
		var list []string
		if old != nil {
			list = *old
		}
		if len(list) >= maxHidden || slices.Contains(list, value) {
			return
		}
		next := append(slices.Clone(list), value)
		if t.hide.CompareAndSwap(old, &next) {
			return
		}
	}
}

// Begin says which fact the next commands are for. The function that it returns
// ends that and gives the number of commands and the time that the machine was
// left to rest.
func (t *Tracer) Begin(fact string) (end func() (commands int, rest time.Duration)) {
	if t == nil {
		return func() (int, time.Duration) { return 0, 0 }
	}
	before := t.fact.Swap(&fact)
	n, rest := t.done.Load(), t.rest.Load()
	return func() (int, time.Duration) {
		t.fact.Store(before)
		return int(t.done.Load() - n), time.Duration(t.rest.Load() - rest)
	}
}

// Rested notes that a scan waited for the machine to rest.
func (t *Tracer) Rested(d time.Duration) {
	if t != nil {
		t.rest.Add(int64(d))
	}
}

// SetAsked says which detections want which fact. The events about the facts
// then have them.
func (t *Tracer) SetAsked(byFact map[string][]string) {
	if t != nil {
		t.asked.Store(&byFact)
	}
}

// names are the texts of an event but for the message, lists the lists of them. A
// new field with text has to be here: TestEveryTextOfAnEventIsCleaned looks.
func (e *TraceEvent) names() []*string {
	return []*string{&e.Stage, &e.Event, &e.Result, &e.Why, &e.Addr, &e.KeyType, &e.Fingerprint, &e.State, &e.Key, &e.Server, &e.Fact, &e.Path, &e.Was, &e.Since,
		&e.Detection, &e.Row, &e.Package, &e.Have, &e.Op, &e.Fixed, &e.From, &e.ID, &e.Basis, &e.Method, &e.TLS}
}

func (e *TraceEvent) lists() []*[]string {
	return []*[]string{&e.Argv, &e.Missing, &e.Asked, &e.Reads, &e.NotCompared, &e.Headers}
}

// each calls f for every text. The lists are copied before.
func (e *TraceEvent) each(f func(*string)) {
	for _, s := range append(e.names(), &e.Msg) {
		f(s)
	}
	for _, list := range e.lists() {
		*list = slices.Clone(*list)
		for i := range *list {
			f(&(*list)[i])
		}
	}
}

// EachName calls f for every text of an event in which the name of a machine, a
// person or a place can stand. Packages, versions and the words of the closed lists
// are left alone: four numbers with dots are a version there, and not an address.
func (e *TraceEvent) EachName(f func(*string)) {
	for _, s := range []*string{&e.Msg, &e.Addr, &e.Key, &e.Server, &e.Path, &e.Fact} {
		f(s)
	}
	for _, list := range e.lists() {
		*list = slices.Clone(*list)
		for i := range *list {
			f(&(*list)[i])
		}
	}
}

// rawText is how much of a text is looked at before it is cut to max characters.
func rawText(max int) int { return 4*max + 1024 }

// trim cuts an event down before anything looks through its texts. The names of a
// command that go with it are counted in More.
func (e *TraceEvent) trim() {
	cut := func(s *string, max int) {
		if n := rawText(max); len(*s) > n {
			*s = (*s)[:n]
		}
	}
	for _, s := range e.names() {
		cut(s, maxTraceName)
	}
	cut(&e.Msg, maxTraceText)
	left := maxTraceEvent
	for _, list := range e.lists() {
		keep := 0
		for keep < min(len(*list), maxTraceList) {
			n := min(len((*list)[keep]), rawText(maxTraceName))
			if n > left {
				break
			}
			left -= n
			keep++
		}
		if keep == len(*list) && !slices.ContainsFunc(*list, func(s string) bool { return len(s) > rawText(maxTraceName) }) {
			continue
		}
		if list == &e.Argv {
			e.More += len(*list) - keep
		}
		*list = slices.Clone((*list)[:keep])
		for i := range *list {
			cut(&(*list)[i], maxTraceName)
		}
	}
}

// clean makes every text of an event safe.
func (e *TraceEvent) clean() {
	for _, s := range e.names() {
		*s = TraceText(*s, maxTraceName)
	}
	e.Msg = TraceText(WithoutQuotes(e.Msg), maxTraceText)
	if e.Why != "" && !slices.Contains(TraceCauses(), e.Why) {
		e.Why = WhyOther
	}
	for _, list := range e.lists() {
		if len(*list) == 0 {
			continue
		}
		out := make([]string, 0, min(len(*list), maxTraceList))
		for _, s := range (*list)[:min(len(*list), maxTraceList)] {
			out = append(out, TraceText(s, maxTraceName))
		}
		*list = out
	}
}

// TraceSubscription is the Basis of a comparison with a fix that only the subscribers of
// a paid service get.
const TraceSubscription = "subscription"

// Masked stands in the place of something that may be a secret. See LeftOut for a value
// that is left out whatever it is.
const Masked = "<redacted>"

// secrets are the forms by which a secret can be told from a name. What a
// machine calls a file or a package is its own choice, so these are the second
// line: the first one is that no event has a value. needs are words in lower case of
// which one is in every text that the form fits: to look for them is quick, and a
// pattern is not.
var secrets = []struct {
	re    *regexp.Regexp
	by    string
	needs []string
}{
	{regexp.MustCompile(`(://)[^/@\s]*@`), "${1}" + Masked + "@", []string{"://"}},
	{regexp.MustCompile(`(?i)-----BEGIN .*`), Masked, []string{"-----begin "}},
	{regexp.MustCompile(`(?i)\b(bearer|basic|digest|negotiate)\s+[a-z0-9+/_.=~-]{8,}`), "${1} " + Masked, []string{"bearer", "basic", "digest", "negotiate"}},
	{regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:` + strings.Join(secretNames, "|") + `)[a-z0-9_-]*["']?\s*[=:]\s*)("[^"]*(?:"|$)|'[^']*(?:'|$)|[^\s;&]+)`), "${1}" + Masked, secretNames},
	{regexp.MustCompile(`(?i)(\s--?[a-z0-9-]*(?:` + strings.Join(secretNames, "|") + `)[a-z0-9-]*\s+)("[^"]*(?:"|$)|'[^']*(?:'|$)|[^\s-]\S*)`), "${1}" + Masked, secretNames},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?`), Masked, []string{"eyj"}},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), Masked, []string{"akia", "asia"}},
	{regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|sk-|sk_live_|rk_live_|AIza|npm_|hvs\.|dop_v1_)[A-Za-z0-9_-]{12,}`), Masked, []string{"gh", "glpat-", "xox", "sk-", "sk_live_", "rk_live_", "aiza", "npm_", "hvs.", "dop_v1_"}},
	{regexp.MustCompile(`\$(?:1|2[aby]|5|6|y|argon2id?)\$[^\s:]+`), Masked, []string{"$"}},
}

// secretNames are the words by which a name says that its value is a secret. They are in
// lower case and have no sign of a pattern in them.
var secretNames = []string{"pass", "pwd", "secret", "token", "apikey", "api_key", "api-key", "accesskey", "access_key", "access-key", "privatekey", "private_key", "private-key", "credential", "authorization",
	"sessionid", "session_id", "session-id", "cookie", "masterauth"}

// NamesSecret reports whether a name says that its value is a secret.
func NamesSecret(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(secretNames, func(w string) bool { return strings.Contains(name, w) })
}

// tokens are how secrets of known services begin.
var tokens = []string{"eyJ", "AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk-", "sk_live_", "rk_live_", "AIza", "npm_", "hvs.", "dop_v1_"}

// maySecret reports whether the patterns have to look at a text. Nearly every
// text of a log is a plain name, a path or a version, for which this is all.
func maySecret(s string) bool {
	return len(s) >= 6 && strings.ContainsAny(s, "=:$ ") || slices.ContainsFunc(tokens, func(t string) bool { return strings.Contains(s, t) })
}

// TraceText makes text safe for a log: one line without control characters or
// marks that turn the direction of writing, what looks like a secret taken out,
// and cut to max characters. Pages escape it on top of that.
func TraceText(s string, max int) string {
	if s == "" {
		return s
	}
	// Longer than any name: the rest is cut before the patterns look at it.
	if len(s) > rawText(max) {
		s = s[:rawText(max)]
	}
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			plain = false
			break
		}
	}
	if !plain {
		var b strings.Builder
		for i := 0; i < len(s); {
			r, size := utf8.DecodeRuneInString(s[i:])
			i += size
			if r == utf8.RuneError && size <= 1 || !unicode.IsPrint(r) {
				r = '?'
			}
			b.WriteRune(r)
		}
		s = b.String()
	}
	if maySecret(s) {
		lower := strings.ToLower(s)
		for _, x := range secrets {
			if slices.ContainsFunc(x.needs, func(w string) bool { return strings.Contains(lower, w) }) {
				s = x.re.ReplaceAllString(s, x.by)
			}
		}
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "..."
	}
	return s
}

// quoted is what stands between double quotes, also when the end was cut off.
var quoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*("|\\?$)`)

// WithoutQuotes takes what is in double quotes out of a reason. The collectors
// put everything between them that a program has written: it can be a line of a
// file with a password in it. The report of a scan has such a reason in full. A
// log, a facts document and a support bundle do not.
func WithoutQuotes(reason string) string {
	if !strings.Contains(reason, `"`) {
		return reason
	}
	return strings.TrimSpace(quoted.ReplaceAllString(reason, "(left out)"))
}

// CauseOf finds the word of the closed list for a reason of the scanner.
func CauseOf(reason string) string {
	if reason == "" {
		return ""
	}
	text := strings.ToLower(reason)
	for _, x := range causeWords {
		for _, w := range x.words {
			if strings.Contains(text, w) {
				return x.why
			}
		}
	}
	return WhyOther
}

// causeWords are looked through in this order: a reason can name two things, and
// the first of these is the one that a person can do something about.
var causeWords = []struct {
	why   string
	words []string
}{
	{WhyPermission, []string{"permission denied", "operation not permitted", "cannot read the environment", "cannot be read by this account"}},
	{WhyLost, []string{"connection to the machine was lost", "no longer answers"}},
	{WhyTimeout, []string{"timed out", "not finished within", "no result after", "deadline exceeded", "not a byte for", "not at its end after"}},
	{WhyCancelled, []string{"cancelled", "canceled"}},
	{WhyDenied, []string{"on the deny list", "not allowed", "forbid"}},
	{WhyLinkLeaves, []string{"leads outside"}},
	{WhyLinkLoop, []string{"too many levels of symbolic links"}},
	{WhyOffline, []string{"offline", "place of a file that is mounted"}},
	{WhyTooLarge, []string{"size cap", "more than", "larger than", "longer than", "bytes of configuration"}},
	{WhyNotRunning, []string{"is not running", "no systemd"}},
	{WhyNotInstalled, []string{"not installed on the target", "command not found", "is not installed", "database found"}},
	{WhyNotThere, []string{"does not exist", "no such file", "is not there", "no nginx configuration file found"}},
	{WhyNoFile, []string{"not a regular file"}},
	{WhySyntax, []string{"cannot be parsed", "syntax", "malformed", "does not read", "does not expand", "not understood", "unexpected", "not a setting", "different formats", "no version this engine", "own version numbers", "cannot be passed"}},
	{WhySignal, []string{"ended by signal", "ended by a signal"}},
	{WhyExit, []string{"exit code", "exited with"}},
	{WhyNotAsked, []string{"not collected"}},
}
