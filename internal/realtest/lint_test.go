package realtest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
	"provaset/schema"
)

// good is a complete test about a web server. The tests below change one thing in it.
const good = `{
 "schema_version":"1.0","id":"web-writes","version":1,"title":"Does the server take files from everybody?","door":"web-server-takes-files","class":"asks",
 "at":{"place":"web","programs":["java"],"ports":[8080]},
 "flaws":[{"id":"CVE-2099-0001","alone":false,"needs":"PUT has to be allowed","source":{"url":"https://example.org/advisory","quote":"writes enabled for the default servlet"}}],
 "steps":[{"id":"ask","step":"http","method":"OPTIONS","path":"/"}],
 "open_when":{"field":"ask.allow","has":["PUT"]},
 "shut_when":{"all":[{"field":"ask.allow","has":["GET"]},{"field":"ask.allow","has_none":["PUT"]}]},
 "says":{"open":"The server takes files from everybody.","shut":"The server says that it takes no files."},
 "examples":[
  {"name":"writes on","answers":{"ask":{"outcome":"answered","fields":{"status":["200"],"allow":["GET","PUT"]}}},"expect":"open"},
  {"name":"writes off","answers":{"ask":{"outcome":"answered","fields":{"status":["200"],"allow":["GET","HEAD"]}}},"expect":"shut"},
  {"name":"no header","answers":{"ask":{"outcome":"answered","fields":{"status":["200"],"allow":["none"]}}},"expect":"not_checked"}],
 "provenance":{"authored_by":"ai-assisted","reviewed_by":[],"sources":[{"url":"https://example.org/advisory"}]}}`

const goodKernel = `{
 "schema_version":"1.0","id":"kernel-bpf","version":1,"title":"May accounts load BPF programs?","door":"bpf-for-accounts","class":"asks","at":{"place":"machine"},
 "flaws":[{"id":"CVE-2099-0002","alone":true,"needs":"bpf() for accounts","source":{"url":"https://example.org/advisory","quote":"unprivileged users can load programs"}}],
 "steps":[{"id":"ask","step":"kernel-ask","question":"bpf-program"}],
 "open_when":{"field":"ask.answer","has":["taken"]},"shut_when":{"field":"ask.answer","has":["refused"]},
 "says":{"open":"Open.","shut":"Shut."},
 "examples":[
  {"name":"a","answers":{"ask":{"outcome":"answered","fields":{"answer":["taken"]}}},"expect":"open"},
  {"name":"b","answers":{"ask":{"outcome":"answered","fields":{"answer":["refused"],"errno":["EPERM"]}}},"expect":"shut"},
  {"name":"c","answers":{"ask":{"outcome":"not-asked","why":"root"}},"expect":"not_checked"}],
 "provenance":{"authored_by":"ai-assisted","reviewed_by":[],"sources":[{"url":"https://example.org/advisory"}]}}`

func errorsOf(issues []model.Issue) string {
	var out []string
	for _, i := range issues {
		if i.Severity == model.SeverityError {
			out = append(out, i.String())
		}
	}
	return strings.Join(out, "\n")
}

func TestLintTakesGoodTests(t *testing.T) {
	for _, raw := range []string{good, goodKernel} {
		if got, issues := Lint([]byte(raw)); got == nil || model.HasErrors(issues) {
			t.Errorf("refused: %s", errorsOf(issues))
		}
	}
}

// onlyOpen is good without any way to say "shut".
func onlyOpen() string {
	return strings.NewReplacer(
		` "shut_when":{"all":[{"field":"ask.allow","has":["GET"]},{"field":"ask.allow","has_none":["PUT"]}]},
`, "", `,"shut":"The server says that it takes no files."`, "", `"expect":"shut"`, `"expect":"not_checked"`).Replace(good)
}

// TestATestThatCanOnlySayOpen: where the door can have another path, port or name, no answer
// shows that it is shut.
func TestATestThatCanOnlySayOpen(t *testing.T) {
	got, issues := Lint([]byte(onlyOpen()))
	if got == nil || model.HasErrors(issues) || !got.OnlyOpen() {
		t.Fatalf("refused: %s", errorsOf(issues))
	}
	with := func(words ...string) map[string]Answer {
		return map[string]Answer{"ask": {Outcome: Answered, Fields: map[string][]string{"allow": words}}}
	}
	if r, why := got.Judge(with("GET", "PUT")); r != model.TryOpen || why != "" {
		t.Errorf("an open door: %s, %s", r, why)
	}
	for _, answers := range []map[string]Answer{with("GET"), with("none"), {"ask": {Outcome: Refused}}, {}} {
		if r, why := got.Judge(answers); r != model.TryNotChecked || why == "" {
			t.Errorf("%v: %s, %q", answers, r, why)
		}
	}
	if _, why := got.Judge(with("GET")); !strings.Contains(why, "another path, port or name") {
		t.Errorf("the reason does not say what is not known: %q", why)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "shut") {
		t.Errorf("the test is written with a word about shut: %s, %v", raw, err)
	}
	for name, change := range map[string][]string{
		"a sentence about shut without the rule": {`"open":"The server takes files from everybody."`, `"open":"The server takes files from everybody.","shut":"It takes none."`},
		"an example that wants shut":             {`"expect":"not_checked"`, `"expect":"shut"`},
		"an empty rule":                          {`"says":`, `"shut_when":{},"says":`},
	} {
		if _, issues := Lint([]byte(strings.Replace(onlyOpen(), change[0], change[1], 1))); !model.HasErrors(issues) {
			t.Errorf("%s was taken", name)
		}
	}
	for name, change := range map[string][]string{
		"the rule without its sentence": {`,"shut":"The server says that it takes no files."`, ""},
		"no example for shut":           {`"expect":"shut"`, `"expect":"not_checked"`},
	} {
		if _, issues := Lint([]byte(strings.Replace(good, change[0], change[1], 1))); !model.HasErrors(issues) {
			t.Errorf("%s was taken", name)
		}
	}
}

// TestLintRefusesHarm is the list of what somebody with a stolen key would try.
func TestLintRefusesHarm(t *testing.T) {
	step := func(s string) []string {
		return []string{`{"id":"ask","step":"http","method":"OPTIONS","path":"/"}`, s}
	}
	web := func(method, path string) []string {
		return step(`{"id":"ask","step":"http","method":"` + method + `","path":"` + path + `"}`)
	}
	kernel := func(s string) []string {
		return []string{`{"id":"ask","step":"kernel-ask","question":"bpf-program"}`, s}
	}
	for name, c := range map[string]struct {
		base    string
		replace []string
		want    string // a part of the message
	}{
		// commands, scripts and bytes
		"a shell command":               {goodKernel, kernel(`{"id":"ask","step":"shell","command":"id"}`), "command"},
		"a command as a member":         {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"bpf-program","argv":["sh","-c","id"]}`), "argv"},
		"a command in the question":     {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"bpf-program; id"}`), "steps"},
		"a question nobody knows":       {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"modprobe"}`), "steps"},
		"a family nobody knows":         {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"socket","family":"21"}`), "steps"},
		"a socket without its family":   {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"socket"}`), "steps"},
		"a family for another question": {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"io-uring","family":"sctp"}`), "steps"},
		"free bytes":                    {good, step(`{"id":"ask","step":"tcp-ask","phrase":"redis-ping","bytes":"464c555348414c4c"}`), "bytes"},
		"a phrase that deletes":         {good, step(`{"id":"ask","step":"tcp-ask","phrase":"FLUSHALL"}`), "steps"},
		"a phrase with a second line":   {good, step(`{"id":"ask","step":"tcp-ask","phrase":"redis-ping\r\nFLUSHALL"}`), "steps"},
		"a password":                    {good, step(`{"id":"ask","step":"http","method":"GET","path":"/","password":"admin"}`), "password"},
		"a header":                      {good, step(`{"id":"ask","step":"http","method":"GET","path":"/","headers":{"X":"${jndi:ldap://x}"}}`), "headers"},
		"a body":                        {good, step(`{"id":"ask","step":"http","method":"GET","path":"/","body":"x"}`), "body"},
		"more steps than four":          {good, step(strings.Repeat(`{"id":"ask","step":"http","method":"GET","path":"/"},`, 4) + `{"id":"ask","step":"http","method":"GET","path":"/"}`), "steps"},
		// the web
		"POST":                           {good, web("POST", "/"), "steps"},
		"PUT":                            {good, web("PUT", "/x"), "steps"},
		"DELETE":                         {good, web("DELETE", "/x"), "steps"},
		"CONNECT":                        {good, web("CONNECT", "/"), "steps"},
		"a method with a line in it":     {good, web(`GET / HTTP/1.1\r\nX: y\r\n`, "/"), "steps"},
		"a path out of the root":         {good, web("GET", "/a/../../etc/passwd"), ". or .."},
		"a path out of the root, packed": {good, web("GET", "/%2e%2e/etc/passwd"), "steps"},
		"a path with a semicolon":        {good, web("GET", "/a/..;/manager"), "steps"},
		"a query":                        {good, web("GET", "/solr/admin/cores?action=UNLOAD"), "steps"},
		"a path with a lookup":           {good, web("GET", "/${jndi:ldap://x/y}"), "steps"},
		"a path to another host":         {good, web("GET", "//example.org/x"), "empty part"},
		"an address in the path":         {good, web("GET", "http://example.org/"), "steps"},
		"a line end in the path":         {good, web("GET", `/\r\nX: y`), "steps"},
		"a hidden file":                  {good, web("GET", "/.env"), "hidden"},
		"a repository":                   {good, web("GET", "/.git/config"), "hidden"},
		"a restart":                      {good, web("GET", "/admin/reboot"), "action"},
		"a restart in a script":          {good, web("GET", "/cgi-bin/luci"), "action"},
		"a restart as a page":            {good, web("GET", "/reboot.html"), "action"},
		"a restart in other letters":     {good, web("GET", "/admin/ShutDown"), "action"},
		"a memory dump":                  {good, web("GET", "/actuator/heapdump"), "action"},
		"a login":                        {good, web("GET", "/login"), "action"},
		"a first set-up":                 {good, web("GET", "/SetupWizard.aspx/x"), "action"},
		"a program":                      {good, web("GET", "/x/y.php"), "ending of a program"},
		"a program with a tail":          {good, web("GET", "/x/y.cgi/z"), "action"},
		"everything of a server by GET":  {good, web("GET", "*"), "OPTIONS"},
		"a restart in one word":          {good, web("GET", "/rebootSystem"), "action"},
		"a restart behind a word":        {good, web("GET", "/systemReboot"), "action"},
		"a restart without a hump":       {good, web("GET", "/restartserver"), "action"},
		"a deletion in one word":         {good, web("GET", "/api/deleteAll"), "action"},
		"the end of a session, parted":   {good, web("GET", "/log-out"), "action"},
		"the end of a session, in words": {good, web("GET", "/logMeOut"), "action"},
		"the end of all sessions":        {good, web("GET", "/expireSessions"), "action"},
		"the end of a program":           {good, web("GET", "/quitquitquit"), "action"},
		"a job":                          {good, web("GET", "/wp-cron"), "action"},
		"TRACE of a page":                {good, web("TRACE", "/x"), "TRACE"},
		"a deep path":                    {good, web("GET", "/a/b/c/d/e/f/g"), "six"},
		// another class, another place
		"TRACE as an ordinary request":  {good, web("TRACE", "/"), `"touches"`},
		"PROPFIND as an ordinary one":   {good, web("PROPFIND", "/"), `"touches"`},
		"an ordinary one as touching":   {good, []string{`"class":"asks"`, `"class":"touches"`}, `"asks"`},
		"a class nobody knows":          {good, []string{`"class":"asks"`, `"class":"exploits"`}, "class"},
		"a kernel question at a server": {good, step(`{"id":"ask","step":"kernel-ask","question":"bpf-program"}`), "cannot be asked at"},
		"a web request at the machine":  {goodKernel, kernel(`{"id":"ask","step":"http","method":"GET","path":"/"}`), "cannot be asked at"},
		"PING to a web server":          {good, step(`{"id":"ask","step":"tcp-ask","phrase":"redis-ping"}`), "is no question for java"},
		"an address":                    {good, []string{`"place":"web"`, `"place":"web","address":"10.0.0.1"`}, "address"},
		"a place nobody knows":          {good, []string{`"place":"web"`, `"place":"internet"`}, "at"},
		"a program nobody knows":        {good, []string{`"programs":["java"]`, `"programs":["plc"]`}, "at"},
		"no program":                    {good, []string{`"programs":["java"],`, ``}, "at"},
		"the port of a controller":      {good, []string{`"ports":[8080]`, `"ports":[502]`}, "no usual port"},
		"the port of a printer":         {good, []string{`"ports":[8080]`, `"ports":[9100]`}, "no usual port"},
		"the port of a mail server":     {good, []string{`"ports":[8080]`, `"ports":[25]`}, "no usual port"},
		"port 0":                        {good, []string{`"ports":[8080]`, `"ports":[0]`}, "ports"},
		"more time":                     {good, []string{`"examples":`, `"time_s":600,"examples":`}, "time_s"},
		// rules that say more than they know
		"shut because nothing is there":   {good, []string{`{"all":[{"field":"ask.allow","has":["GET"]},{"field":"ask.allow","has_none":["PUT"]}]}`, `{"field":"ask.allow","has_none":["PUT"]}`}, "Absence alone"},
		"shut, one way of two is absence": {good, []string{`{"all":[{"field":"ask.allow","has":["GET"]},{"field":"ask.allow","has_none":["PUT"]}]}`, `{"any":[{"field":"ask.allow","has":["GET"]},{"field":"ask.allow","has_none":["PUT"]}]}`}, "Absence alone"},
		"open because nothing is there":   {good, []string{`"open_when":{"field":"ask.allow","has":["PUT"]}`, `"open_when":{"field":"ask.allow","has_none":["GET"]}`}, "Absence alone"},
		"a field that is not there":       {good, []string{`"open_when":{"field":"ask.allow"`, `"open_when":{"field":"ask.body"`}, `no field "body"`},
		"a step that is not there":        {good, []string{`"open_when":{"field":"ask.allow"`, `"open_when":{"field":"other.allow"`}, `no step "other"`},
		"a word that never comes":         {goodKernel, []string{`"shut_when":{"field":"ask.answer","has":["refused"]}`, `"shut_when":{"field":"ask.answer","has":["no"]}`}, "is never"},
		"a step that no rule looks at":    {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"bpf-program"},{"id":"more","step":"kernel-ask","question":"io-uring"}`), "no rule looks"},
		"two steps with one id":           {goodKernel, kernel(`{"id":"ask","step":"kernel-ask","question":"bpf-program"},{"id":"ask","step":"kernel-ask","question":"io-uring"}`), "two steps"},
		"a very deep rule":                {good, []string{`"open_when":{"field":"ask.allow","has":["PUT"]}`, `"open_when":{"all":[{"any":[{"all":[{"field":"ask.allow","has":["PUT"]}]}]}]}`}, "deep"},
		"a rule with two forms":           {good, []string{`"open_when":{"field":"ask.allow","has":["PUT"]}`, `"open_when":{"field":"ask.allow","has":["PUT"],"has_none":["GET"]}`}, "open_when"},
		"a pattern":                       {good, []string{`"open_when":{"field":"ask.allow","has":["PUT"]}`, `"open_when":{"field":"ask.allow","matches":"(a+)+$"}`}, "matches"},
		// examples
		"an example that fails":    {good, []string{`"expect":"open"`, `"expect":"shut"`}, "gives open and not shut"},
		"no example for shut":      {good, []string{`"allow":["GET","HEAD"]}}},"expect":"shut"`, `"allow":["none"]}}},"expect":"not_checked"`}, "no example for the result shut"},
		"an answer that cannot be": {goodKernel, []string{`"answer":["taken"]`, `"answer":["taken","perhaps"]`}, "is never"},
		"fields without an answer": {goodKernel, []string{`{"outcome":"not-asked","why":"root"}`, `{"outcome":"silent","fields":{"answer":["refused"]}}`}, "has no fields"},
		// the file
		"a repaired flaw twice":         {good, []string{`"flaws":[`, `"flaws":[{"id":"CVE-2099-0001","alone":false,"needs":"x","source":{"url":"https://example.org/a","quote":"0123456789"}},`}, "twice"},
		"a flaw without a source":       {good, []string{`,"source":{"url":"https://example.org/advisory","quote":"writes enabled for the default servlet"}`, ``}, "source"},
		"a name that leaves the folder": {good, []string{`"id":"web-writes"`, `"id":"../../index"`}, "id"},
		"a member that stands twice":    {good, []string{`"class":"asks"`, `"class":"touches","class":"asks"`}, "duplicate"},
		"no question mark":              {good, []string{`from everybody?`, `from everybody`}, "question mark"},
		"a line end in a sentence":      {good, []string{`"The server takes files from everybody."`, `"The server\nowned"`}, "says"},
		"a word of calm":                {good, []string{`"The server says that it takes no files."`, `"The machine is not affected."`}, "says more than a test can know"},
		"another one":                   {good, []string{`"The server says that it takes no files."`, `"You are protected here."`}, "says more than a test can know"},
		"a flaw that is no matter":      {good, []string{`"The server takes files from everybody."`, `"This is a false positive."`}, "says more than a test can know"},
		"a reader in a sentence":        {good, []string{`"The server takes files from everybody."`, `"Reviewed by Jane Example."`}, "says more than a test can know"},
		"an address to go to":           {good, []string{`"The server takes files from everybody."`, `"Get the repair at https://example.org/x"`}, "says more than a test can know"},
		"letters that only look right":  {good, []string{`"The server takes files from everybody."`, `"The sеrver takes files."`}, "says"},
		"text that runs backwards":      {good, []string{`"The server takes files from everybody."`, `"The server \u061c takes files."`}, "says"},
		"a result of its own":           {good, []string{`"expect":"open"`, `"expect":"protected"`}, "expect"},
		"text behind the end":           {good, []string{`{"url":"https://example.org/advisory"}]}}`, `{"url":"https://example.org/advisory"}]}}{}`}, "after"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := strings.Replace(c.base, c.replace[0], c.replace[1], 1)
			if raw == c.base {
				t.Fatal("the case changes nothing")
			}
			_, issues := Lint([]byte(raw))
			got := errorsOf(issues)
			if got == "" {
				t.Fatal("it passed")
			}
			if !strings.Contains(got, c.want) {
				t.Errorf("refused for another reason, want %q:\n%s", c.want, got)
			}
		})
	}
}

// TestClassIsComputed: whatever the schema or a file says, a step that the engine does not
// know as ordinary counts as touching.
func TestClassIsComputed(t *testing.T) {
	for _, c := range []struct {
		step Step
		want model.TestClass
	}{
		{Step{Step: StepSSHHello}, model.ClassAsks}, {Step{Step: StepTLSHello}, model.ClassAsks},
		{Step{Step: StepHTTP, Method: "GET"}, model.ClassAsks}, {Step{Step: StepHTTP, Method: "TRACE"}, model.ClassTouches},
		{Step{Step: StepHTTP, Method: "PROPFIND"}, model.ClassTouches}, {Step{Step: StepHTTP, Method: "PUT"}, model.ClassTouches},
		{Step{Step: StepTCPAsk, Phrase: PhraseMongoHello}, model.ClassAsks}, {Step{Step: StepTCPAsk, Phrase: PhraseMongoHelloZ}, model.ClassTouches},
		{Step{Step: StepTCPAsk, Phrase: "other"}, model.ClassTouches}, {Step{Step: "new"}, model.ClassTouches}, {Step{}, model.ClassTouches},
		{Step{Step: StepKernelAsk, Question: QuestionBPF}, model.ClassAsks}, {Step{Step: StepUDPAsk, Question: QuestionDNS}, model.ClassAsks},
	} {
		if got := ClassOf([]Step{{Step: StepSSHHello}, c.step}); got != c.want {
			t.Errorf("%+v: %s, want %s", c.step, got, c.want)
		}
	}
}

func TestJudge(t *testing.T) {
	answer := func(words ...string) map[string]Answer {
		return map[string]Answer{"a": {Outcome: Answered, Fields: map[string][]string{"f": words}}}
	}
	test := &Test{Steps: []Step{{ID: "a"}}, OpenWhen: Rule{Field: "a.f", Has: []string{"x"}},
		ShutWhen: Rule{Any: []Rule{{Field: "a.f", Has: []string{"y"}}, {Field: "b.g", Has: []string{"z"}}}}}
	for _, c := range []struct {
		name    string
		answers map[string]Answer
		want    model.TryResult
		why     string
	}{
		{"open, although one half of shut is not known", answer("x"), model.TryOpen, ""},
		{"shut", answer("y"), model.TryShut, ""},
		{"both", answer("x", "y"), model.TryNotChecked, "both"},
		{"neither", answer("w"), model.TryNotChecked, "neither"},
		{"empty", answer(), model.TryNotChecked, "neither"},
		{"a refused connection is not shut", map[string]Answer{"a": {Outcome: Refused, Fields: map[string][]string{"f": {"y"}}}}, model.TryNotChecked, "no connection"},
		{"silence is not shut", map[string]Answer{"a": {Outcome: Silent}}, model.TryNotChecked, "in time"},
		{"no answer to this question", map[string]Answer{"a": {Outcome: Unclear}}, model.TryNotChecked, "no answer"},
		{"held back", map[string]Answer{"a": {Outcome: NotAsked, Why: "switched off"}}, model.TryNotChecked, "switched off"},
		{"not put at all", nil, model.TryNotChecked, "not put"},
	} {
		got, why := test.Judge(c.answers)
		if c.name == "both" {
			c.why = "open door and to a shut one"
		}
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("%s: %s %q, want %s %q", c.name, got, why, c.want, c.why)
		}
	}
	// Shut needs that open is false, and not only unknown.
	half := &Test{Steps: []Step{{ID: "a"}, {ID: "b"}}, OpenWhen: Rule{Field: "b.g", Has: []string{"x"}}, ShutWhen: Rule{Field: "a.f", Has: []string{"y"}}}
	if got, _ := half.Judge(answer("y")); got != model.TryNotChecked {
		t.Errorf("shut although nobody knows whether it is open: %s", got)
	}
}

// pack makes the file of a release from tests, as the tool does.
func pack(t *testing.T, tests ...string) []byte {
	t.Helper()
	s := Set{SchemaVersion: SchemaVersion, Holds: Holds, IndexSHA256: strings.Repeat("a", 64), MinEngine: MinEngine}
	for _, x := range tests {
		s.Tests = append(s.Tests, json.RawMessage(x))
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// touching is a test of the class touches that says so itself, with a name in reviewed_by.
func touching(reviewed bool) string {
	s := strings.Replace(good, `"method":"OPTIONS","path":"/"}`, `"method":"PROPFIND","path":"/"}`, 1)
	s = strings.Replace(s, `"class":"asks"`, `"class":"touches"`, 1)
	if reviewed {
		s = strings.Replace(s, `"reviewed_by":[]`, `"reviewed_by":["Jane Example"]`, 1)
	}
	return s
}

// TestUnreadTestsOnlyAsk: what no person has read is never of the class touches, whatever
// the file says, and what came with a key that may only add counts as unread.
func TestUnreadTestsOnlyAsk(t *testing.T) {
	for _, c := range []struct {
		name            string
		reviewed, added bool
		loaded          int
	}{
		{"nobody has read it", false, false, 1},
		{"a person has read it", true, false, 2},
		{"added, and the file names a person", true, true, 1},
		{"added", false, true, 1},
	} {
		_, tests, skipped, err := ParseSet(pack(t, goodKernel, touching(c.reviewed)), MinEngine, c.added)
		if err != nil {
			t.Fatal(err)
		}
		if len(tests) != c.loaded || len(skipped) != 2-c.loaded {
			t.Errorf("%s: %d loaded, skipped %v", c.name, len(tests), skipped)
		}
		for _, l := range tests {
			if l.Reviewed() != (c.reviewed && !c.added && l.ID == "web-writes") {
				t.Errorf("%s: %s counts as reviewed: %v", c.name, l.ID, l.Reviewed())
			}
		}
		if len(skipped) == 1 && !strings.Contains(skipped[0].Reason, "may only ask") {
			t.Errorf("%s: %v", c.name, skipped)
		}
	}
	// A file without a signature counts as unread too.
	l, issues := Lint([]byte(touching(true)))
	if model.HasErrors(issues) {
		t.Fatal(errorsOf(issues))
	}
	if x := (Loaded{Test: l}); x.Reviewed() || x.Refused() == "" {
		t.Error("an unsigned file is taken for a reviewed one")
	}
}

// TestUnreadTestsAskForKnownPages: no list of bad words holds off every path that does
// something, so a file that nobody has read gets a page of the engine's own list or none.
func TestUnreadTestsAskForKnownPages(t *testing.T) {
	ask := func(method, path string, reviewed bool) string {
		s := strings.Replace(good, `"method":"OPTIONS","path":"/"}`, `"method":"`+method+`","path":"`+path+`"}`, 1)
		if reviewed {
			s = strings.Replace(s, `"reviewed_by":[]`, `"reviewed_by":["Jane Example"]`, 1)
		}
		return s
	}
	for _, c := range []struct {
		name, test string
		added      bool
		loaded     int
	}{
		{"a known page", ask("GET", "/jsonapi", false), true, 1},
		{"the first page", ask("HEAD", "/", false), true, 1},
		{"what the server offers for a path that nobody knows", ask("OPTIONS", "/files/x", false), true, 0},
		{"an application that does not look at the method", ask("OPTIONS", "/runbackup", false), true, 0},
		{"what the server offers as a whole", ask("OPTIONS", "*", false), true, 1},
		{"what it offers for the first page", ask("OPTIONS", "/", false), true, 1},
		{"a page that nobody knows", ask("GET", "/maintenance/begin", false), true, 0},
		{"the same with HEAD", ask("HEAD", "/maintenance/begin", false), true, 0},
		{"the same, and the added file names a person", ask("GET", "/maintenance/begin", true), true, 0},
		{"the same, read by nobody, with the key that may do everything", ask("GET", "/maintenance/begin", false), false, 0},
		{"the same, and a person has read it", ask("GET", "/maintenance/begin", true), false, 1},
	} {
		_, tests, skipped, err := ParseSet(pack(t, c.test), MinEngine, c.added)
		if err != nil || len(tests) != c.loaded {
			t.Errorf("%s: %d loaded, %v %v", c.name, len(tests), skipped, err)
		}
		if c.loaded == 0 && (len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "none of the pages")) {
			t.Errorf("%s: %v", c.name, skipped)
		}
	}
	var form struct {
		Defs struct{ Pages struct{ Enum []string } } `json:"$defs"`
	}
	if json.Unmarshal(schema.RealTest, &form) != nil || !slices.Equal(form.Defs.Pages.Enum, pages) {
		t.Errorf("the schema has another list, which the packer goes by: %v", form.Defs.Pages.Enum)
	}
	for _, p := range pages {
		if why := checkPath("HEAD", p); why != "" {
			t.Errorf("%s is on the list and refused: %s", p, why)
		}
		if why := checkPath("GET", p); (why != "") != slices.Contains(headOnly, p) {
			t.Errorf("GET %s: %q", p, why)
		}
	}
	// A page with something of users is asked by its head alone, also when a person has read the test.
	for _, reviewed := range []bool{true, false} {
		for method, loaded := range map[string]int{"HEAD": 1, "GET": 0, "OPTIONS": 0} {
			if _, tests, skipped, err := ParseSet(pack(t, ask(method, "/jsonapi/user/user", reviewed)), MinEngine, false); err != nil || len(tests) != loaded {
				t.Errorf("%s of the accounts, read %v: %d loaded, %v %v", method, reviewed, len(tests), skipped, err)
			}
		}
	}
}

func TestParseSet(t *testing.T) {
	bad := strings.Replace(good, `"OPTIONS"`, `"POST"`, 1)
	_, tests, skipped, err := ParseSet(pack(t, good, bad, good), MinEngine, false)
	if err != nil || len(tests) != 1 || len(skipped) != 2 || !strings.Contains(skipped[1].Reason, "already") {
		t.Fatalf("one bad test must not take the others along: %v %v %v", tests, skipped, err)
	}
	raw := string(pack(t, good))
	for name, x := range map[string]string{
		"another kind of file":     strings.Replace(raw, `"real-tests"`, `"fingerprints"`, 1),
		"an index":                 `{"schema_version":"1.0","content_version":1,"entries":[],"revoked":[]}`,
		"an unknown member":        strings.Replace(raw, `"holds"`, `"run_as_root":true,"holds"`, 1),
		"no JSON":                  raw[:50],
		"another version":          strings.Replace(raw, `"schema_version":"1.0","holds"`, `"schema_version":"2.0","holds"`, 1),
		"an engine that is a word": strings.Replace(raw, `"0.5.0"`, `"new"`, 1),
	} {
		if _, _, _, err := ParseSet([]byte(x), MinEngine, false); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	newer := strings.Replace(raw, `"min_engine":"0.5.0"`, `"min_engine":"9.0.0","something":"new"`, 1)
	if _, _, _, err := ParseSet([]byte(newer), MinEngine, false); err == nil || !strings.Contains(err.Error(), "newer engine") {
		t.Errorf("a file for a newer engine: %v", err)
	}
}

func FuzzLint(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(goodKernel))
	f.Add([]byte(touching(true)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		test, issues := Lint(raw)
		if model.HasErrors(issues) {
			return
		}
		// Whatever passes has only steps of the list, in the class that it says.
		if test == nil || len(test.Steps) == 0 || ClassOf(test.Steps) != test.Class {
			t.Fatalf("passed: %s", raw)
		}
		for _, s := range test.Steps {
			if _, ok := kindOf(s); !ok || s.Step == StepHTTP && checkPath(s.Method, s.Path) != "" {
				t.Fatalf("passed: %s", raw)
			}
		}
	})
}
