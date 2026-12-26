package eval

import (
	"fmt"
	"strings"
	"testing"

	"provaset/internal/model"
)

func inst(name string, enabled, running *bool, mods ...func(*model.Instance)) model.Instance {
	i := model.Instance{Start: model.StartSystemd, Name: name, Enabled: enabled, Running: running,
		Settings: model.Settings{"ciphers": {}}}
	for _, mod := range mods {
		mod(&i)
	}
	return i
}

func ciphers(value string) func(*model.Instance) {
	return func(i *model.Instance) { i.Settings["ciphers"] = []model.Setting{{Value: value}} }
}

func instUnknown(part, reason string) func(*model.Instance) {
	return func(i *model.Instance) { i.Unknown = append(i.Unknown, model.UnknownFact{Path: part, Reason: reason}) }
}

func sshdFacts(unknown []string, list ...model.Instance) *model.Facts {
	if list == nil {
		list = []model.Instance{}
	}
	f := &model.Facts{Instances: map[string][]model.Instance{"sshd": list}}
	for _, p := range unknown {
		f.AddUnknown(p, "test")
	}
	return f
}

// The three helpers over every kind of list. The rule behind the table: nothing
// that is not known gives an answer that leads to "not exposed".
func TestInstanceHelpers(t *testing.T) {
	yes, no := model.Bool(true), model.Bool(false)
	const (
		weak = `any_instance("sshd", i, setting(i.settings["ciphers"], "weak") == "weak")`
		safe = `every_instance("sshd", i, setting(i.settings["ciphers"], "weak") == "strong")`
		none = `no_instance("sshd")`
	)
	args := instUnknown("args", "a shell script")
	incomplete := []string{"instances.sshd.complete"}
	for _, c := range []struct {
		name             string
		facts            *model.Facts
		weak, safe, none truth
	}{
		{"no instance", sshdFacts(nil), isFalse, isTrue, isTrue},
		{"no instance found, there may be one", sshdFacts(incomplete), isUnknown, isUnknown, isUnknown},
		{"one that is strong", sshdFacts(nil, inst("a", yes, yes, ciphers("strong"))), isFalse, isTrue, isFalse},
		{"one with the default", sshdFacts(nil, inst("a", yes, no)), isTrue, isFalse, isFalse},
		{"a strong one and a weak one", sshdFacts(nil, inst("a", yes, no, ciphers("strong")), inst("b", no, yes, ciphers("weak"))), isTrue, isFalse, isFalse},
		{"a weak one that nobody starts", sshdFacts(nil, inst("a", yes, no, ciphers("strong")), inst("b", no, no, ciphers("weak"))), isFalse, isTrue, isFalse},
		{"only one that nobody starts", sshdFacts(nil, inst("a", no, no, ciphers("weak"))), isFalse, isTrue, isTrue},
		{"a strong one, and there may be more", sshdFacts(incomplete, inst("a", yes, no, ciphers("strong"))), isUnknown, isUnknown, isFalse},
		{"a weak one, and there may be more", sshdFacts(incomplete, inst("a", yes, no, ciphers("weak"))), isTrue, isFalse, isFalse},
		{"a strong one with unknown arguments", sshdFacts(nil, inst("a", yes, no, ciphers("strong"), args)), isUnknown, isUnknown, isFalse},
		{"a weak one with unknown arguments", sshdFacts(nil, inst("a", yes, no, ciphers("weak"), args)), isTrue, isFalse, isFalse},
		{"unknown arguments of one that nobody starts", sshdFacts(nil, inst("a", yes, no, ciphers("strong")), inst("b", no, no, args)), isFalse, isTrue, isFalse},
		{"a weak one that may or may not start", sshdFacts(nil, inst("a", nil, no, ciphers("weak"))), isUnknown, isUnknown, isUnknown},
		{"a strong one that may or may not start", sshdFacts(nil, inst("a", nil, no, ciphers("strong"))), isFalse, isTrue, isUnknown},
		{"one that runs, not known whether it starts", sshdFacts(nil, inst("a", nil, yes, ciphers("weak"))), isTrue, isFalse, isFalse},
		{"an unknown setting", sshdFacts(nil, inst("a", yes, no, instUnknown("settings#ciphers", "x"))), isUnknown, isUnknown, isFalse},
		{"unknown settings", sshdFacts(nil, inst("a", yes, no, func(i *model.Instance) { i.Settings = nil })), isUnknown, isUnknown, isFalse},
		{"unknown settings next to a weak one", sshdFacts(nil, inst("a", yes, no, instUnknown("settings", "x")), inst("b", yes, no, ciphers("weak"))), isTrue, isFalse, isFalse},
		{"nothing collected", &model.Facts{}, isUnknown, isUnknown, isUnknown},
		{"listed as unknown", func() *model.Facts {
			f := &model.Facts{Instances: map[string][]model.Instance{}}
			f.AddUnknown("instances.sshd", "x")
			return f
		}(), isUnknown, isUnknown, isUnknown},
		{"another program", &model.Facts{Instances: map[string][]model.Instance{"smbd": {}}}, isUnknown, isUnknown, isUnknown},
	} {
		for _, e := range []struct {
			expr string
			want truth
		}{{weak, c.weak}, {safe, c.safe}, {none, c.none}} {
			out := evalExpr(t, e.expr, c.facts)
			if out.value != e.want {
				t.Errorf("%s: %s = %s, want %s (%s)", c.name, e.expr, out.value, e.want, out.reason)
			}
			if out.value == isUnknown {
				if len(out.missing) == 0 {
					t.Errorf("%s: %s is unknown and names no fact", c.name, e.expr)
				}
				for _, p := range out.missing {
					if !strings.HasPrefix(p, "instances.sshd") || !model.ValidUnknownPath(p) {
						t.Errorf("%s: missing %q", c.name, p)
					}
				}
			}
		}
	}
}

// The reason of an unknown names the instance and what is wrong with it.
func TestInstanceReasons(t *testing.T) {
	yes, no := model.Bool(true), model.Bool(false)
	for _, c := range []struct {
		expr string
		i    model.Instance
		want []string
	}{
		{`no_instance("sshd")`, inst("ssh.service", nil, no, instUnknown("enabled", "the directory cannot be listed")), []string{"ssh.service", "cannot be listed"}},
		{`every_instance("sshd", i, "-D" in i.args)`, inst("ssh.service", yes, no, instUnknown("args", "a shell script")), []string{"ssh.service", "a shell script"}},
		{`every_instance("sshd", i, i.settings["ciphers"] == [])`, inst("ssh.service", yes, no, instUnknown("settings#ciphers", "two values")), []string{"ciphers", "ssh.service", "two values"}},
		{`every_instance("sshd", i, !i.replaced)`, inst("ssh.service", yes, no), []string{"replaced", "ssh.service"}},
	} {
		out := evalExpr(t, c.expr, sshdFacts(nil, c.i))
		if out.value != isUnknown {
			t.Errorf("%s = %s, want unknown", c.expr, out.value)
		}
		for _, want := range c.want {
			if !strings.Contains(out.reason, want) {
				t.Errorf("%s: the reason %q does not have %q", c.expr, out.reason, want)
			}
		}
	}
}

func TestInstanceExpressions(t *testing.T) {
	facts := &model.Facts{Instances: map[string][]model.Instance{
		"smbd": {{Start: "systemd", Name: "smbd.service", Enabled: model.Bool(true), Running: model.Bool(true), Args: []string{"--foreground"},
			Config: []string{"/etc/samba/smb.conf"}, Listen: []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 445}}, Replaced: model.Bool(true),
			Settings: model.Settings{
				"*/vfs objects":    {{Value: "fruit streams_xattr", Context: "public", Block: 2}, {Value: "acl_xattr", Context: "x", Block: 3}},
				"*/fruit:metadata": {{Value: "stream", Context: "public", Block: 2}},
			}}},
		"nmbd": {},
	}}
	for expr, want := range map[string]truth{
		`any_instance("smbd", i, i.settings["*/vfs objects"].exists(s, "fruit" in s.args && !i.settings["*/fruit:metadata"].exists(m, m.block == s.block && m.value == "stream")))`: isFalse,
		`any_instance("smbd", i, i.settings["*/vfs objects"].exists(s, "fruit" in s.args))`:                                                                                         isTrue,
		`any_instance("smbd", i, "*/fruit:metadata" in i.settings)`:                                                                                                                 isTrue,
		`any_instance("smbd", i, i.listen.exists(l, l.port == 445 && l.address != "127.0.0.1"))`:                                                                                    isTrue,
		`any_instance("smbd", i, i.replaced)`:                                                                  isTrue,
		`every_instance("smbd", i, i.start == "systemd" && i.config == ["/etc/samba/smb.conf"])`:               isTrue,
		`no_instance("nmbd") && any_instance("smbd", i, i.running)`:                                            isTrue,
		`every_instance("smbd", i, any_instance("nmbd", j, j.running) || "--foreground" in i.args)`:            isTrue,
		`any_instance("smbd", i, i.settings["global/server role"].exists(s, s.value == "standalone"))`:         isUnknown, // not asked for
		`any_instance("smbd", i, i.exe == "/usr/sbin/smbd")`:                                                   isUnknown, // not collected
		`every_instance("smbd", i, i.running) && every_instance("nmbd", i, i.settings["a/b"].exists(s, true))`: isTrue,
	} {
		if out := evalExpr(t, expr, facts); out.value != want {
			t.Errorf("%s = %s, want %s (%s)", expr, out.value, want, out.reason)
		}
	}
}

// What the helpers read is tied to the request of the right program.
func TestInstanceReferences(t *testing.T) {
	c, err := compile(`any_instance("smbd", i, "a/b" in i.settings) || every_instance("nmbd", i, setting(i.settings["c/d"], "") == "" && i.running)`)
	if err != nil {
		t.Fatal(err.msg)
	}
	got := map[string]bool{}
	for _, r := range c.refs {
		if key := r.settingKey(); key != "" {
			got[r.requestID()+" "+key] = true
		}
	}
	if len(got) != 2 || !got["instances:smbd a/b"] || !got["instances:nmbd c/d"] {
		t.Errorf("settings read: %v", got)
	}
	if ids := requestIDs(c.refs); !sameSet(ids, []string{"instances:smbd", "instances:nmbd"}) {
		t.Errorf("requests: %v", ids)
	}
	for expr, want := range map[string]string{
		`any_instance("bash", i, i.running)`:                "is not one of",
		`any_instance(os.id, i, i.running)`:                 "literal string",
		`any_instance("sshd", 1, true)`:                     "names the variable",
		`any_instance("sshd", os, os.running)`:              "hides the fact",
		`any_instance("sshd", i, i.pid == 1)`:               "undefined field",
		`any_instance("sshd", i, i.enabled == "yes")`:       "no matching overload",
		`any_instance("sshd", i, has(i.replaced))`:          "has()",
		`any_instance("sshd", i, has(i.settings.macs))`:     "has()",
		`any_instance("sshd", i, size(i.settings) == 0)`:    "literal key",
		`any_instance("sshd", i, i.settings[i.name] == [])`: "literal key",
		`size(instances) == 0`:                              "used as a whole",
		`instances["sshd"].exists(i, i.running)`:            "",
		`instances["sshd"].list.exists(i, i.running)`:       "undefined field",
		`no_instance("sshd", i)`:                            "",
		`any_instance("sshd", i, i.running, i.enabled)`:     "",
		`every_instance("sshd", i, i.name.matches(i.exe))`:  "literal",
		`any_instance("smbd", i, i.settings["a/b"].exists(s, i.settings["a/c"].exists(m, i.settings["a/d"].exists(n, n.block == s.block))))`: "nested",
	} {
		_, err := compile(expr)
		if err == nil {
			t.Errorf("%s compiles", expr)
		} else if !strings.Contains(err.msg, want) {
			t.Errorf("%s: %q does not have %q", expr, err.msg, want)
		}
	}
}

func instanceDetection(expr string) *model.Detection {
	return newDetection(func(d *model.Detection) {
		d.Requires = []model.FactRequest{{Fact: model.FactInstances, Name: "sshd", Keys: model.Keys("ciphers")}}
		d.Exposure = condition(expr)
	})
}

func TestInstanceFinding(t *testing.T) {
	yes, no := model.Bool(true), model.Bool(false)
	det := instanceDetection(`any_instance("sshd", i, setting(i.settings["ciphers"], "weak") == "weak")`)
	facts := newFacts(func(f *model.Facts) {
		f.Instances = map[string][]model.Instance{"sshd": {
			inst("ssh.service", yes, no, ciphers("strong")),
			inst("mgmt.socket", yes, yes, func(i *model.Instance) { i.Config = []string{"/etc/ssh/mgmt"}; i.Replaced = yes }),
		}}
	})
	finding := mustEvaluate(t, det, facts, Options{})
	if finding.Verdict != model.VerdictExposed {
		t.Fatalf("verdict %s", finding.Verdict)
	}
	text := ""
	for _, e := range finding.Evidence {
		lines, _ := e.Value.([]string)
		for _, line := range lines {
			text += e.Path + " = " + line + "\n"
		}
	}
	for _, want := range []string{
		"instances.sshd = ssh.service: systemd; not running; starts on its own\n",
		"instances.sshd = mgmt.socket: systemd; running; starts on its own; reads /etc/ssh/mgmt; its program file was replaced after the start\n",
		"instances.sshd.ciphers = ssh.service: strong\n",
		"instances.sshd.ciphers = mgmt.socket: not set\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the evidence does not have %q:\n%s", want, text)
		}
	}
	facts.AddUnknown(model.UnknownInstancesComplete("sshd"), "offline")
	facts.Instances["sshd"] = facts.Instances["sshd"][:1]
	if finding = mustEvaluate(t, det, facts, Options{}); finding.Verdict != model.VerdictAffectedExposureUnknown ||
		len(finding.MissingFacts) != 1 || finding.MissingFacts[0] != "instances.sshd.complete" {
		t.Errorf("verdict %s, missing %v", finding.Verdict, finding.MissingFacts)
	}
}

// The words of a directive of nginx can hold a token that no name gives away.
// The evidence says where the directive stands and never what it says.
func TestInstanceEvidenceOfNginxHasNoWords(t *testing.T) {
	yes := model.Bool(true)
	keys := []string{"if", "set", "rewrite"}
	det := newDetection(func(d *model.Detection) {
		d.Requires = []model.FactRequest{{Fact: model.FactInstances, Name: "nginx", Keys: model.Keys(keys...)}}
		d.Exposure = condition(`any_instance("nginx", i, i.settings["set"].exists(s, s.value.contains("$1")) || i.settings["if"].exists(s, s.value.contains("$1")) || i.settings["rewrite"].exists(s, s.value.contains("?")))`)
	})
	i := model.Instance{Start: model.StartProcess, Name: "nginx", Running: yes, Settings: model.Settings{
		"if":      {{Value: `($arg_token = lab-marker-if)`, Context: "http/server/location"}},
		"set":     {{Value: "$x lab-marker-set", Context: "http/server/location"}},
		"rewrite": {{Value: "^/(.*)$ /new?key=lab-marker-query", Context: "http/server/location"}},
	}}
	finding := mustEvaluate(t, det, newFacts(func(f *model.Facts) { f.Instances = map[string][]model.Instance{"nginx": {i}} }), Options{})
	if finding.Verdict != model.VerdictExposed {
		t.Fatalf("verdict %s, missing %v", finding.Verdict, finding.MissingFacts)
	}
	text := fmt.Sprint(finding.Evidence)
	if strings.Contains(text, "lab-marker") {
		t.Errorf("the evidence shows the words of a directive: %s", text)
	}
	for _, key := range keys {
		if !strings.Contains(text, "instances.nginx."+key) {
			t.Errorf("the evidence does not name %s: %s", key, text)
		}
	}
	if !strings.Contains(text, "[http/server/location]") {
		t.Errorf("the evidence does not say where: %s", text)
	}
}

func TestInstanceLint(t *testing.T) {
	hasIssue := func(det *model.Detection, code, text string) bool {
		for _, i := range lintDetection(det) {
			if i.Code == code && strings.Contains(i.Message, text) {
				return true
			}
		}
		return false
	}
	det := instanceDetection(`any_instance("sshd", i, setting(i.settings["macs"], "") == "")`)
	if !hasIssue(det, model.IssueRequiresMissing, `"macs"`) {
		t.Errorf("a setting that is not in keys: %v", lintDetection(det))
	}
	det = instanceDetection(`no_instance("nginx")`)
	if !hasIssue(det, model.IssueRequiresMissing, `instances["nginx"]`) {
		t.Errorf("a program that is not requested: %v", lintDetection(det))
	}
	det = instanceDetection(`any_instance("sshd", i, i.running)`)
	if hasIssue(det, model.IssueRuntimeOnly, "") {
		t.Errorf("instances are no runtime fact alone: %v", lintDetection(det))
	}
}
