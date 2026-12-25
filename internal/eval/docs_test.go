package eval

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

var docExampleRE = regexp.MustCompile("(?s)```json\n(\\{\"requires\":.*?)```")

// Every example of docs/AUTHORING.md section 3.1 compiles against the
// catalogue and asks for what it reads, and every fact has one.
func TestAuthoringExamples(t *testing.T) {
	text, err := os.ReadFile("../../docs/AUTHORING.md")
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, m := range docExampleRE.FindAllStringSubmatch(string(text), -1) {
		var example struct {
			Requires []model.FactRequest `json:"requires"`
			Expr     string              `json:"expr"`
		}
		if err := json.Unmarshal([]byte(m[1]), &example); err != nil {
			t.Errorf("%v\n%s", err, m[1])
			continue
		}
		c, cerr := compile(example.Expr)
		if cerr != nil {
			t.Errorf("%s\n%s", cerr.msg, example.Expr)
			continue
		}
		keys := map[string]model.KeyList{}
		for _, r := range example.Requires {
			if err := r.Validate(); err != nil {
				t.Errorf("%v", err)
			}
			keys[r.ID()] = r.Keys
			covered[r.Fact] = true
		}
		for _, r := range c.refs {
			asked, ok := keys[r.requestID()]
			if k := r.settingKey(); !ok || k != "" && !asked.Has(k) {
				t.Errorf("%s reads %s %q, which it does not ask for", example.Expr, r.requestID(), k)
			}
		}
	}
	for _, fact := range []string{model.FactKernel, model.FactKmod, model.FactIni, model.FactDirectives, model.FactHTTPD,
		model.FactXMLConf, model.FactPHP, model.FactJSONConf, model.FactYAMLConf, model.FactInstances} {
		if !covered[fact] {
			t.Errorf("no example for the fact %s", fact)
		}
		if !strings.Contains(string(text), `{"fact":"`+fact+`"`) {
			t.Errorf("the table does not name the fact %s", fact)
		}
	}
	for _, inline := range []string{
		`httpd.directives["directory"].exists(d, d.args == ["/"] && httpd.directives["require"].exists(r, r.block == d.block && r.args == ["all", "denied"]))`,
		`nginx.named["dav_methods"].exists(d, nginx.named["alias"].exists(a, a.block == d.block))`,
		`every_instance("nginx", i, !("rewrite" in i.settings))`,
		`any_instance("sshd", i, i.running && i.replaced)`,
		`no_instance("telnetd")`,
		`any_instance("miniserv", i, setting(i.settings["passwd_mode"], "0") == "2")`,
	} {
		if !strings.Contains(string(text), inline) {
			t.Errorf("the guide does not have %s", inline)
		}
		if _, err := compile(inline); err != nil {
			t.Errorf("%s: %s", inline, err.msg)
		}
	}
	for _, p := range model.Programs() {
		if !strings.Contains(string(text), "`"+p.Name+"`") {
			t.Errorf("the guide does not name the program %s", p.Name)
		}
	}
	for _, format := range slices.Concat(model.FormatsOf(model.FactIni), model.FormatsOf(model.FactDirectives), model.FormatsOf(model.FactXMLConf)) {
		if !strings.Contains(string(text), "`"+format+"`") {
			t.Errorf("the guide does not name the format %s", format)
		}
	}
}
