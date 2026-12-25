package recognise

import (
	"path/filepath"
	"strings"
	"testing"

	"provaset/internal/outside/greet"
	"provaset/internal/outside/sweep"
)

func product(rule string) string {
	return `{"schema_version":"1.0","id":"thing","name":"Thing","maker":"Example","review":{"state":"unreviewed"},"rules":[` + rule + `]}`
}

const good = `{"id":"thing","service":"ssh","match":{"line":"^SSH-2\\.0-Thing_(?P<version>[0-9.]+)$"},"program":{"version":"${version}"},"recordings":["thing-1"]}`

func TestWhatARuleMayNotDo(t *testing.T) {
	if _, err := ParseProduct([]byte(product(good))); err != nil {
		t.Fatal(err)
	}
	swap := func(old, new string) string {
		out := strings.Replace(product(good), old, new, 1)
		if out == product(good) {
			t.Fatalf("%q is not in the rule", old)
		}
		return out
	}
	for name, text := range map[string]string{
		"two documents":               product(good) + "{}",
		"an unknown field":            swap(`"service"`, `"send":"HELO","service"`),
		"a service that is not there": swap(`"ssh"`, `"gopher"`),
		"a field of another service":  swap(`{"line"`, `{"server"`),
		"no anchor":                   swap(`^SSH`, `SSH`),
		"an open alternative":         swap(`^SSH`, `^a|SSH`),
		"no RE2":                      swap(`[0-9.]+)$`, `[0-9.]+)(?=x)$`),
		"an unknown group":            swap(`(?P<version>`, `(?P<serial>`),
		"a group that is not there":   swap(`"${version}"`, `"${release}"`),
		"a dollar":                    swap(`"${version}"`, `"$version"`),
		"a control character":         swap(`"${version}"`, `"a\u202eb"`),
		"no proof":                    swap(`["thing-1"]`, `[]`),
		"says nothing":                swap(`"program":{"version":"${version}"},`, ``),
		"half a package":              swap(`{"version":"${version}"}`, `{"package":"thing"}`),
		"an industrial kind":          swap(`"program":{"version":"${version}"}`, `"device":{"kind":"industrial","grade":"said"}`),
		"a kind that is not there":    swap(`"program":{"version":"${version}"}`, `"device":{"kind":"toaster","grade":"said"}`),
		"no grade":                    swap(`"program":{"version":"${version}"}`, `"device":{"kind":"server"}`),
		"approved by nobody":          swap(`"unreviewed"`, `"approved"`),
		"the id of another product":   swap(`{"id":"thing"`, `{"id":"other"`),
		"another version":             swap(`"1.0"`, `"2.0"`),
	} {
		if _, err := ParseProduct([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTheSet(t *testing.T) {
	set := func(holds string, products ...string) string {
		return `{"schema_version":"1.0","holds":"` + holds + `","index_sha256":"` + strings.Repeat("a", 64) + `","products":[` + strings.Join(products, ",") + `]}`
	}
	if s, err := ParseSet([]byte(set(Holds, product(good)))); err != nil || len(s.Products) != 1 {
		t.Fatal(err)
	}
	for _, text := range []string{set("catalogue"), set(Holds, product(good), product(good)), `{"entries":[]}`, ""} {
		if _, err := ParseSet([]byte(text)); err == nil {
			t.Errorf("%.60s was accepted", text)
		}
	}
}

func rulesOf(t *testing.T, texts ...string) *Rules {
	t.Helper()
	var all []Product
	for _, text := range texts {
		p, err := ParseProduct([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, *p)
	}
	return NewRules(all)
}

func answers(list ...any) (h sweep.Host) {
	for i := 0; i < len(list); i += 4 {
		h.Answers = append(h.Answers, sweep.PortAnswer{Port: list[i].(int), Answer: greet.Answer{Service: list[i+1].(string), Fields: map[string]string{list[i+2].(string): list[i+3].(string)}}})
	}
	return h
}

func TestAVerdict(t *testing.T) {
	a := product(`{"id":"thing-deb","service":"ssh","match":{"line":"^SSH-2\\.0-Thing_(?P<version>[0-9.]+)(-(?P<revision>[a-z0-9]+))?$"},"program":{"version":"${version}","package":"thing","package_version":"${version}-${revision}"},
		"device":{"kind":"server","maker":"M","product":"Alpha","version":"${version}","grade":"derived"},"recordings":["x"]}`)
	b := strings.NewReplacer(`"id":"thing"`, `"id":"web"`, `"name":"Thing"`, `"name":"Web"`).Replace(product(`{"id":"web","service":"http","match":{"server":"^Web \\((?P<model>[A-Z][a-z]+)\\)$"},"program":{},"device":{"product":"${model}","grade":"said"},"recordings":["x"]}`))
	r := rulesOf(t, a, b)

	v := r.Recognise(answers(80, "http", "server", "Web (Alpha)", 22, "ssh", "line", "SSH-2.0-Thing_4.2-r1"))
	if v.Kind.Text != "server" || v.Product.Text != "Alpha" || v.Version.Text != "4.2" || v.Version.Grade != Derived || v.Version.Source != "the SSH greeting on port 22" || v.Disagree != "" || !v.Known() {
		t.Errorf("%+v", v)
	}
	if p := v.Programs; len(p) != 2 || p[0].Port != 22 || p[0].Package != "thing" || p[0].PackageVersion != "4.2-r1" || p[1].Product != "Web" || p[1].Version != "" {
		t.Errorf("%+v", p)
	}
	// Two systems behind one address: the closer service counts, and the page
	// can say that it does not fit.
	v = r.Recognise(answers(80, "http", "server", "Web (Beta)", 22, "ssh", "line", "SSH-2.0-Thing_4.2"))
	if v.Product.Text != "Alpha" || !strings.Contains(v.Disagree, "the web answer on port 80 says Beta") || v.Programs[0].PackageVersion != "" || v.Programs[0].Package != "" {
		t.Errorf("%+v", v)
	}
	// Found, not known.
	if v = r.Recognise(answers(22, "ssh", "line", "SSH-2.0-Other")); v.Known() || len(v.Programs) != 0 {
		t.Errorf("%+v", v)
	}
	// A controller stays one, whatever an answer says.
	h := answers(22, "ssh", "line", "SSH-2.0-Thing_4.2")
	h.Kind, h.KindFrom = sweep.Industrial, "port 502"
	if v = r.Recognise(h); v.Kind.Text != "industrial" || v.Kind.Grade != FromPort || v.Kind.Source != "open port 502" {
		t.Errorf("%+v", v.Kind)
	}
	var none *Rules
	if v = none.Recognise(h); v.Kind.Text != "industrial" || none.Len() != 0 || none.Kind(h) != sweep.Unknown {
		t.Errorf("%+v", v)
	}
	if r.Kind(answers(22, "ssh", "line", "SSH-2.0-Thing_4.2")) != sweep.Server {
		t.Error("the search does not learn the kind")
	}
}

// Every rule on every recording, on those that it was written from and on all
// others. One wrong name fails.
func TestTheRulesOnAllRecordings(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	products, err := ReadProducts(filepath.Join(root, "content", "fingerprints"))
	if err != nil {
		t.Fatal(err)
	}
	recordings, err := ReadRecordings(filepath.Join(root, "lab", "recordings"))
	if err != nil {
		t.Fatal(err)
	}
	if len(products) < 10 || len(recordings) < 40 {
		t.Fatalf("%d products and %d recordings", len(products), len(recordings))
	}
	score, faults := Prove(products, recordings)
	for _, f := range faults {
		t.Error(f)
	}
	t.Logf("%+v", score)
	// A new rule must not make this worse.
	if score.Program*100 < 85*score.Recordings || score.ProgramVersion*100 < 60*score.Recordings {
		t.Errorf("only %d programs and %d versions of %d were named", score.Program, score.ProgramVersion, score.Recordings)
	}
	unseen := map[string]bool{}
	for _, r := range recordings {
		unseen[r.Name] = true
	}
	for _, p := range products {
		for _, r := range p.Rules {
			for _, name := range r.Recordings {
				delete(unseen, name)
			}
		}
	}
	if len(unseen)*3 < len(recordings) {
		t.Errorf("only %d of %d recordings are named by no rule, which shows too little about how the rules do elsewhere", len(unseen), len(recordings))
	}
}

func TestProveFindsFaults(t *testing.T) {
	p, err := ParseProduct([]byte(product(good)))
	if err != nil {
		t.Fatal(err)
	}
	rec := Recording{Name: "thing-1", Truth: Truth{Programs: []TruthProgram{{Port: 22, Product: "Thing", Version: "4.2.1"}}}, Exchanges: []Exchange{{Question: greet.Listen, Port: 22, Bytes: []byte("SSH-2.0-Thing_4.2\r\n")}}}
	other := Recording{Name: "other-1", Truth: Truth{Programs: []TruthProgram{{Port: 22, Product: "Other", Version: "1"}}}, Exchanges: rec.Exchanges}
	if s, f := Prove([]Product{*p}, []Recording{rec}); len(f) != 0 || s.Program != 1 || s.ProgramVersion != 1 {
		t.Errorf("%+v %v", s, f)
	}
	if _, f := Prove([]Product{*p}, []Recording{rec, other}); len(f) != 1 || !strings.Contains(f[0].String(), "Thing does not run on port 22") {
		t.Errorf("%v", f)
	}
	rec.Truth.Programs[0].Version = "4.21"
	if _, f := Prove([]Product{*p}, []Recording{rec}); len(f) != 1 {
		t.Errorf("4.2 is not 4.21: %v", f)
	}
	if _, f := Prove([]Product{*p}, nil); len(f) != 1 || !strings.Contains(f[0].Problem, "does not exist") {
		t.Errorf("%v", f)
	}
}

func TestForget(t *testing.T) {
	got := string(Forget([]byte("HTTP/1.1 200 OK\r\nSet-Cookie: session=SECRET; Path=/\r\nServer: x\r\n\r\nSet-Cookie: body=stays")))
	if strings.Contains(got, "SECRET") || !strings.Contains(got, "Set-Cookie: session=x; Path=/") || !strings.HasSuffix(got, "body=stays") {
		t.Errorf("%q", got)
	}
}
