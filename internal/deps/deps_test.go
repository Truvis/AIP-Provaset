package deps

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	apk "github.com/knqyf263/go-apk-version"
	deb "github.com/knqyf263/go-deb-version"
	rpm "github.com/knqyf263/go-rpm-version"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// These tests prove that the provisioned modules build and behave as the
// builders will rely on, under the Go version in go.mod. They are smoke
// tests of third-party code, not tests of provaset logic.

// CEL partial evaluation gives the three-valued logic SPEC section 4 asks
// for: an unknown attribute poisons the result unless the other operand of
// || or && already decides it.
func TestCELPartialEvaluationIsThreeValued(t *testing.T) {
	env, err := cel.NewEnv(
		cel.Variable("unit", cel.MapType(cel.StringType, cel.MapType(cel.StringType, cel.BoolType))),
		cel.Variable("listeners", cel.ListType(cel.MapType(cel.StringType, cel.DynType))),
		cel.Variable("kv", cel.MapType(cel.StringType, cel.MapType(cel.StringType, cel.ListType(cel.StringType)))),
	)
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]any{
		"unit": map[string]any{"cups-browsed.service": map[string]any{"enabled": true}},
		"kv":   map[string]any{"/etc/cups/cups-browsed.conf": map[string]any{"browseremoteprotocols": []string{"dnssd", "cups"}}},
	}
	// "listeners" and unit[...].active were not collected.
	unknown := []*cel.AttributePatternType{
		cel.AttributePattern("listeners"),
		cel.AttributePattern("unit").QualString("cups-browsed.service").QualString("active"),
	}
	cases := []struct {
		expr string
		want string // "true", "false" or "unknown"
	}{
		{`unit["cups-browsed.service"].enabled`, "true"},
		{`unit["cups-browsed.service"].enabled && "cups" in kv["/etc/cups/cups-browsed.conf"]["browseremoteprotocols"]`, "true"},
		{`unit["cups-browsed.service"].active`, "unknown"},
		{`unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active`, "true"},
		{`!unit["cups-browsed.service"].enabled && unit["cups-browsed.service"].active`, "false"},
		{`unit["cups-browsed.service"].enabled && unit["cups-browsed.service"].active`, "unknown"},
		{`!unit["cups-browsed.service"].enabled || unit["cups-browsed.service"].active`, "unknown"},
		{`listeners.exists(l, l.port == 631)`, "unknown"},
		{`size(listeners) > 0 || unit["cups-browsed.service"].enabled`, "true"},
	}
	for _, c := range cases {
		ast, iss := env.Compile(c.expr)
		if iss != nil && iss.Err() != nil {
			t.Errorf("%s: compile: %v", c.expr, iss.Err())
			continue
		}
		if ast.OutputType() != cel.BoolType {
			t.Errorf("%s: output type %v, want bool", c.expr, ast.OutputType())
		}
		prg, err := env.Program(ast, cel.EvalOptions(cel.OptPartialEval), cel.CostLimit(10000))
		if err != nil {
			t.Errorf("%s: program: %v", c.expr, err)
			continue
		}
		vars, err := cel.PartialVars(facts, unknown...)
		if err != nil {
			t.Fatal(err)
		}
		out, _, err := prg.Eval(vars)
		if err != nil {
			t.Errorf("%s: eval: %v", c.expr, err)
			continue
		}
		got := "unknown"
		if !types.IsUnknown(out) {
			if out == types.True {
				got = "true"
			} else {
				got = "false"
			}
		}
		if got != c.want {
			t.Errorf("%s = %s, want %s", c.expr, got, c.want)
		}
	}
}

// The type checker rejects an expression that does not fit the declared
// variables, and the cost limit stops an expensive one.
func TestCELTypeCheckAndCostLimit(t *testing.T) {
	env, err := cel.NewEnv(cel.Variable("sshd", cel.MapType(cel.StringType, cel.StringType)))
	if err != nil {
		t.Fatal(err)
	}
	if _, iss := env.Compile(`sshd["logingracetime"] == 120`); iss == nil || iss.Err() == nil {
		t.Error("comparing a string fact with an int passed the type check")
	}
	if _, iss := env.Compile(`nosuchvar == "x"`); iss == nil || iss.Err() == nil {
		t.Error("an undeclared variable passed the type check")
	}
	ast, iss := env.Compile(`[1,2,3,4,5,6,7,8,9,10].all(a, [1,2,3,4,5,6,7,8,9,10].all(b, a + b > 0))`)
	if iss != nil && iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, err := env.Program(ast, cel.CostLimit(20))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := prg.Eval(map[string]any{"sshd": map[string]string{}}); err == nil ||
		!strings.Contains(err.Error(), "cost limit") {
		t.Errorf("cost limit not enforced: %v", err)
	}
}

func TestVersionLibraries(t *testing.T) {
	debCmp := func(a, b string) int {
		va, err := deb.NewVersion(a)
		if err != nil {
			t.Fatalf("deb %q: %v", a, err)
		}
		vb, err := deb.NewVersion(b)
		if err != nil {
			t.Fatalf("deb %q: %v", b, err)
		}
		return va.Compare(vb)
	}
	rpmCmp := func(a, b string) int { return rpm.NewVersion(a).Compare(rpm.NewVersion(b)) }
	apkCmp := func(a, b string) int {
		va, err := apk.NewVersion(a)
		if err != nil {
			t.Fatalf("apk %q: %v", a, err)
		}
		vb, err := apk.NewVersion(b)
		if err != nil {
			t.Fatalf("apk %q: %v", b, err)
		}
		return va.Compare(vb)
	}
	cases := []struct {
		name string
		cmp  func(a, b string) int
		a, b string
		want int
	}{
		{"deb tilde sorts before release", debCmp, "1.28.17-3~rc1", "1.28.17-3", -1},
		{"deb security update", debCmp, "1.28.17-3", "1.28.17-3+deb12u1", -1},
		{"deb epoch wins", debCmp, "1:1.0-1", "2.0-1", 1},
		{"deb equal", debCmp, "1.0-1", "1.0-1", 0},
		{"rpm release", rpmCmp, "1.28.7-17.el9", "1.28.7-17.el9_4", -1},
		{"rpm epoch wins", rpmCmp, "1:1.0-1", "2.0-1", 1},
		{"rpm tilde sorts before release", rpmCmp, "1.0~rc1-1", "1.0-1", -1},
		{"apk revision", apkCmp, "1.24.0-r15", "1.24.0-r16", -1},
		{"apk rc sorts before release", apkCmp, "1.24.0_rc1-r0", "1.24.0-r0", -1},
		{"apk numeric not lexical", apkCmp, "1.9.0-r0", "1.10.0-r0", -1},
	}
	for _, c := range cases {
		if got := sign(c.cmp(c.a, c.b)); got != c.want {
			t.Errorf("%s: compare(%q, %q) = %d, want %d", c.name, c.a, c.b, got, c.want)
		}
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// go-rpmdb opens the sqlite rpm database through database/sql with the
// driver name "sqlite". The pure Go driver must be registered under it.
func TestSQLiteDriverIsRegistered(t *testing.T) {
	found := false
	for _, d := range sql.Drivers() {
		if d == "sqlite" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no \"sqlite\" driver registered, have %v", sql.Drivers())
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("select 40 + 2").Scan(&n); err != nil || n != 42 {
		t.Fatalf("sqlite query: %d, %v", n, err)
	}
}

func TestJSONSchemaDraft202012(t *testing.T) {
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(
		`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"not":{"pattern":"\\.\\."}}},"required":["path"]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("mem://s.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("mem://s.json")
	if err != nil {
		t.Fatal(err)
	}
	good, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"path":"/etc/x"}`))
	bad, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"path":"/etc/../x"}`))
	if err := s.Validate(good); err != nil {
		t.Errorf("valid document rejected: %v", err)
	}
	if err := s.Validate(bad); err == nil {
		t.Error("invalid document accepted")
	}
}

func TestYAMLAndSSHPackages(t *testing.T) {
	var cfg struct {
		Targets []string `yaml:"targets"`
	}
	if err := yaml.Unmarshal([]byte("targets:\n  - \"local:\"\n  - rootfs:/mnt/image\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 2 || cfg.Targets[0] != "local:" {
		t.Errorf("yaml: %+v", cfg)
	}
	// A public key line parses. No private key is involved.
	const line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f test"
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil {
		t.Errorf("ssh.ParseAuthorizedKey: %v", err)
	}
}
