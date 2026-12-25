package eval

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// kleeneFacts is one target with a mix of known facts, facts listed as
// unknown and facts that were never collected.
//
//	T  unit["a.service"].enabled   true
//	F  unit["a.service"].active    false
//	U  unit["b.service"].active    listed as unknown
func kleeneFacts() *model.Facts {
	f := &model.Facts{
		OS:  &model.OSFact{ID: "debian", VersionID: "12", Family: "debian"},
		Pkg: map[string]model.PkgFact{"demo": {Version: "1.0-1", Source: "demo", Manager: model.ManagerDpkg}},
		Unit: map[string]model.UnitFact{
			"a.service": {Enabled: model.Bool(true), Active: model.Bool(false)},
			"b.service": {Enabled: model.Bool(false)},
		},
		SSHD:   map[string]string{"permitrootlogin": "no", "logingracetime": "120"},
		Sysctl: map[string]string{testSysctl: "1"},
		KV: map[string]map[string][]string{
			testConf: {"protocols": {"dnssd", "legacy"}, "empty": {}},
		},
		File:    map[string]model.FileFact{testConf: {Exists: true, Mode: "0644", Size: 10}},
		Proc:    map[string]model.ProcFact{"demod": {Running: true}},
		Product: map[string]model.ProductFact{},
		Nginx: &model.NginxFact{Directives: []model.NginxDirective{
			{Name: "resolver", Args: []string{"127.0.0.11"}, Context: "http/server"},
		}},
	}
	f.AddUnknown(model.UnknownUnitActive("b.service"), "offline rootfs: no runtime state")
	f.AddUnknown(model.UnknownSysctl("kernel.other"), "offline rootfs: no runtime state")
	f.AddUnknown(model.UnknownKV("/etc/demo/other.conf"), "permission denied")
	f.AddUnknown(model.UnknownListeners, "offline rootfs: no runtime state")
	f.AddUnknown(model.UnknownNginxVersion, "offline rootfs: nginx -V cannot run")
	f.AddUnknown(model.UnknownNginxModules, "offline rootfs: nginx -V cannot run")
	f.AddUnknown(model.UnknownProduct("httpd"), "version command failed")
	return f
}

const (
	pathU       = "unit.b.service.active"
	pathSysctl  = "sysctl.kernel.other"
	pathOtherKV = "kv./etc/demo/other.conf"
)

// TestThreeValuedMatrix proves the Kleene behaviour SPEC section 4 asks
// for, and that an unknown result names the unknown paths it depended on
// and no others.
func TestThreeValuedMatrix(t *testing.T) {
	const (
		T = `unit["a.service"].enabled`
		F = `unit["a.service"].active`
		U = `unit["b.service"].active`
	)
	cases := []struct {
		name    string
		expr    string
		want    truth
		missing []string // for unknown results
		reason  string   // substring of the run-time error, for unknown results that come from one
	}{
		// The known operands on their own.
		{name: "known true", expr: T, want: isTrue},
		{name: "known false", expr: F, want: isFalse},
		{name: "listed unknown", expr: U, want: isUnknown, missing: []string{pathU}},

		// true || unknown is true, in both orders.
		{name: "true || unknown", expr: T + " || " + U, want: isTrue},
		{name: "unknown || true", expr: U + " || " + T, want: isTrue},
		// false && unknown is false, in both orders.
		{name: "false && unknown", expr: F + " && " + U, want: isFalse},
		{name: "unknown && false", expr: U + " && " + F, want: isFalse},
		// Everything else that touches an unknown is unknown.
		{name: "unknown && true", expr: U + " && " + T, want: isUnknown, missing: []string{pathU}},
		{name: "true && unknown", expr: T + " && " + U, want: isUnknown, missing: []string{pathU}},
		{name: "false || unknown", expr: F + " || " + U, want: isUnknown, missing: []string{pathU}},
		{name: "unknown || false", expr: U + " || " + F, want: isUnknown, missing: []string{pathU}},
		{name: "unknown && unknown", expr: U + " && " + U, want: isUnknown, missing: []string{pathU}},
		{name: "unknown || unknown", expr: U + " || " + U, want: isUnknown, missing: []string{pathU}},
		{name: "!unknown", expr: "!" + U, want: isUnknown, missing: []string{pathU}},
		{name: "!!unknown", expr: "!!" + U, want: isUnknown, missing: []string{pathU}},
		{name: "!(true || unknown)", expr: "!(" + T + " || " + U + ")", want: isFalse},
		{name: "!(false && unknown)", expr: "!(" + F + " && " + U + ")", want: isTrue},
		{name: "!(unknown && true)", expr: "!(" + U + " && " + T + ")", want: isUnknown, missing: []string{pathU}},
		{name: "(true || unknown) && unknown", expr: "(" + T + " || " + U + ") && " + U, want: isUnknown, missing: []string{pathU}},

		// The conditional operator.
		{name: "unknown ? a : b", expr: U + " ? true : false", want: isUnknown, missing: []string{pathU}},
		{name: "true ? false : unknown", expr: T + " ? " + F + " : " + U, want: isFalse},
		{name: "false ? unknown : true", expr: F + " ? " + U + " : " + T, want: isTrue},
		{name: "true ? unknown : false", expr: T + " ? " + U + " : " + F, want: isUnknown, missing: []string{pathU}},

		// Comparisons and functions on an unknown.
		{name: "unknown == true", expr: U + " == true", want: isUnknown, missing: []string{pathU}},
		{name: "unknown != false", expr: U + " != false", want: isUnknown, missing: []string{pathU}},
		{name: "unknown string == literal", expr: `sysctl["kernel.other"] == "1"`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "unknown string != literal", expr: `sysctl["kernel.other"] != "1"`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "unknown string < literal", expr: `sysctl["kernel.other"] < "2"`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "int(unknown) > 0", expr: `int(sysctl["kernel.other"]) > 0`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "unknown.startsWith", expr: `sysctl["kernel.other"].startsWith("1")`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "size(unknown)", expr: `size(sysctl["kernel.other"]) > 0`, want: isUnknown, missing: []string{pathSysctl}},
		{name: "vercmp on unknown", expr: `vercmp("generic", nginx.version, "1.20.1") < 0`, want: isUnknown, missing: []string{model.UnknownNginxVersion}},
		{name: "known == unknown", expr: `sysctl["kernel.demo_hardening"] == sysctl["kernel.other"]`, want: isUnknown, missing: []string{pathSysctl}},

		// "x in unknown".
		{name: "x in unknown list", expr: `"legacy" in kv["/etc/demo/other.conf"]["protocols"]`, want: isUnknown, missing: []string{pathOtherKV}},
		{name: "key in unknown map", expr: `"protocols" in kv["/etc/demo/other.conf"]`, want: isUnknown, missing: []string{pathOtherKV}},
		{name: "x in unknown modules", expr: `"http_ssl_module" in nginx.modules`, want: isUnknown, missing: []string{model.UnknownNginxModules}},
		{name: "exists over unknown list", expr: `listeners.exists(l, l.port == 22)`, want: isUnknown, missing: []string{model.UnknownListeners}},
		{name: "all over unknown list", expr: `listeners.all(l, l.port != 22)`, want: isUnknown, missing: []string{model.UnknownListeners}},
		{name: "size of unknown list", expr: `size(listeners) == 0`, want: isUnknown, missing: []string{model.UnknownListeners}},
		{name: "listening on unknown listeners", expr: `listening("tcp", 22)`, want: isUnknown, missing: []string{model.UnknownListeners}},
		{name: "!listening on unknown listeners", expr: `!listening("tcp", 22)`, want: isUnknown, missing: []string{model.UnknownListeners}},
		{name: "true || listening(unknown)", expr: T + ` || listening("tcp", 22)`, want: isTrue},
		{name: "false && listening(unknown)", expr: F + ` && listening("tcp", 22)`, want: isFalse},

		// A missing map key is not the same as an unknown.
		{name: "key in known map, present", expr: `"protocols" in kv["/etc/demo/demo.conf"]`, want: isTrue},
		{name: "key in known map, absent", expr: `"nokey" in kv["/etc/demo/demo.conf"]`, want: isFalse},
		{name: "x in known list, present", expr: `"legacy" in kv["/etc/demo/demo.conf"]["protocols"]`, want: isTrue},
		{name: "x in known list, absent", expr: `"cups" in kv["/etc/demo/demo.conf"]["protocols"]`, want: isFalse},
		{name: "x in known empty list", expr: `"cups" in kv["/etc/demo/demo.conf"]["empty"]`, want: isFalse},
		{name: "read of a missing key is unknown, never false", expr: `"cups" in kv["/etc/demo/demo.conf"]["nokey"]`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "no such key"},
		{name: "negated read of a missing key is unknown, never true", expr: `!("cups" in kv["/etc/demo/demo.conf"]["nokey"])`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "no such key"},
		{name: "guarded read of a missing key", expr: `"nokey" in kv["/etc/demo/demo.conf"] && "cups" in kv["/etc/demo/demo.conf"]["nokey"]`, want: isFalse},
		{name: "default for a missing key", expr: `("nokey" in kv["/etc/demo/demo.conf"] ? kv["/etc/demo/demo.conf"]["nokey"] : ["cups"]).exists(p, p == "cups")`, want: isTrue},
		{name: "sshd key absent", expr: `"nokey" in sshd`, want: isFalse},
		{name: "sshd read of a missing key", expr: `sshd["nokey"] == "yes"`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "no such key"},
		{name: "pkg installed", expr: `"demo" in pkg`, want: isTrue},
		{name: "pkg not installed", expr: `"nope" in pkg`, want: isFalse},
		{name: "pkg read of a missing package", expr: `pkg["nope"].version == "1"`, want: isUnknown, missing: []string{model.UnknownPkg}, reason: "no such key"},
		{name: "product not installed", expr: `"nginx" in product`, want: isFalse},
		{name: "product read of a missing product", expr: `product["nginx"].version == "1.0"`, want: isUnknown, missing: []string{"product.nginx"}, reason: "no such key"},
		{name: "product listed as unknown", expr: `"httpd" in product`, want: isUnknown, missing: []string{"product.httpd"}},
		{name: "product version listed as unknown", expr: `product["httpd"].version == "2.4.58"`, want: isUnknown, missing: []string{"product.httpd"}},

		// A run-time error behaves like an unknown inside the logic.
		{name: "true || error", expr: T + ` || sshd["nokey"] == "yes"`, want: isTrue},
		{name: "false && error", expr: F + ` && sshd["nokey"] == "yes"`, want: isFalse},
		{name: "true && error", expr: T + ` && sshd["nokey"] == "yes"`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "no such key"},
		{name: "error && unknown", expr: `sshd["nokey"] == "yes" && ` + U, want: isUnknown, missing: []string{pathU}},
		{name: "conversion error", expr: `int(sshd["permitrootlogin"]) > 0`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "type conversion error"},
		{name: "vercmp cannot parse", expr: `vercmp("generic", sshd["permitrootlogin"], "1.0") < 0`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "invalid version"},

		// A run-time error names the fact the failing part read, and not
		// the facts that evaluated.
		{name: "error next to a known file read", expr: `file["/etc/demo/demo.conf"].exists && "x" in kv["/etc/demo/demo.conf"]["nokey"]`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "no such key"},
		{name: "error in one arm of or, the other false", expr: F + ` || sshd["nokey"] == "yes"`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "no such key"},
		{name: "error on an index past the end of a known list", expr: `kv["/etc/demo/demo.conf"]["empty"][0] == "cups"`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "index"},
		{name: "error in the range of a comprehension", expr: `kv["/etc/demo/demo.conf"]["nokey"].exists(t, t == "cups")`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "no such key"},
		{name: "error on a comprehension variable names the list it ranges over", expr: `kv["/etc/demo/demo.conf"]["protocols"].all(t, int(t) > 0)`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "type conversion error"},
		{name: "error on a comprehension variable, next to another fact", expr: T + ` && kv["/etc/demo/demo.conf"]["protocols"].all(t, int(t) > 0)`, want: isUnknown, missing: []string{"kv./etc/demo/demo.conf"}, reason: "type conversion error"},
		{name: "error on a map literal keyed by a fact", expr: `{"yes": true}[sshd["permitrootlogin"]]`, want: isUnknown, missing: []string{model.UnknownSSHD}, reason: "no such key"},
		{name: "error on directives names nginx", expr: `nginx.directives[7].name == "resolver"`, want: isUnknown, missing: []string{model.UnknownNginx}, reason: "index"},
		{name: "error with a computed key names both facts", expr: `sshd[os.id] == "yes"`, want: isUnknown, missing: []string{model.UnknownOS, model.UnknownSSHD}, reason: "no such key"},
		{name: "error that reads no fact", expr: `1 / 0 == 1`, want: isUnknown, reason: "division by zero"},

		// A path under an unknown, and a parent of an unknown.
		{name: "field under unknown nginx.version only", expr: `nginx.version == "1.20.0"`, want: isUnknown, missing: []string{model.UnknownNginxVersion}},
		{name: "directives stay known", expr: `nginx_has("resolver")`, want: isTrue},
		{name: "directives stay known, absent", expr: `nginx_has("proxy_pass")`, want: isFalse},
		{name: "directive scan stays known", expr: `nginx.directives.exists(d, d.name == "resolver" && d.context.startsWith("http"))`, want: isTrue},
		{name: "sibling field of an unknown field", expr: `unit["b.service"].enabled`, want: isFalse},
		{name: "has() on an unknown field", expr: `has(unit["b.service"].active)`, want: isUnknown, missing: []string{pathU}},

		// A fact that was never collected is unknown, not false.
		{name: "unit not collected", expr: `unit["c.service"].enabled`, want: isUnknown, missing: []string{"unit.c.service.enabled"}},
		{name: "unit not collected, negated", expr: `!unit["c.service"].enabled`, want: isUnknown, missing: []string{"unit.c.service.enabled"}},
		{name: "unit not collected, other field", expr: `unit["c.service"].active`, want: isUnknown, missing: []string{"unit.c.service.active"}},
		{name: "proc not collected", expr: `proc["nope"].running`, want: isUnknown, missing: []string{"proc.nope"}},
		{name: "file not collected", expr: `file["/etc/none"].exists`, want: isUnknown, missing: []string{"file./etc/none"}},
		{name: "sysctl not collected", expr: `sysctl["kernel.none"] == "1"`, want: isUnknown, missing: []string{"sysctl.kernel.none"}},
		{name: "kv not collected", expr: `"x" in kv["/etc/none.conf"]`, want: isUnknown, missing: []string{"kv./etc/none.conf"}},

		// Several unknowns: the result names each one it depended on.
		{name: "two unknowns", expr: U + ` && sysctl["kernel.other"] == "1"`, want: isUnknown, missing: []string{pathSysctl, pathU}},
		{name: "three unknowns", expr: U + ` && sysctl["kernel.other"] == "1" && listening("tcp", 22)`, want: isUnknown, missing: []string{model.UnknownListeners, pathSysctl, pathU}},
		{name: "unknown or not collected", expr: U + ` || unit["c.service"].enabled`, want: isUnknown, missing: []string{"unit.c.service.enabled", pathU}},
		{name: "decided operand hides the other unknown", expr: "(" + F + " && " + U + `) || sysctl["kernel.other"] == "1"`, want: isUnknown, missing: []string{pathSysctl}},

		// Known facts still evaluate normally next to unknown ones.
		{name: "known sysctl", expr: `sysctl["kernel.demo_hardening"] == "1"`, want: isTrue},
		{name: "known sshd number", expr: `int(sshd["logingracetime"]) >= 120`, want: isTrue},
		{name: "known file", expr: `file["/etc/demo/demo.conf"].exists && file["/etc/demo/demo.conf"].mode == "0644" && file["/etc/demo/demo.conf"].size == 10`, want: isTrue},
		{name: "known proc", expr: `proc["demod"].running`, want: isTrue},
		{name: "known os", expr: `os.id == "debian" && os.version_id == "12" && os.family == "debian"`, want: isTrue},
		{name: "known vercmp", expr: `vercmp("deb", pkg["demo"].version, "2.0-1") < 0`, want: isTrue},
		{name: "pkg source defaults", expr: `pkg["demo"].source == "demo" && pkg["demo"].source_version == "1.0-1"`, want: isTrue},
	}
	facts := kleeneFacts()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := evalExpr(t, c.expr, facts)
			if out.value != c.want {
				t.Fatalf("%s = %s, want %s (missing %v, reason %q)", c.expr, out.value, c.want, out.missing, out.reason)
			}
			if c.want != isUnknown {
				if len(out.missing) != 0 || out.reason != "" {
					t.Errorf("%s is %s and still reports missing %v, reason %q", c.expr, out.value, out.missing, out.reason)
				}
				return
			}
			if !sameSet(out.missing, c.missing) {
				t.Errorf("%s: unknown paths %v, want %v", c.expr, out.missing, c.missing)
			}
			if c.reason != "" && !strings.Contains(out.reason, c.reason) {
				t.Errorf("%s: reason %q, want it to mention %q", c.expr, out.reason, c.reason)
			}
			if c.reason == "" && len(c.missing) > 0 && out.reason != "" {
				t.Errorf("%s: unexpected reason %q", c.expr, out.reason)
			}
			for _, p := range out.missing {
				if !model.ValidUnknownPath(p) {
					t.Errorf("%s: %q is not a canonical unknown path", c.expr, p)
				}
			}
		})
	}
}

// A whole fact listed as unknown covers every path under it.
func TestUnknownCoversPathsBelow(t *testing.T) {
	f := kleeneFacts()
	f.Unknown = nil
	f.AddUnknown(model.UnknownNginx, "nginx configuration could not be read")
	f.AddUnknown(model.UnknownSSHD, "sshd -T failed")
	f.AddUnknown(model.UnknownPkg, "package database is locked")
	f.AddUnknown(model.UnknownOS, "os-release is missing")
	cases := map[string]string{
		`nginx.version == "1.20.0"`:                        model.UnknownNginx,
		`"x" in nginx.modules`:                             model.UnknownNginx,
		`nginx_has("resolver")`:                            model.UnknownNginx,
		`nginx.directives.exists(d, d.name == "resolver")`: model.UnknownNginx,
		`sshd["permitrootlogin"] == "no"`:                  model.UnknownSSHD,
		`"permitrootlogin" in sshd`:                        model.UnknownSSHD,
		`"demo" in pkg`:                                    model.UnknownPkg,
		`pkg["demo"].version == "1.0-1"`:                   model.UnknownPkg,
		`os.id == "debian"`:                                model.UnknownOS,
	}
	for expr, path := range cases {
		out := evalExpr(t, expr, f)
		if out.value != isUnknown || !sameSet(out.missing, []string{path}) {
			t.Errorf("%s = %s with missing %v, want unknown with [%s]", expr, out.value, out.missing, path)
		}
	}
}

// A fact group that is absent from the facts and not listed as unknown was
// not collected. Reading it is unknown under its canonical path.
func TestNotCollectedGroupsAreUnknown(t *testing.T) {
	empty := &model.Facts{}
	cases := map[string][]string{
		`os.id == "debian"`:                              {model.UnknownOS},
		`"demo" in pkg`:                                  {model.UnknownPkg},
		`listening("tcp", 22)`:                           {model.UnknownListeners},
		`size(listeners) == 0`:                           {model.UnknownListeners},
		`sshd["permitrootlogin"] == "no"`:                {model.UnknownSSHD},
		`nginx_has("resolver")`:                          {model.UnknownNginx},
		`nginx.version == "1"`:                           {model.UnknownNginx},
		`unit["x.service"].enabled`:                      {"unit.x.service.enabled"},
		`unit["x.service"].active`:                       {"unit.x.service.active"},
		`"k" in kv["/etc/x.conf"]`:                       {"kv./etc/x.conf"},
		`file["/etc/x.conf"].exists`:                     {"file./etc/x.conf"},
		`sysctl["kernel.x"] == "1"`:                      {"sysctl.kernel.x"},
		`proc["x"].running`:                              {"proc.x"},
		`"nginx" in product`:                             {"product.nginx"},
		`product["nginx"].version == "1.20.0"`:           {"product.nginx"},
		`unit["x.service"].enabled || proc["x"].running`: {"proc.x", "unit.x.service.enabled"},
	}
	for expr, want := range cases {
		out := evalExpr(t, expr, empty)
		if out.value != isUnknown || !sameSet(out.missing, want) {
			t.Errorf("%s = %s with missing %v, want unknown with %v", expr, out.value, out.missing, want)
		}
	}
	// Collected and empty is known.
	collected := &model.Facts{
		Listeners: []model.Listener{}, SSHD: map[string]string{}, Pkg: map[string]model.PkgFact{},
		Product: map[string]model.ProductFact{}, Nginx: &model.NginxFact{Version: "1.20.0", Modules: []string{}, Directives: []model.NginxDirective{}},
	}
	known := map[string]truth{
		`listening("tcp", 22)`:      isFalse,
		`size(listeners) == 0`:      isTrue,
		`"permitrootlogin" in sshd`: isFalse,
		`"demo" in pkg`:             isFalse,
		`"nginx" in product`:        isFalse,
		`nginx_has("resolver")`:     isFalse,
		`nginx.version == "1.20.0"`: isTrue,
		`size(nginx.modules) == 0`:  isTrue,
		`!listening("udp", 631)`:    isTrue,
	}
	for expr, want := range known {
		if out := evalExpr(t, expr, collected); out.value != want {
			t.Errorf("%s = %s on collected, empty facts, want %s (missing %v)", expr, out.value, want, out.missing)
		}
	}
}

// A unit entry with a nil field and no unknown listing is still unknown for
// that field only.
func TestNilUnitFieldIsUnknown(t *testing.T) {
	f := &model.Facts{Unit: map[string]model.UnitFact{"x.service": {Enabled: model.Bool(true)}}}
	if out := evalExpr(t, `unit["x.service"].enabled`, f); out.value != isTrue {
		t.Errorf("enabled = %s, want true", out.value)
	}
	out := evalExpr(t, `unit["x.service"].active`, f)
	if out.value != isUnknown || !sameSet(out.missing, []string{"unit.x.service.active"}) {
		t.Errorf("active = %s with %v, want unknown with [unit.x.service.active]", out.value, out.missing)
	}
}

// An unknown path that the expression does not read never changes its
// result, even when the expression reads the same map as a whole.
func TestUnrelatedUnknownDoesNotSpread(t *testing.T) {
	f := kleeneFacts()
	f.Product = map[string]model.ProductFact{"nginx": {Version: "1.20.0"}}
	for expr, want := range map[string]truth{
		`"nginx" in product`:                     isTrue,
		`product["nginx"].version == "1.20.0"`:   isTrue,
		`"openssh" in product`:                   isFalse,
		`unit["a.service"].enabled`:              isTrue,
		`sysctl["kernel.demo_hardening"] == "1"`: isTrue,
	} {
		if out := evalExpr(t, expr, f); out.value != want {
			t.Errorf("%s = %s, want %s (missing %v)", expr, out.value, want, out.missing)
		}
	}
}

// A path in facts.unknown that is not canonical makes the whole fact
// unknown. That is the cautious reading of a document this engine did not
// write.
func TestNonCanonicalUnknownPath(t *testing.T) {
	f := newFacts(func(f *model.Facts) {
		f.SSHD = map[string]string{"permitrootlogin": "no"}
		f.Unknown = []model.UnknownFact{{Path: "sshd.permitrootlogin", Reason: "hand-written"}}
	})
	out := evalExpr(t, `sshd["permitrootlogin"] == "no"`, f)
	if out.value != isUnknown {
		t.Errorf("got %s, want unknown", out.value)
	}
}
