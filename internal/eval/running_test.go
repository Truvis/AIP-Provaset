package eval

import (
	"slices"
	"testing"

	"provaset/internal/model"
)

// A package with the fix says nothing about a process from before the update or
// about another build. Counterexamples B13 of the nginx dossiers and M20 of
// CVE-2026-123158.
func TestFixedPackageAndWhatRuns(t *testing.T) {
	fixed := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u7", model.StatusFixed)
	ranged := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "1.23.0-1", "1.24.0-1", model.StatusFixed)
	never := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "", model.StatusNotAffected)
	yes, no := model.Bool(true), model.Bool(false)
	one := func(change func(i *model.Instance)) []model.Instance {
		i := model.Instance{Start: model.StartSystemd, Name: "nginx.service", Enabled: yes, Running: yes, Exe: "/usr/sbin/nginx", Replaced: no}
		change(&i)
		return []model.Instance{i}
	}
	for _, c := range []struct {
		name string
		row  model.Row
		list []model.Instance
		want model.Verdict
		note string
	}{
		{"the program of the package runs", fixed, one(func(i *model.Instance) {}), model.VerdictNotAffected, ""},
		{"a process from before the update", fixed, one(func(i *model.Instance) { i.Replaced = yes }), model.VerdictVersionUnknown, "nginx (nginx.service) still runs from a program file of before the update"},
		{"it does not run", fixed, one(func(i *model.Instance) { i.Running, i.Replaced = no, yes }), model.VerdictNotAffected, ""},
		{"whether it was replaced is not known", fixed, one(func(i *model.Instance) { i.Replaced = nil }), model.VerdictNotAffected, ""},
		{"another build runs", fixed, one(func(i *model.Instance) { i.Exe, i.Enabled = "/usr/local/nginx/sbin/nginx", nil }), model.VerdictVersionUnknown, "another build of nginx (nginx.service) is in use, /usr/local/nginx/sbin/nginx"},
		{"another build starts at boot", fixed, one(func(i *model.Instance) { i.Exe, i.Running = "/opt/web/nginx", nil }), model.VerdictVersionUnknown, "/opt/web/nginx"},
		{"another build that nothing starts", fixed, one(func(i *model.Instance) { i.Exe, i.Running, i.Enabled = "/opt/web/nginx", no, no }), model.VerdictNotAffected, ""},
		{"a flaw that began later", ranged, one(func(i *model.Instance) { i.Replaced = yes }), model.VerdictNotAffected, ""},
		{"a flaw that the package never had", never, one(func(i *model.Instance) { i.Replaced = yes }), model.VerdictNotAffected, ""},
		{"nothing is known about instances", fixed, nil, model.VerdictNotAffected, ""},
	} {
		det := withRows(c.row)
		det.Requires = []model.FactRequest{{Fact: model.FactInstances, Name: "nginx", Keys: model.Keys("rewrite")}}
		det.Exposure = condition(`any_instance("nginx", i, size(i.settings["rewrite"]) > 0)`)
		facts := target("debian", "12", map[string]model.PkgFact{"nginx": debPkg("1.22.1-9+deb12u7", "nginx")})
		if c.list != nil {
			facts.Instances = map[string][]model.Instance{"nginx": c.list}
		}
		got := mustEvaluate(t, det, facts, Options{})
		if got.Verdict != c.want || c.note != "" && !hasNote(got, c.note) {
			t.Errorf("%s: %s, notes %q", c.name, got.Verdict, got.Notes)
		}
		if !Decides(det, facts, Options{})["nginx"] {
			t.Errorf("%s: the rows of a feed would decide", c.name)
		}
		// A scan asks what runs before it says that nothing is wrong, and for no
		// setting.
		if got := requestIDsOf(Need(det, facts, Options{})); c.want == model.VerdictNotAffected && !slices.Equal(got, []string{"instances:nginx"}) {
			t.Errorf("%s: needs %v", c.name, got)
		}
	}
	// What a detection asks for itself is not asked for twice.
	twice := newDetection(func(d *model.Detection) {
		d.Requires = []model.FactRequest{{Fact: model.FactInstances, Name: "nginx", Keys: model.Keys("rewrite")}, {Fact: model.FactNginx}}
	})
	if got := Asks(twice); len(got) != 2 {
		t.Errorf("asks for %v", requestIDsOf(got))
	}
	// A detection that reads the settings or the version of a server is about it too.
	for name, r := range map[string]model.FactRequest{"nginx": {Fact: model.FactNginx}, "sshd": {Fact: model.FactProduct, Name: model.ProductOpenSSH}, "httpd": {Fact: model.FactHTTPD, Keys: model.Keys("listen")}} {
		det := newDetection(func(d *model.Detection) {
			d.Requires = []model.FactRequest{r, {Fact: model.FactUnit, Name: "x.service"}}
		})
		if got := requestIDsOf(Asks(det)); !slices.Equal(got, []string{r.ID(), "unit:x.service", "instances:" + name}) {
			t.Errorf("%s: asks for %v", name, got)
		}
	}
	for file, want := range map[string]bool{"/usr/sbin/nginx": true, "/usr/lib/postfix/sbin/master": true, "/usr/lib64/x": true, "/usr/libexec/telnetd": true, "/lib/x/y": true, "/usr/share/webmin/miniserv.pl": true,
		"/usr/local/sbin/nginx": false, "/usr/local/lib/x": false, "/opt/x": false, "/srv/usr/bin/x": false, "/home/lib/x": false} {
		if packaged(file) != want {
			t.Errorf("packaged(%s) = %v", file, !want)
		}
	}
}
