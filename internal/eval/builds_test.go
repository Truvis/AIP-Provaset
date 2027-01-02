package eval

import (
	"reflect"
	"testing"

	"provaset/internal/model"
)

// A package of a distribution speaks for its own build. A second program of
// the product is decided by the product rows.
func TestSecondBuildNextToAPackage(t *testing.T) {
	debian := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u7", model.StatusFixed)
	upstream := row("nginx-upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.27", "1.30.1", model.StatusFixed)
	debian.Binaries = []string{"nginx-common"} // as in the detections: only the distribution builds it
	mainline := row("nginx-upstream-mainline", model.EcosystemProduct, "", "", "nginx", "", "1.31.0", "1.31.1", model.StatusFixed)
	rows := []model.Row{debian, upstream, mainline}
	fixed := map[string]model.PkgFact{"nginx": debPkg("1.22.1-9+deb12u7", "nginx"), "nginx-common": debPkg("1.22.1-9+deb12u7", "nginx")}
	nginxOrg := func(version string) map[string]model.PkgFact {
		return map[string]model.PkgFact{"nginx": debPkg(version+"-1~bookworm", "nginx")}
	}
	for _, c := range []struct {
		name    string
		pkgs    map[string]model.PkgFact
		product model.ProductFact
		unknown []string
		verdict model.Verdict
		row     string
	}{
		{"the fixed package alone", fixed, model.ProductFact{Version: "1.22.1"}, nil, model.VerdictNotAffected, "debian-12"},
		{"an affected build next to it", fixed, model.ProductFact{Version: "1.22.1", Others: []string{"1.28.3"}}, nil, model.VerdictExposed, "nginx-upstream"},
		{"an affected build before it in the search order", fixed, model.ProductFact{Version: "1.28.3", Others: []string{"1.22.1"}}, nil, model.VerdictExposed, "nginx-upstream"},
		{"an affected build of the second range", fixed, model.ProductFact{Version: "1.22.1", Others: []string{"1.31.0"}}, nil, model.VerdictExposed, "nginx-upstream-mainline"},
		{"a fixed build next to it", fixed, model.ProductFact{Version: "1.30.9", Others: []string{"1.22.1"}}, nil, model.VerdictNotAffected, "debian-12"},
		{"offline, one program", fixed, model.ProductFact{}, []string{"product.nginx"}, model.VerdictNotAffected, "debian-12"},
		{"offline, two programs", fixed, model.ProductFact{}, []string{"product.nginx", "product.nginx.others"}, model.VerdictVersionUnknown, ""},
		{"live, the second program does not answer", fixed, model.ProductFact{Version: "1.22.1"}, []string{"product.nginx.others"}, model.VerdictVersionUnknown, ""},
		{"a package of nginx.org, a fixed build comes first", nginxOrg("1.28.3"), model.ProductFact{Version: "1.30.9", Others: []string{"1.28.3"}}, nil, model.VerdictExposed, "nginx-upstream"},
		{"a fixed package of nginx.org next to an affected build", nginxOrg("1.30.9"), model.ProductFact{Version: "1.30.9", Others: []string{"1.20.0"}}, nil, model.VerdictExposed, "nginx-upstream"},
		{"a fixed package of nginx.org next to a fixed build", nginxOrg("1.30.9"), model.ProductFact{Version: "1.31.1", Others: []string{"1.30.9"}}, nil, model.VerdictNotAffected, "nginx-upstream"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := target("debian", "12", c.pkgs)
			if c.product.Version != "" {
				f.Product = map[string]model.ProductFact{"nginx": c.product}
			}
			for _, path := range c.unknown {
				f.AddUnknown(path, "not known")
			}
			got := mustEvaluate(t, withRows(rows...), f, Options{})
			if got.Verdict != c.verdict || rowID(got) != c.row {
				t.Errorf("verdict %s by row %q, want %s by row %q; notes %v", got.Verdict, rowID(got), c.verdict, c.row, got.Notes)
			}
		})
	}
}

// The rows of a package that is fixed do not end the question: the scan still
// asks which programs are there.
func TestNeedAsksForTheProductNextToAFixedPackage(t *testing.T) {
	debian := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u7", model.StatusFixed)
	upstream := row("nginx-upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.27", "1.30.1", model.StatusFixed)
	det := withRows(debian, upstream)
	det.Requires = []model.FactRequest{{Fact: model.FactProduct, Name: model.ProductNginx}}
	f := target("debian", "12", map[string]model.PkgFact{"nginx": debPkg("1.22.1-9+deb12u7", "nginx")})
	if got := requestIDsOf(Need(det, f, Options{})); !reflect.DeepEqual(got, []string{"instances:nginx", "product:nginx"}) {
		t.Errorf("Need = %v, want what runs and the product", got)
	}
	f.Product = map[string]model.ProductFact{"nginx": {Version: "1.22.1"}}
	if got := requestIDsOf(Need(det, f, Options{})); !reflect.DeepEqual(got, []string{"instances:nginx"}) {
		t.Errorf("Need = %v after the product is known, want only what runs", got)
	}
}

// A module build is the distribution's own, whatever its package is called.
func TestModuleBuildIsNotJudgedByTheProductRow(t *testing.T) {
	rhel := row("rhel-9", model.EcosystemRPM, "rhel", "9", "nginx", model.PackageSource, "", "2:1.20.1-28.el9_8.2", model.StatusFixed)
	rhel.Binaries = []string{"nginx-core"}
	upstream := row("nginx-upstream", model.EcosystemProduct, "", "", "nginx", "", "0.6.27", "1.30.1", model.StatusFixed)
	const module = "2:1.24.0-7.module+el9.8.0+24281+4b7f9f0c.5"
	f := target("rhel", "9.8", map[string]model.PkgFact{"nginx": rpmPkg(module, "nginx", ""), "nginx-core": rpmPkg(module, "nginx", "")})
	f.Product = map[string]model.ProductFact{"nginx": {Version: "1.24.0"}}
	if got := mustEvaluate(t, withRows(rhel, upstream), f, Options{}); got.Verdict != model.VerdictVersionUnknown {
		t.Errorf("verdict %s by row %q, want version_unknown", got.Verdict, rowID(got))
	}
	// A newer program next to it says nothing about the package.
	f.Product["nginx"] = model.ProductFact{Version: "1.30.2"}
	if got := mustEvaluate(t, withRows(rhel, upstream), f, Options{}); got.Verdict != model.VerdictVersionUnknown {
		t.Errorf("another program with the fix: verdict %s, want version_unknown", got.Verdict)
	}
	f.Product["nginx"] = model.ProductFact{Version: "1.24.0", Others: []string{"1.28.3"}}
	if got := mustEvaluate(t, withRows(rhel, upstream), f, Options{}); got.Verdict != model.VerdictExposed {
		t.Errorf("an affected program next to it: verdict %s, want exposed", got.Verdict)
	}
}

// A build that somebody packed again with a raised epoch sorts above every
// fix. That is no fix.
// Two branches of a project are two rows. A package that nobody can place is in
// the range of one and not in that of the other: the second one says nothing
// about it.
func TestUnplacedPackageBetweenTwoRanges(t *testing.T) {
	product := func(id, introduced, fixed string) model.Row {
		return row(id, model.EcosystemProduct, "", "", "nginx", "", introduced, fixed, model.StatusFixed)
	}
	rows := []model.Row{
		row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u8", model.StatusFixed),
		product("nginx-upstream", "0.1.17", "1.30.2"), product("nginx-upstream-mainline", "1.31.0", "1.31.1"),
	}
	for version, want := range map[string]model.Verdict{
		"1:1.22.1-9+deb12u6": model.VerdictVersionUnknown, // affected, and somebody raised the epoch
		"1.22.1-9+deb12u6":   model.VerdictExposed,
		"1.22.1-9+deb12u8":   model.VerdictNotAffected,
	} {
		for _, known := range []bool{true, false} {
			f := target("debian", "12", map[string]model.PkgFact{"nginx-common": debPkg(version, "nginx")})
			f.Product = map[string]model.ProductFact{}
			if known {
				f.Product["nginx"] = model.ProductFact{Version: "1.22.1"}
			}
			if got := mustEvaluate(t, withRows(rows...), f, Options{}); got.Verdict != want {
				t.Errorf("%s, version of the program known %t: %s, want %s; notes %v", version, known, got.Verdict, want, got.Notes)
			}
		}
	}
}

func TestRaisedEpoch(t *testing.T) {
	first := row("debian-12", model.EcosystemDeb, "debian", "12", "nginx", model.PackageSource, "", "1.22.1-9+deb12u7", model.StatusFixed)
	second := row("debian-12-other-build", model.EcosystemDeb, "debian", "12", "nginx-common", model.PackageBinary, "1.22.1-9+deb12v", "1.30.1", model.StatusFixed)
	for _, c := range []struct {
		version string
		verdict model.Verdict
	}{
		{"1.22.1-9+deb12u6", model.VerdictExposed},
		{"1.22.1-9+deb12u7", model.VerdictNotAffected},
		{"0:1.22.1-9+deb12u7", model.VerdictNotAffected},
		{"1:1.22.1-9+deb12u6", model.VerdictVersionUnknown},
		{"1:1.22.1-9+deb12u7", model.VerdictVersionUnknown}, // somebody else built it
		{"1:1.30.1-1", model.VerdictVersionUnknown},
	} {
		f := target("debian", "12", map[string]model.PkgFact{"nginx-common": debPkg(c.version, "nginx")})
		got := mustEvaluate(t, withRows(first, second, row("debian-11", model.EcosystemDeb, "debian", "11", "nginx", model.PackageSource, "", "1.18.0-6.1", model.StatusFixed)), f, Options{})
		if got.Verdict != c.verdict {
			t.Errorf("%s: verdict %s, want %s; notes %v", c.version, got.Verdict, c.verdict, got.Notes)
		}
		if got.Verdict == model.VerdictVersionUnknown && !hasNote(got, "has another epoch than 1.22.1-9+deb12u7") {
			t.Errorf("%s: notes %v, want the epoch", c.version, got.Notes)
		}
	}
	// The same epoch in the row: nothing to doubt.
	epoch := row("debian-12", model.EcosystemDeb, "debian", "12", "openssh", model.PackageSource, "", "1:9.2p1-2+deb12u3", model.StatusFixed)
	f := target("debian", "12", map[string]model.PkgFact{"openssh-server": debPkg("1:9.2p1-2+deb12u5", "openssh")})
	if got := mustEvaluate(t, withRows(epoch), f, Options{}); got.Verdict != model.VerdictNotAffected {
		t.Errorf("verdict %s, want not_affected", got.Verdict)
	}
}
