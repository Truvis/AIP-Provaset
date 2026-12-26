package inuse

import (
	"slices"
	"testing"

	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

func pkg(source, manager string) model.PkgFact {
	return model.PkgFact{Version: "1", Source: source, Manager: manager}
}

func machineWith(running *model.RunningFact) *model.Facts {
	return &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Running: running, Pkg: map[string]model.PkgFact{
		"libssl3t64": pkg("openssl", "dpkg"), "openssl": pkg("openssl", "dpkg"), "nginx": pkg("nginx", "dpkg"), "sudo": pkg("sudo", "dpkg"), "curl": pkg("curl", "dpkg"),
		"python3-urllib3": pkg("python-urllib3", "dpkg"), "grub-pc-bin": pkg("grub2", "dpkg"), "firmware-iwlwifi": pkg("firmware-nonfree", "dpkg"), "ca-certificates": pkg("ca-certificates", "dpkg"),
		"linux-image-6.12.90+deb13.1-amd64": {Version: "6.12.90-2", Source: "linux-signed-amd64", SourceVersion: "6.12.90+2", Manager: "dpkg"},
	}}
}

func running() *model.RunningFact {
	return &model.RunningFact{Complete: true, Programs: []model.RunningProgram{{Name: "nginx", Package: "nginx", Processes: 2}, {Name: "own-server", Processes: 1}}, Packages: []model.PackageUse{
		{Package: "libssl3t64", How: model.HowRuns, Programs: []string{"nginx"}, Reach: model.ReachAll}, {Package: "nginx", How: model.HowRuns, Programs: []string{"nginx"}, Reach: model.ReachAll},
		{Package: "sudo", How: model.HowAnyAccount, Programs: []string{"sudo"}},
	}}
}

func finding(id, source, binary string) model.Finding {
	return model.Finding{ID: id, Verdict: model.VerdictExposed, Priority: model.LevelHigh, Affected: []model.AffectedPackage{{Source: source, Package: binary, Ecosystem: model.EcosystemDeb, InstalledVersion: "1", FixedVersion: "2"}}}
}

func TestPackages(t *testing.T) {
	blind, python := running(), running()
	blind.Complete = false
	python.Interpreters = []string{"python"}
	for _, c := range []struct {
		what, source, binary string
		r                    *model.RunningFact
		live                 bool
		want                 model.Use
	}{
		{"another package of the same source runs", "openssl", "openssl", running(), true, model.Use{State: model.UseNow, How: model.HowRuns, Part: "nginx"}},
		{"every account can start it", "sudo", "sudo", running(), true, model.Use{State: model.UseNow, How: model.HowAnyAccount, Part: "sudo"}},
		{"nothing uses it", "curl", "curl", running(), true, model.Use{State: model.UseOnDisk, How: model.HowNotRunning}},
		{"nothing was seen, and not everything could be looked at", "curl", "curl", blind, true, model.Use{State: model.UseNotKnown, How: model.HowNotTold}},
		{"what was seen counts then too", "nginx", "nginx", blind, true, model.Use{State: model.UseNow, How: model.HowRuns, Part: "nginx"}},
		{"nobody looked", "curl", "curl", nil, true, model.Use{State: model.UseNotKnown, How: model.HowNotTold}},
		{"a file system", "nginx", "nginx", nil, false, model.Use{State: model.UseNotKnown, How: model.HowOffline}},
		{"a module of a language that runs", "python-urllib3", "python3-urllib3", python, true, model.Use{State: model.UseNotKnown, How: model.HowRead}},
		{"a module of a language that does not run", "python-urllib3", "python3-urllib3", running(), true, model.Use{State: model.UseOnDisk, How: model.HowNotRunning}},
		{"what starts the machine", "grub2", "grub-pc-bin", running(), true, model.Use{State: model.UseNotKnown, How: model.HowAtStart}},
		{"firmware", "firmware-nonfree", "firmware-iwlwifi", running(), true, model.Use{State: model.UseNotKnown, How: model.HowAtStart}},
		{"data that others read", "ca-certificates", "ca-certificates", running(), true, model.Use{State: model.UseNotKnown, How: model.HowRead}},
	} {
		f := finding("CVE-2099-0001", c.source, c.binary)
		if got := New(machineWith(c.r), c.live, nil, nil).Of(&f); got == nil || *got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}

func TestOtherKinds(t *testing.T) {
	yes, no := true, false
	facts := machineWith(running())
	facts.Parts = []model.Part{{Name: "log4j", Place: "/opt/a.jar", Open: &yes}, {Name: "log4j", Place: "/opt/b.jar", Open: &no}, {Name: "log4j", Place: "/opt/c.jar"}}
	facts.Product = map[string]model.ProductFact{"nginx": {Version: "1"}, "tomcat": {Version: "9"}}
	j := New(facts, true, nil, nil)
	part := func(place string) model.Finding {
		return model.Finding{ID: "x", Verdict: model.VerdictExposed, Affected: []model.AffectedPackage{{Source: "log4j", Package: "log4j", Place: place, Ecosystem: model.EcosystemLib}}}
	}
	product := func(name string) model.Finding {
		return model.Finding{ID: "x", Verdict: model.VerdictExposed, Package: name}
	}
	list := []model.Finding{part("/opt/a.jar"), part("/opt/b.jar"), part("/opt/c.jar"), product("nginx"), product("tomcat"), {ID: "CVE-2099-0002", Verdict: model.VerdictExposed, Basis: model.BasisConditionMet}, {ID: "x", Verdict: model.VerdictNotAffected, Package: "nginx"}}
	j.Mark(list)
	want := []model.UseState{model.UseNow, model.UseOnDisk, model.UseNotKnown, model.UseNow, model.UseOnDisk, "", ""}
	for i, f := range list {
		got := model.UseState("")
		if f.InUse != nil {
			got = f.InUse.State
		}
		if got != want[i] {
			t.Errorf("number %d: %q, want %q", i, got, want[i])
		}
	}
	systems := []model.Finding{{ID: "x", Affected: []model.AffectedPackage{{Source: "fortios", Ecosystem: model.EcosystemDevice}}}, {ID: "y", Affected: []model.AffectedPackage{{Source: "chrome", Ecosystem: model.EcosystemProgram}}}}
	MarkSystems(systems)
	if systems[0].InUse == nil || systems[0].InUse.State != model.UseNow || systems[1].InUse != nil {
		t.Errorf("a device and a program: %+v, %+v", systems[0].InUse, systems[1].InUse)
	}
}

// A flaw in two packages is as urgent as the one in use, and marking changes nothing else.
func TestMostUrgentPackageCounts(t *testing.T) {
	f := finding("CVE-2099-0003", "curl", "curl")
	f.Affected = append(f.Affected, model.AffectedPackage{Source: "nginx", Package: "nginx", Ecosystem: model.EcosystemDeb, InstalledVersion: "1"})
	before := f
	list := []model.Finding{f}
	New(machineWith(running()), true, nil, nil).Mark(list)
	if list[0].InUse == nil || list[0].InUse.State != model.UseNow {
		t.Errorf("%+v", list[0].InUse)
	}
	if list[0].Verdict != before.Verdict || list[0].Priority != before.Priority || list[0].FixedVersion != before.FixedVersion || len(list[0].Notes) != 0 {
		t.Errorf("marking changed the finding: %+v", list[0])
	}
}

// Without the parts in the content, or without the lists of the machine, nothing is said
// about a flaw of the kernel.
func TestKernelWithoutData(t *testing.T) {
	const image = "linux-image-6.12.90+deb13.1-amd64"
	facts := machineWith(running())
	facts.Kernel = &model.KernelFact{Release: "6.12.90+deb13.1-amd64", Package: image, PackageVersion: "6.12.90-2"}
	f := finding("CVE-2099-0002", "linux", image)
	for _, live := range []bool{true, false} {
		if got := New(facts, live, nil, &kernelparts.Machine{}).Of(&f); got == nil || got.State != model.UseNotKnown {
			t.Errorf("live %v: %+v", live, got)
		}
	}
}

func TestUsersAndInventory(t *testing.T) {
	facts := machineWith(running())
	facts.Pkg["own"] = model.PkgFact{Version: "3", Manager: "rpm", Vendor: model.NoVendor}
	facts.Pkg["docker-ce"] = model.PkgFact{Version: "5:29", Manager: "dpkg", Vendor: "Docker"}
	j := New(facts, true, nil, nil)
	if programs, reach, _ := j.Users("openssl", "openssl"); !slices.Equal(programs, []string{"nginx"}) || reach != model.ReachAll {
		t.Errorf("%v %s", programs, reach)
	}
	if programs, reach, _ := j.Users("sudo", "sudo"); len(programs) != 0 || reach != "" {
		t.Errorf("a program that somebody can start is no user: %v %s", programs, reach)
	}
	v := Inventory(facts)
	if !v.Complete || len(v.Programs) != 2 || len(v.Packages) != len(facts.Pkg) || !slices.IsSortedFunc(v.Packages, func(a, b model.InventoryPackage) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	}) {
		t.Errorf("%+v", v)
	}
	for _, p := range v.Packages {
		switch p.Name {
		case "docker-ce":
			if p.Maker != "Docker" || p.InUse != "" {
				t.Errorf("%+v", p)
			}
		case "own":
			if p.Maker != "" {
				t.Errorf("nobody signed it: %+v", p)
			}
		case "libssl3t64":
			if p.Source != "openssl" || p.InUse != model.HowRuns {
				t.Errorf("%+v", p)
			}
		}
	}
	if Inventory(&model.Facts{}) != nil {
		t.Error("a target without packages has an inventory")
	}
}
