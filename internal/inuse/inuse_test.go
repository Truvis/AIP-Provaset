package inuse

import (
	"slices"
	"testing"
	"time"

	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

func pkg(source, manager string) model.PkgFact {
	return model.PkgFact{Version: "1", Source: source, Manager: manager}
}

func machineWith(running *model.RunningFact) *model.Facts {
	return &model.Facts{OS: &model.OSFact{ID: "debian", VersionID: "13"}, Running: running, Pkg: map[string]model.PkgFact{
		"libssl3t64": pkg("openssl", "dpkg"), "openssl": pkg("openssl", "dpkg"), "nginx": pkg("nginx", "dpkg"), "sudo": pkg("sudo", "dpkg"), "curl": pkg("curl", "dpkg"), "libcurl4": pkg("curl", "dpkg"), "libnghttp2": pkg("nghttp2", "dpkg"),
		"python3-urllib3": pkg("python-urllib3", "dpkg"), "grub-pc-bin": pkg("grub2", "dpkg"), "firmware-iwlwifi": pkg("firmware-nonfree", "dpkg"), "ca-certificates": pkg("ca-certificates", "dpkg"), "wordpress": pkg("wordpress", "dpkg"),
		"libkrb5-3": pkg("krb5", "dpkg"), "libpam0g": pkg("pam", "dpkg"), "openssh-server": pkg("openssh", "dpkg"), "adduser": pkg("adduser", "dpkg"), "perl": pkg("perl", "dpkg"), "logrotate": pkg("logrotate", "dpkg"), "libpopt0": pkg("popt", "dpkg"),
		"vim": pkg("vim", "dpkg"), "libapt": pkg("apt", "dpkg"), "libmagick": pkg("imagemagick", "dpkg"), "only-doc": pkg("only-doc", "dpkg"), "libvirtual": pkg("virtual", "dpkg"), "libgpm2": pkg("gpm", "dpkg"),
		"linux-image-6.12.90+deb13.1-amd64": {Version: "6.12.90-2", Source: "linux-signed-amd64", SourceVersion: "6.12.90+2", Manager: "dpkg"},
	}, Depends: map[string][]string{
		"openssh-server": {"libkrb5-3", "adduser", "virtual-name"}, "adduser": {"perl"}, "virtual-name": {"libvirtual"}, "sudo": {"libpam0g"}, "logrotate": {"libpopt0"}, "libcurl4": {"libnghttp2"}, "vim": {"libgpm2"},
	}}
}

func running() *model.RunningFact {
	return &model.RunningFact{Complete: true, Programs: []model.RunningProgram{{Name: "nginx", Package: "nginx", Processes: 2}, {Name: "own-server", Processes: 1}}, Packages: []model.PackageUse{
		{Package: "libssl3t64", How: model.HowRuns, Programs: []string{"nginx"}, Reach: model.ReachAll}, {Package: "nginx", How: model.HowRuns, Programs: []string{"nginx"}, Reach: model.ReachAll},
		{Package: "sudo", How: model.HowAnyAccount, Programs: []string{"sudo"}}, {Package: "openssh-server", How: model.HowRuns, Programs: []string{"sshd"}, Reach: model.ReachAll}, {Package: "logrotate", How: model.HowScheduled, Programs: []string{"logrotate"}, Reach: model.ReachNone},
	}, Looks: map[string]model.PackageLook{
		"curl": {Read: true, Programs: true}, "libcurl4": {Read: true, Libraries: true}, "libnghttp2": {Read: true, Libraries: true}, "python3-urllib3": {Read: true, Code: true}, "wordpress": {Read: true, Code: true, Web: true, Data: true}, "grub-pc-bin": {Read: true, Programs: true},
		"firmware-iwlwifi": {Read: true, Data: true}, "ca-certificates": {Read: true, Programs: true, Data: true}, "libkrb5-3": {Read: true, Libraries: true}, "libpam0g": {Read: true, Libraries: true}, "libvirtual": {Read: true, Libraries: true}, "perl": {Read: true, Programs: true},
		"libpopt0": {Read: true, Libraries: true}, "vim": {Read: true, Programs: true}, "only-doc": {Read: true}, "libmagick": {Read: true, Libraries: true, Modules: true}, "libgpm2": {Read: true, Libraries: true},
	}}
}

func finding(id, source, binary string) model.Finding {
	return model.Finding{ID: id, Verdict: model.VerdictExposed, Priority: model.LevelHigh, Affected: []model.AffectedPackage{{Source: source, Package: binary, Ecosystem: model.EcosystemDeb, InstalledVersion: "1", FixedVersion: "2"}}}
}

// "It did not run" needs a proof. Each line takes one part of the proof away, or puts a use in
// its place.
func TestPackages(t *testing.T) {
	change := func(f func(*model.RunningFact)) *model.RunningFact {
		r := running()
		f(r)
		return r
	}
	look := func(name string, f func(*model.PackageLook)) *model.RunningFact {
		return change(func(r *model.RunningFact) { x := r.Looks[name]; f(&x); r.Looks[name] = x })
	}
	week := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	use := func(state model.UseState, how model.UseHow, part string) model.Use {
		return model.Use{State: state, How: how, Part: part}
	}
	unknown := func(how model.UseHow, part string) model.Use { return use(model.UseNotKnown, how, part) }
	resting := use(model.UseOnDisk, model.HowNotRunning, "")
	for _, c := range []struct {
		what, source string
		r            *model.RunningFact
		live         bool
		want         model.Use
	}{
		{"another package of the same source runs", "openssl", running(), true, use(model.UseNow, model.HowRuns, "nginx")},
		{"cron starts it", "logrotate", running(), true, use(model.UseNow, model.HowScheduled, "logrotate")},
		{"every account can start it", "sudo", running(), true, use(model.UseCanStart, model.HowAnyAccount, "sudo")},
		{"nothing uses it, and nothing can", "curl", running(), true, resting},
		{"the same for a library alone", "nghttp2", running(), true, resting},

		{"not every process could be seen", "curl", change(func(r *model.RunningFact) { r.Complete = false }), true, unknown(model.HowNotTold, "")},
		{"what was seen counts then too", "nginx", change(func(r *model.RunningFact) { r.Complete = false }), true, use(model.UseNow, model.HowRuns, "nginx")},
		{"nobody looked", "curl", nil, true, unknown(model.HowNotTold, "")},
		{"a file system", "nginx", nil, false, unknown(model.HowOffline, "")},
		{"a job list that could not be read", "curl", change(func(r *model.RunningFact) { r.JobsHidden = true }), true, unknown(model.HowNotTold, "")},
		{"nobody could read which files it has", "curl", change(func(r *model.RunningFact) { r.Looks["libcurl4"] = model.PackageLook{} }), true, unknown(model.HowNoList, "")},
		{"nobody could read whether it has rights of its own", "curl", look("curl", func(l *model.PackageLook) { l.RightsHidden = true }), true, unknown(model.HowNotTold, "")},
		{"a script that starts on its own names it", "curl", look("curl", func(l *model.PackageLook) { l.NamedBy = "backup.sh" }), true, unknown(model.HowNamed, "backup.sh")},
		{"somebody used it last week", "curl", look("curl", func(l *model.PackageLook) { l.Told, l.LastFile, l.LastUsed = true, "curl", week }), true, unknown(model.HowRecent, "curl")},
		{"a program runs of which nobody knows what it starts", "curl", change(func(r *model.RunningFact) { r.OthersRun = "gitea" }), true, unknown(model.HowUnknownRun, "gitea")},
		{"the same, and nobody has touched the files for weeks", "nghttp2", change(func(r *model.RunningFact) {
			r.OthersRun = "gitea"
			r.Looks["libnghttp2"] = model.PackageLook{Read: true, Libraries: true, Told: true}
		}), true, resting},
		{"a program that something names needs it", "nghttp2", change(func(r *model.RunningFact) { r.NamedPackages = map[string]string{"libcurl4": "curl"} }), true, unknown(model.HowNeeded, "curl")},

		{"code of a script language", "python-urllib3", running(), true, unknown(model.HowRead, "")},
		{"the same, and nobody has read it for weeks", "python-urllib3", look("python3-urllib3", func(l *model.PackageLook) { l.Told = true }), true, resting},
		{"a library that loads modules by their names", "imagemagick", running(), true, unknown(model.HowRead, "")},
		{"pages, and no web server", "wordpress", look("wordpress", func(l *model.PackageLook) { l.Told = true }), true, resting},
		{"pages and a web server: whoever asks for one starts it", "wordpress", change(func(r *model.RunningFact) {
			r.Web = "apache2"
			r.Looks["wordpress"] = model.PackageLook{Read: true, Code: true, Web: true, Served: true, Told: true}
		}), true, unknown(model.HowRead, "apache2")},
		{"the same, and nobody can say when they were read", "wordpress", change(func(r *model.RunningFact) { r.Web = "apache2" }), true, unknown(model.HowRead, "apache2")},
		{"pages that no configuration leads to, and nobody has read them for weeks", "wordpress", change(func(r *model.RunningFact) {
			r.Web = "apache2"
			r.Looks["wordpress"] = model.PackageLook{Read: true, Code: true, Web: true, Told: true}
		}), true, resting},

		{"a library that a server loads when somebody logs in", "krb5", look("libkrb5-3", func(l *model.PackageLook) { l.Told = true }), true, unknown(model.HowNeeded, "sshd")},
		{"the same under a name that another package stands for", "virtual", running(), true, unknown(model.HowNeeded, "sshd")},
		{"what the installation alone needs", "perl", running(), true, resting},
		{"a library of a program that every account can start", "pam", running(), true, use(model.UseCanStart, model.HowAnyAccount, "sudo")},
		{"a library of a job", "popt", running(), true, unknown(model.HowNeeded, "logrotate")},
		{"a library of a job, and nobody has read it for weeks", "popt", look("libpopt0", func(l *model.PackageLook) { l.Told = true }), true, resting},
		{"a library of a program that does not run", "gpm", running(), true, resting},

		{"what starts the machine", "grub2", running(), true, unknown(model.HowAtStart, "")},
		{"firmware", "firmware-nonfree", running(), true, unknown(model.HowAtStart, "")},
		{"data that others read", "ca-certificates", running(), true, unknown(model.HowRead, "")},
		{"a package with a manual alone", "only-doc", running(), true, unknown(model.HowRead, "")},
	} {
		facts := machineWith(c.r)
		binary := ""
		for name, p := range facts.Pkg {
			if p.Source == c.source {
				binary = name
			}
		}
		f := finding("CVE-2099-0001", c.source, binary)
		if got := New(facts, c.live, nil, nil, nil).Of(&f); got == nil || *got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}

// A package that nobody knows is never put behind one that is known to rest: the answer of a
// source is that of its most urgent package.
func TestUnknownCountsBeforeCanStart(t *testing.T) {
	r := running()
	r.Packages = append(r.Packages, model.PackageUse{Package: "curl", How: model.HowAnyAccount, Programs: []string{"curl"}})
	r.Looks["libcurl4"] = model.PackageLook{Read: true, Libraries: true, Modules: true}
	f := finding("CVE-2099-0001", "curl", "curl")
	if got := New(machineWith(r), true, nil, nil, nil).Of(&f); got.State != model.UseNotKnown {
		t.Errorf("%+v", got)
	}
	r.Looks["libcurl4"] = model.PackageLook{Read: true, Libraries: true}
	if got := New(machineWith(r), true, nil, nil, nil).Of(&f); got.State != model.UseCanStart || got.Part != "curl" {
		t.Errorf("%+v", got)
	}
}

func TestOtherKinds(t *testing.T) {
	yes, no := true, false
	facts := machineWith(running())
	facts.Parts = []model.Part{{Name: "log4j", Place: "/opt/a.jar", Open: &yes}, {Name: "log4j", Place: "/opt/b.jar", Open: &no}, {Name: "log4j", Place: "/opt/c.jar"}, {Name: "confluence", Place: "/opt/confluence", Open: &no}}
	facts.Product = map[string]model.ProductFact{"nginx": {Version: "1"}, "tomcat": {Version: "9"}}
	j := New(facts, true, nil, nil, nil)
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
	// Something that starts on its own names a file below the directory, or nobody could read the jobs.
	for what, change := range map[string]func(*model.RunningFact){
		"a job names its program": func(r *model.RunningFact) { r.Started = []string{"/opt/b.jar.old", "/opt/confluence/bin/start.sh"} }, "the jobs could not be read": func(r *model.RunningFact) { r.JobsHidden = true },
		"not every process could be seen": func(r *model.RunningFact) { r.Complete = false },
	} {
		r := running()
		facts.Parts[0].Open = &no
		f := model.Finding{ID: "x", Verdict: model.VerdictExposed, Affected: []model.AffectedPackage{{Source: "confluence", Package: "confluence", Place: "/opt/confluence", Ecosystem: model.EcosystemProgram}}}
		facts.Running = r
		if got := New(facts, true, nil, nil, nil).Of(&f); got.State != model.UseOnDisk {
			t.Errorf("a program that does not run: %+v", got)
		}
		change(r)
		if got := New(facts, true, nil, nil, nil).Of(&f); got.State != model.UseNotKnown {
			t.Errorf("%s: %+v", what, got)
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
	New(machineWith(running()), true, nil, nil, nil).Mark(list)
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
		if got := New(facts, live, nil, &kernelparts.Machine{}, nil).Of(&f); got == nil || got.State != model.UseNotKnown {
			t.Errorf("live %v: %+v", live, got)
		}
	}
}

// A flaw whose files are in no kernel is not "No part of a kernel" on a machine that has the
// program which is built from them: perf and bpftool come from the source of the kernel.
func TestToolsFromTheSourceOfTheKernel(t *testing.T) {
	const image = "linux-image-6.12.90+deb13.1-amd64"
	raw := []byte(`{"kind":"kernel","schema_version":"1.0","feed":"kernel-cna","feed_time":"2026-12-24T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use","trees":[{"name":"6.12","version":"6.12.90","checked":[{"distro":"debian","release":"13","build":"6.12.90-2","parts":9,"named":9,"denied":0}]}],"rules":1}
{}
{"ids":["2099-0001"],"rules":[0]}
{"ids":["2099-0008"],"rules":[]}
`)
	parts, err := kernelparts.Parse(model.Bundle{Kind: model.BundleKernel, Path: "kernel.jsonl.gz", Feed: "kernel-cna", FeedTime: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), URL: "https://www.cve.org/CVERecord?id={id}", Licence: "CVE Terms of Use", Records: 3}, raw)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(id string, change func(*model.Facts)) model.Use {
		facts := machineWith(running())
		facts.Kernel = &model.KernelFact{Release: "6.12.90+deb13.1-amd64", Package: image, PackageVersion: "6.12.90-2"}
		facts.Pkg["linux-libc-dev"], facts.Pkg["linux-headers-6.12.90+deb13.1-amd64"] = pkg("linux", "dpkg"), pkg("linux", "dpkg")
		change(facts)
		f := finding(id, "linux", image)
		return *New(facts, true, parts, &kernelparts.Machine{}, nil).Of(&f)
	}
	for what, c := range map[string]struct {
		rules Rules
		want  model.UseHow
	}{
		"the content does not know the builds": {func(_, _, _ string) (bool, bool) { return false, false }, model.HowNoKernel},
		"this build has the rules of the tree": {func(source, version, tree string) (bool, bool) {
			return source == "linux" && version == "6.12.90-2" && tree == "6.12.90", true
		}, model.HowNoKernel},
		"nobody has compared the rules of this": {func(_, _, _ string) (bool, bool) { return false, true }, model.HowNewBuild},
	} {
		facts := machineWith(running())
		facts.Kernel = &model.KernelFact{Release: "6.12.90+deb13.1-amd64", Package: image, PackageVersion: "6.12.90-2"}
		facts.Pkg[image] = model.PkgFact{Version: "6.12.90-2", Source: "linux-signed-amd64", SourceVersion: "6.12.90+2", Manager: model.ManagerDpkg}
		f := finding("CVE-2099-0008", "linux", image)
		if got := New(facts, true, parts, &kernelparts.Machine{}, c.rules).Of(&f); got.How != c.want {
			t.Errorf("%s: %+v", what, got)
		}
	}
	perf := func(f *model.Facts) { f.Pkg["linux-perf"] = pkg("linux", "dpkg") }
	for _, c := range []struct {
		what, id string
		change   func(*model.Facts)
		want     model.Use
	}{
		{"no such program", "CVE-2099-0008", func(*model.Facts) {}, model.Use{State: model.UseNotBuilt, How: model.HowNoKernel}},
		{"perf, and nobody looked at its files", "CVE-2099-0008", perf, model.Use{State: model.UseNotKnown, How: model.HowNoList}},
		{"perf on the disk", "CVE-2099-0008", func(f *model.Facts) {
			perf(f)
			f.Running.Looks["linux-perf"] = model.PackageLook{Read: true, Programs: true}
		}, model.Use{State: model.UseOnDisk, How: model.HowNotRunning}},
		{"perf runs", "CVE-2099-0008", func(f *model.Facts) {
			perf(f)
			f.Running.Packages = append(f.Running.Packages, model.PackageUse{Package: "linux-perf", How: model.HowRuns, Programs: []string{"perf"}})
		}, model.Use{State: model.UseNow, How: model.HowRuns, Part: "perf"}},
		{"a flaw of the kernel itself", "CVE-2099-0001", perf, model.Use{State: model.UseNow, How: model.HowBuiltIn}},
	} {
		if got := ask(c.id, c.change); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
}

func TestUsersAndInventory(t *testing.T) {
	facts := machineWith(running())
	facts.Pkg["own"] = model.PkgFact{Version: "3", Manager: "rpm", Vendor: model.NoVendor}
	facts.Pkg["docker-ce"] = model.PkgFact{Version: "5:29", Manager: "dpkg", Vendor: "Docker"}
	j := New(facts, true, nil, nil, nil)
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
