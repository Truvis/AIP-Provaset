package core

import (
	"reflect"
	"slices"
	"testing"

	"provaset/internal/model"
)

// TestServicesOfFacts: a program belongs to a package only when nothing else is
// possible, and everything else says why it does not.
func TestServicesOfFacts(t *testing.T) {
	yes, no := true, false
	listen := func(process, address string, port int) model.Listener {
		return model.Listener{Proto: "tcp", Address: address, Port: port, Process: process}
	}
	facts := func() *model.Facts {
		return &model.Facts{
			OS: &model.OSFact{ID: "debian", VersionID: "12"},
			Pkg: map[string]model.PkgFact{"openssh-server": {Source: "openssh"}, "openssh-client": {Source: "openssh"}, "nginx-common": {Source: "nginx"}, "php8.2-fpm": {Source: "php8.2"},
				"redis-server": {Source: "redis"}, "valkey-server": {Source: "valkey"}},
			Instances: map[string][]model.Instance{
				"sshd":         {{Start: model.StartSystemd, Name: "ssh.service", Running: &yes, Enabled: &yes, Exe: "/usr/sbin/sshd", Replaced: &yes, Listen: []model.Listener{listen("sshd", "0.0.0.0", 22)}}},
				"nginx":        {{Start: model.StartSystemd, Name: "nginx.service", Running: &yes, Exe: "/usr/sbin/nginx"}, {Start: model.StartProcess, Name: "nginx", Running: &yes, Exe: "/opt/nginx/sbin/nginx"}},
				"php-fpm":      {{Start: model.StartScript, Name: "/etc/rc.local", Running: &yes, Exe: "/usr/sbin/php-fpm8.2"}},
				"redis-server": {{Start: model.StartSystemd, Name: "redis.service", Running: &yes, Exe: "/usr/bin/redis-server"}},
				"squid":        {{Start: model.StartSystemd, Name: "squid.service", Running: &yes, Exe: "/usr/sbin/squid"}},
				"named":        {{Start: model.StartSystemd, Name: "named.service", Running: &yes}},
				"smbd":         {{Start: model.StartSystemd, Name: "smbd.service", Running: &no, Enabled: &no, Exe: "/usr/sbin/smbd"}},
			},
			Unit: map[string]model.UnitFact{"ssh.service": {Active: &yes, Enabled: &yes}, "cups-browsed.service": {Active: &yes}, "off.service": {Active: &no}},
			Proc: map[string]model.ProcFact{"sshd": {Running: true}, "gone": {}},
			Listeners: []model.Listener{listen("sshd", "0.0.0.0", 22), listen("sshd", "::", 22), listen("nginx", "0.0.0.0", 80), listen("postgres", "127.0.0.1", 5432), listen("", "0.0.0.0", 8080),
				{Proto: "udp", Address: "0.0.0.0", Port: 631, Process: "cups-browsed"}},
		}
	}
	got := ServicesOfFacts(facts())
	type line struct {
		name, unit, pkg string
		why             ProgramWhy
	}
	programs := map[line]bool{}
	for _, p := range got.Programs {
		programs[line{p.Name, p.Unit, p.Package, p.Why}] = p.Old
	}
	if want := map[line]bool{
		{"sshd", "ssh.service", "openssh", ""}: true, {"nginx", "nginx.service", "nginx", ""}: false, {"nginx", "", "", WhyOwnBuild}: false, {"php-fpm", "", "php8.2", ""}: false,
		{"redis-server", "redis.service", "", WhySeveral}: false, {"squid", "squid.service", "", WhyNoPackage}: false, {"named", "named.service", "", WhyNoFile}: false,
		{"cups-browsed", "cups-browsed.service", "", WhyNoTable}: false,
	}; !reflect.DeepEqual(programs, want) {
		t.Errorf("programs:\ngot  %v\nwant %v", programs, want)
	}
	ports := map[int]line{}
	for _, p := range got.Ports {
		ports[p.Port] = line{p.Program, "", p.Package, p.Why}
	}
	if want := map[int]line{22: {"sshd", "", "openssh", ""}, 80: {"nginx", "", "", WhyWhichOne}, 5432: {"postgres", "", "", WhyNoTable}, 8080: {"", "", "", WhyNoName}, 631: {"cups-browsed", "", "", WhyNoTable}}; !reflect.DeepEqual(ports, want) {
		t.Errorf("ports:\ngot  %v\nwant %v", ports, want)
	}
	if got.State != PortsRead || got.Gaps || len(got.Ports[0].Addresses) != 2 || got.Ports[0].Local() || !got.Ports[3].Local() {
		t.Errorf("%+v", got)
	}

	// Nobody asked for the ports: those of a program that was looked at are there, and
	// the list is not the whole one.
	f := facts()
	f.Listeners = nil
	if got := ServicesOfFacts(f); got.State != PortsNotAsked || len(got.Ports) != 1 {
		t.Errorf("%+v", got)
	}
	f.Unknown = []model.UnknownFact{{Path: model.UnknownListeners, Reason: "ss: not found"}, {Path: model.UnknownInstancesComplete("sshd"), Reason: "hidden"}}
	if got := ServicesOfFacts(f); got.State != PortsUnread || !got.Gaps {
		t.Errorf("%+v", got)
	}
	// Another sshd may run that this account does not see, so a name alone is not enough.
	f = facts()
	f.Instances["sshd"][0].Listen = nil
	f.Unknown = []model.UnknownFact{{Path: model.UnknownInstancesComplete("sshd"), Reason: "hidden"}}
	if p := ServicesOfFacts(f).Ports[0]; p.Port != 22 || p.Package != "" || p.Why != WhyWhichOne {
		t.Errorf("%+v", p)
	}
	if got := ServicesOfFacts(nil); !got.Measured || got.State != PortsNotAsked {
		t.Errorf("%+v", got)
	}
}

// TestFindingsOfServices: findings come from the packages, and only where one is known.
func TestFindingsOfServices(t *testing.T) {
	yes := true
	s := MachineServices{Measured: true, Ports: []ListeningPort{{Port: 80, Program: "nginx", Package: "nginx"}, {Port: 99, Why: WhyNoName}},
		Programs: []MachineProgram{{Name: "nginx", Running: &yes, Package: "nginx", Names: []string{"nginx", "nginx-common"}}, {Name: "x", Why: WhyNoTable}, {Name: "sshd", Package: "openssh", Names: []string{"openssh"}}}}
	key := func(pkg string) string { return Fix{Kind: FixUpdate, Package: pkg}.Key() }
	got := s.WithFindings([]GroupCell{{Key: key("nginx"), Verdict: ExposedByVersion, N: 3}, {Key: key("nginx-common"), Verdict: model.VerdictExposed, KEV: true, N: 1}, {Key: key("zlib"), Verdict: model.VerdictExposed, N: 5},
		{Key: key("nginx"), Verdict: model.VerdictExposed, Exception: ExceptionFalseAlarm, N: 2}, {Key: "no key", N: 1}})
	want := &PackageFindings{N: 4, Exposed: 4, Used: 1, Worst: model.VerdictExposed}
	if !reflect.DeepEqual(got.Ports[0].Findings, want) || !reflect.DeepEqual(got.Programs[0].Findings, want) {
		t.Errorf("%+v %+v", got.Ports[0].Findings, got.Programs[0].Findings)
	}
	if got.Ports[1].Findings != nil || got.Programs[1].Findings != nil {
		t.Error("a program without a known package has findings, or none")
	}
	if f := got.Programs[2].Findings; f == nil || f.N != 0 || f.Worst != "" {
		t.Errorf("%+v", f)
	}
	if s.Ports[0].Findings != nil {
		t.Error("the stored value has changed")
	}
}

// A command restarts what it can, and never the services that a running machine hangs on. What
// it leaves out is named.
func TestPlanRestart(t *testing.T) {
	plan := PlanRestart([]RestartProgram{{Name: "sshd", Unit: "ssh.service"}, {Name: "nginx", Unit: "nginx.service"}, {Name: "nginx", Unit: "nginx.service"}, {Name: "postgres", Unit: "postgresql@.service"}, {Name: "dbus-daemon", Unit: "dbus.service"},
		{Name: "systemd-logind", Unit: "systemd-logind.service"}, {Name: "agetty", Unit: "getty@.service"}, {Name: "systemd"}, {Name: "worker"}, {Name: "odd", Unit: "x;reboot.service"}, {Name: "systemd-journald", Unit: "systemd-journald.service"}})
	if got, want := plan.Command(), "sudo systemctl restart ssh.service nginx.service 'postgresql@*.service' systemd-journald.service"; got != want {
		t.Errorf("the command is %q, want %q", got, want)
	}
	if want := []string{"dbus-daemon", "systemd-logind", "agetty", "systemd"}; !slices.Equal(plan.Machine, want) {
		t.Errorf("with the machine: %q, want %q", plan.Machine, want)
	}
	if want := []string{"worker", "odd"}; !slices.Equal(plan.Loose, want) {
		t.Errorf("without a service: %q, want %q", plan.Loose, want)
	}
	if got := PlanRestart([]RestartProgram{{Name: "systemd"}}).Command(); got != "" {
		t.Errorf("a command without a service: %q", got)
	}
}

// The programs of a machine that run since before an update come from all that the scan saw, and
// not from the few that a detection looks at.
func TestWithOldOf(t *testing.T) {
	inv := &model.Inventory{Programs: []model.RunningProgram{{Name: "sshd", Unit: "ssh.service", Old: true}, {Name: "dbus-daemon", Unit: "dbus.service", Old: true}, {Name: "cron", Unit: "cron.service", Old: true}, {Name: "worker", Old: true, Gone: true}, {Name: "nginx"}}}
	got := WithOldOf([]OldProgram{{Name: KernelProgram, Unit: "6.1"}, {Name: "sshd", Unit: "ssh.service"}}, inv)
	want := []OldProgram{{Name: KernelProgram, Unit: "6.1"}, {Name: "sshd", Unit: "ssh.service"}, {Name: "dbus-daemon", Unit: "dbus.service"}, {Name: "cron"}}
	if !slices.Equal(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got := WithOldOf(nil, nil); got != nil {
		t.Errorf("without a list: %+v", got)
	}
}
