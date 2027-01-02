package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func TestCompareContents(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	ssh := model.RunningProgram{Name: "sshd", Package: "openssh-server", Version: "9.2", Account: "root", Processes: 1, Ports: []model.OpenPort{{Proto: "tcp", Address: "0.0.0.0", Port: 22}}}
	redis := model.RunningProgram{Name: "redis-server", Package: "redis", Version: "7.0", Account: "redis", Processes: 1, Ports: []model.OpenPort{{Proto: "tcp", Address: "127.0.0.1", Port: 6379}}}
	waits := model.RunningProgram{Name: "cupsd", Starts: model.HowOnDemand}
	one := func(complete bool, kernel string, loaded string, programs ...model.RunningProgram) *MachineContents {
		return &MachineContents{Measured: true, At: at, Inventory: &model.Inventory{Complete: complete, Programs: programs, Kernel: &model.KernelPartsFact{Release: kernel, Loaded: strings.Fields(loaded)}}}
	}
	newer := ssh
	newer.Version = "9.3"
	waiting := newer // the update is installed, and nobody has started it again
	waiting.Old, waiting.OldFile = true, true
	library := ssh
	library.Old = true
	gone := ssh
	gone.Old, gone.OldFile, gone.Gone = true, true, true
	unit := func(p model.RunningProgram) model.RunningProgram { p.Unit = "x.service"; return p }
	strange := model.RunningProgram{Name: "pricing-tool", Place: "/srv/bin/pricing-tool", NoPackage: true, Account: "root", Processes: 1}
	for name, x := range map[string]struct {
		before, now *MachineContents
		want        string
	}{
		"an update without a restart":  {one(true, "6.1", "", ssh), one(true, "6.1", "", waiting), "program waits_for_restart sshd 9.3"},
		"still without a restart":      {one(true, "6.1", "", waiting), one(true, "6.1", "", waiting), ""},
		"first a library, then itself": {one(true, "6.1", "", library), one(true, "6.1", "", waiting), "program waits_for_restart sshd 9.3"},
		"the restart after it":         {one(true, "6.1", "", waiting), one(true, "6.1", "", newer), "program restarted sshd 9.3"},
		"an update of a library":       {one(true, "6.1", "", ssh), one(true, "6.1", "", library), "program waits_for_restart sshd 9.2"},
		"its file was deleted":         {one(true, "6.1", "", ssh), one(true, "6.1", "", gone), ""},
		"a program of no package":      {one(true, "6.1", "", unit(ssh)), one(true, "6.1", "", unit(ssh), strange), "program added pricing-tool "},
		"nothing":                      {one(true, "6.1", "ext4", ssh, redis), one(true, "6.1", "ext4", redis, ssh), ""},
		"a program came":               {one(true, "6.1", "ext4", ssh), one(true, "6.1", "ext4 vsock", ssh, redis, waits), "port added tcp 127.0.0.1:6379 redis-server|program added redis-server 7.0|kernel_part added vsock "},
		"a program went":               {one(true, "6.1", "ext4", ssh, redis), one(true, "6.1", "ext4", newer), "port removed tcp 127.0.0.1:6379 |program removed redis-server |program changed sshd 9.3"},
		"nobody saw all before":        {one(false, "6.1", "", ssh), one(true, "6.1", "", ssh, model.RunningProgram{Name: "cron", Processes: 1}), ""},
		"nobody sees all now":          {one(true, "6.1", "", ssh, model.RunningProgram{Name: "cron", Processes: 1}), one(false, "6.1", "", ssh), ""},
		"somebody logged in": {one(true, "6.1", "", model.RunningProgram{Name: "sshd", Processes: 1, Unit: "ssh.service"}),
			one(true, "6.1", "", model.RunningProgram{Name: "sshd", Processes: 1, Unit: "ssh.service"}, model.RunningProgram{Name: "bash", Processes: 1}), ""},
		"an account that sees names alone": {one(false, "6.1", "", ssh), one(false, "6.1", "", ssh, model.RunningProgram{Name: "cron", Processes: 1}), "program added cron "},
		"another kernel, no parts":         {one(true, "6.1", "ext4"), one(true, "6.2", "xfs"), "kernel changed kernel 6.2"},
		"the first scan":                   {nil, one(true, "6.1", ""), ""},
	} {
		var got []string
		if c := CompareContents(x.before, x.now); c != nil {
			for _, y := range c.Changes {
				got = append(got, fmt.Sprintf("%s %s %s %s", y.Kind, y.Step, y.Name, y.To))
			}
		}
		if s := strings.Join(got, "|"); s != x.want {
			t.Errorf("%s:\n got %s\nwant %s", name, s, x.want)
		}
	}
	unread := one(true, "6.1", "")
	unread.Inventory.NotKnown = []string{model.PortsNotRead + ": permission denied"}
	if c := CompareContents(one(true, "6.1", "", ssh), unread); c == nil || c.N != 1 || c.Changes[0].Kind != ContentsProgram {
		t.Errorf("a port that nobody could see is not closed: %+v", c)
	}
	many := one(true, "6.1", "")
	for i := range MaxContentsChanges + 100 {
		many.Inventory.Packages = append(many.Inventory.Packages, model.InventoryPackage{Name: fmt.Sprintf("p%05d", i), Version: "1"})
	}
	few := one(true, "6.1", "")
	few.Inventory.Packages = many.Inventory.Packages[:1]
	if c := CompareContents(few, many); c.N != MaxContentsChanges+99 || len(c.Changes) != MaxContentsChanges {
		t.Errorf("%d changes, %d of them listed", c.N, len(c.Changes))
	}
}

func TestWriteContents(t *testing.T) {
	inv := &model.Inventory{
		Programs: []model.RunningProgram{{Name: "sshd", Package: "openssh-server", Version: "9.2", Account: "root", Processes: 2, Since: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			Ports: []model.OpenPort{{Proto: "tcp", Address: "::", Port: 22}}}},
		Ports:    []model.OpenPort{{Proto: "udp", Address: "10.0.0.1", Port: 53}},
		Packages: []model.InventoryPackage{{Name: "=cmd()", Version: "1", Maker: "Example, Inc."}, {Name: "libssl3", Version: "3.0", Source: "openssl", InUse: model.HowRuns}},
	}
	for list, want := range map[ContentsKind]string{
		ContentsPackage: "package,version,source,arch,maker,in_use\r\n'=cmd(),1,'=cmd(),,\"Example, Inc.\",\r\nlibssl3,3.0,openssl,,,runs\r\n",
		ContentsProgram: "program,with,package,version,place,account,processes,since,service,starts,ports,older_than_update,file_is_gone\r\nsshd,,openssh-server,9.2,,root,2,2026-12-01T00:00:00Z,,,tcp [::]:22,false,false\r\n",
		ContentsPort:    "protocol,address,port,program,package,account\r\ntcp,::,22,sshd,openssh-server,root\r\nudp,10.0.0.1,53,,,\r\n",
	} {
		var b bytes.Buffer
		if _, err := WriteContents(&b, inv, list); err != nil || b.String() != want {
			t.Errorf("%s: %v\n got %q\nwant %q", list, err, b.String(), want)
		}
	}
	if _, err := WriteContents(&bytes.Buffer{}, inv, "kernel"); err == nil {
		t.Error("there is no such list")
	}
	if _, err := NewInUseService(nil, nil).ToFix(context.Background(), Principal{}, FindingFilter{}, Page{}); err == nil {
		t.Error("nobody may read without a role")
	}
}

// TestStoredReportKeepsUse: flaws of one package share a shape, and each of them has a use of
// its own.
func TestStoredReportKeepsUse(t *testing.T) {
	var list []model.Finding
	evidence := []model.FactValue{{Path: "os.id", Value: "debian"}}
	for i, u := range []*model.Use{{State: model.UseNow, How: model.HowLoaded, Part: "ext4"}, {State: model.UseOnDisk, How: model.HowNotLoaded, Part: "sctp"}, nil, {State: model.UseNow, How: model.HowLoaded, Part: "ext4"}} {
		list = append(list, model.Finding{ID: fmt.Sprintf("CVE-2099-%04d", i+1), Kind: model.FindingRows, Severity: model.Severity{Label: model.LevelHigh}, Priority: model.LevelHigh, Package: "linux-image", InUse: u,
			Origin: &model.RowOrigin{Digest: "1"}, Evidence: evidence, References: []model.Reference{{URL: "https://example.com/x"}}})
	}
	var p ReportPacker
	if err := p.Add(0, model.TargetReport{Findings: list}); err != nil {
		t.Fatal(err)
	}
	packed, err := p.Pack(model.Report{})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := WriteScanReport(&out, packed); err != nil {
		t.Fatal(err)
	}
	var rep model.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	for i, f := range rep.Targets[0].Findings {
		if got, want := fmt.Sprint(f.InUse), fmt.Sprint(list[i].InUse); (f.InUse == nil) != (list[i].InUse == nil) || f.InUse != nil && *f.InUse != *list[i].InUse {
			t.Errorf("%s: %s, want %s", f.ID, got, want)
		}
	}
}

// Where a file lies is for those who may see it in the logs too.
func TestPlaceIsForOperators(t *testing.T) {
	all := MachineContents{Inventory: &model.Inventory{Programs: []model.RunningProgram{{Name: "pricing-tool", Place: "/srv/project-x/pricing-tool", NoPackage: true}}}, Users: []PackageUsers{{Package: "log4j", Places: []string{"/opt/customer"}}}}
	for _, role := range []Role{RoleViewer, RoleReviewer, RoleAuditor, RoleContributor, RoleOperator, RoleAdmin} {
		got := all.For(Principal{Roles: Roles{role}})
		want := role == RoleOperator || role == RoleAdmin
		if p := got.Inventory.Programs[0]; (p.Place != "") != want || !p.NoPackage || (len(got.Users[0].Places) > 0) != want {
			t.Errorf("%s: %+v %+v", role, p, got.Users)
		}
	}
	if all.Inventory.Programs[0].Place == "" || len(all.Users[0].Places) == 0 {
		t.Error("what is stored was changed")
	}
}

// The kernel has flaws that an update ends and others that have none yet, and the report has an
// entry for each. Nothing of the second one gets lost: kernel.io_uring_disabled=2 was the only
// step against a door that a test had found open, and no page named it.
func TestStepsOfBothEntries(t *testing.T) {
	steps := func(list ...model.ShutBy) []model.ShutBy { return list }
	tr := &model.TargetReport{Inventory: &model.Inventory{}, ToFix: []model.ToFix{
		{Kind: model.ToFixUpdate, Package: "linux", Kernel: true, Restart: model.StartMachine, ShutBy: steps(model.ShutBy{Do: "kernel.unprivileged_userns_clone=0", Flaws: 6}, model.ShutBy{Do: "sctp", Flaws: 5}, model.ShutBy{Do: "can", Flaws: 4})},
		{Kind: model.ToFixNone, Package: "linux", Kernel: true, ShutBy: steps(model.ShutBy{Do: "can", Flaws: 4}, model.ShutBy{Do: "kernel.io_uring_disabled=2", Flaws: 2}, model.ShutBy{Do: "kernel.unprivileged_userns_clone=0", Flaws: 2})},
		{Kind: model.ToFixUpdate, Possible: true, Package: "linux", Kernel: true, ShutBy: steps(model.ShutBy{Do: "sctp", Flaws: 1})},
		{Kind: model.ToFixSetting, Package: "linux", ShutBy: steps(model.ShutBy{Do: "another thing", Flaws: 9})},
		{Kind: model.ToFixNone, Package: "openssh", How: model.HowRuns, Part: "sshd"},
	}}
	c := ContentsOf(tr, "s", time.Time{})
	said := func(list []model.ShutBy) string {
		var out []string
		for _, s := range list {
			out = append(out, fmt.Sprintf("%s %d", s.Do, s.Flaws))
		}
		return strings.Join(out, ", ")
	}
	if got, want := said(c.StepsOf("linux")), "can 8, kernel.unprivileged_userns_clone=0 8, sctp 6, kernel.io_uring_disabled=2 2"; got != want {
		t.Errorf("the page: %s, want %s", got, want)
	}
	for kind, want := range map[FixKind]string{
		FixUpdate: "kernel.unprivileged_userns_clone=0 6, sctp 6, can 4", FixNone: "can 4, kernel.io_uring_disabled=2 2, kernel.unprivileged_userns_clone=0 2", FixRestart: "",
	} {
		u, ok := c.UsersOf("linux", kind)
		if !ok || said(u.ShutBy) != want || (u.Restart == model.StartMachine) == (kind == FixNone) {
			t.Errorf("%s: %s, want %s, %+v", kind, said(u.ShutBy), want, u)
		}
	}
	if u, ok := c.UsersOf("openssh", FixUpdate); !ok || u.Part != "sshd" {
		t.Errorf("how a package runs is the same for all of its flaws: %+v", u)
	}
	if _, ok := c.UsersOf("curl", FixNone); ok {
		t.Error("nobody has said anything about curl")
	}
	// What an older version has stored has no kind, and is one entry for all.
	old := &MachineContents{Users: []PackageUsers{{Package: "linux", ShutBy: steps(model.ShutBy{Do: "can", Flaws: 3})}}}
	if u, _ := old.UsersOf("linux", FixNone); said(u.ShutBy) != "can 3" || said(old.StepsOf("linux")) != "can 3" {
		t.Errorf("%+v", u)
	}
}

// What a test found open says nothing about what somebody changed, and hides it neither. And a
// test that was asked in an earlier scan keeps the time of that one.
func TestChangedSettingBesideATest(t *testing.T) {
	with := func(c model.ConditionRead) *MachineContents {
		c.ID, c.Shape, c.Asks = "iouring-for-accounts", "kernel-setting", "Accounts may use io_uring"
		return &MachineContents{Measured: true, Inventory: &model.Inventory{}, Conditions: []model.ConditionRead{c}}
	}
	shut := with(model.ConditionRead{State: ConditionNotThere, Read: "`kernel.io_uring_disabled 2`"})
	open := with(model.ConditionRead{State: ConditionThere, Read: "`kernel.io_uring_disabled 0`", Value: "`kernel.io_uring_disabled 0`", Tried: model.TriedAutomatic})
	for _, c := range []struct {
		before, now *MachineContents
		from, to    string
	}{{shut, open, "kernel.io_uring_disabled 2", "kernel.io_uring_disabled 0"}, {open, shut, "kernel.io_uring_disabled 0", "kernel.io_uring_disabled 2"}} {
		got := CompareContents(c.before, c.now)
		if got == nil || len(got.Changes) != 1 || got.Changes[0] != (ContentsChange{Kind: ContentsSetting, Step: ContentsVersion, Name: "Accounts may use io_uring", From: c.from, To: c.to}) {
			t.Errorf("%+v, want %s to %s", got, c.from, c.to)
		}
	}
	if got := CompareContents(open, open); got != nil {
		t.Errorf("nothing changed: %+v", got)
	}
	scanned, asked := time.Date(2027, 1, 2, 6, 0, 0, 0, time.UTC), time.Date(2027, 1, 2, 5, 3, 0, 0, time.UTC)
	c := ContentsOf(&model.TargetReport{Inventory: &model.Inventory{}, Tried: []model.Tried{{Test: "new", At: scanned}, {Test: "old", At: asked, Kept: "a limit"}}}, "s", scanned)
	all := Grounds{At: scanned, Tried: c.Tried}.All()
	if len(all) != 2 || !c.Tried[0].At.IsZero() || !all[0].At.Equal(scanned) || !all[1].At.Equal(asked) {
		t.Errorf("%+v", all)
	}
}
