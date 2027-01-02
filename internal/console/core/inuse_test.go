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
