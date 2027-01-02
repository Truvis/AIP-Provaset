package core_test

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/scan"
)

// TestMachineAddress: the same place always has the same text, and nothing that is no
// place gets through. Every result has to be a target for the scanner too.
func TestMachineAddress(t *testing.T) {
	v := newInventory(t)
	sshTo := func(address string, port int, user string) core.NewMachine {
		return core.NewMachine{Kind: core.AccessSSH, Address: address, Port: port, User: user}
	}
	web := func(url string) core.NewMachine { return core.NewMachine{Kind: core.AccessWeb, URL: url} }
	for _, tc := range []struct {
		in          core.NewMachine
		target      string
		field, says string
	}{
		{sshTo("10.0.0.1", 0, ""), "ssh://provaset@10.0.0.1:22", "", ""},
		{sshTo(" Web-01.Example.COM. ", 2222, "svc_scan"), "ssh://svc_scan@web-01.example.com:2222", "", ""},
		{sshTo("fd00:0::0:5", 0, ""), "ssh://provaset@[fd00::5]:22", "", ""},
		{sshTo("[fd00::5]", 0, ""), "ssh://provaset@[fd00::5]:22", "", ""},
		{sshTo("::ffff:10.0.0.1", 0, ""), "ssh://provaset@10.0.0.1:22", "", ""},
		{sshTo("xn--bcher-kva.example", 0, ""), "ssh://provaset@xn--bcher-kva.example:22", "", ""},
		{sshTo("", 0, ""), "", "address", "Enter a name"},
		{sshTo("10.30.0.300", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("127.1", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("2130706433", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("0x7f000001", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("0x7f.1", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("010.0.0.1", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("fe80::1%eth0", 0, ""), "", "address", "zone"},
		{sshTo("web 01", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("web-01:22", 0, ""), "", "address", "own field"},
		{sshTo("root@web-01", 0, ""), "", "address", "own field"},
		{sshTo("ssh://web-01", 0, ""), "", "address", "without ssh://"},
		{sshTo("-oProxyCommand=x", 0, ""), "", "address", "no IP address and no name"},
		{sshTo("bücher.example", 0, ""), "", "address", "xn--"},
		{sshTo("a..b", 0, ""), "", "address", "no IP address"},
		{sshTo(strings.Repeat("a", 64)+".example", 0, ""), "", "address", "no IP address"},
		{sshTo(strings.Repeat("abc.", 70)+"example", 0, ""), "", "address", "253"},
		{sshTo("10.0.0.1", 65536, ""), "", "port", "1 to 65535"},
		{sshTo("10.0.0.1", -1, ""), "", "port", "1 to 65535"},
		{sshTo("10.0.0.1", 0, "prova set"), "", "user", "without spaces"},
		{sshTo("10.0.0.1", 0, "a'; id; '"), "", "user", "without spaces"},
		{sshTo("10.0.0.1", 0, "-r"), "", "user", "starts with"},
		{sshTo("10.0.0.1", 0, "a$(id)"), "", "user", "letters"},
		{sshTo("10.0.0.1", 0, "a\nb"), "", "user", "letters"},
		{sshTo("10.0.0.1", 0, "a:pw"), "", "user", "letters"},
		{sshTo("10.0.0.1", 0, strings.Repeat("a", 33)), "", "user", "1 to 32"},
		{web("HTTPS://Shop.example.com/"), "https://shop.example.com", "", ""},
		{web("https://shop.example.com:443"), "https://shop.example.com", "", ""},
		{web("http://shop.example.com:8080"), "http://shop.example.com:8080", "", ""},
		{web("https://[fd00::5]:8443"), "https://[fd00::5]:8443", "", ""},
		{web("https://[fd00::5]"), "https://[fd00::5]", "", ""},
		{web("https://[::ffff:10.0.0.1]"), "https://10.0.0.1", "", ""},
		{web("shop.example.com"), "", "url", "starts with https://"},
		{web("ftp://shop.example.com"), "", "url", "starts with https://"},
		{web("file:///etc/passwd"), "", "url", "starts with https://"},
		{web("https://shop.example.com/login"), "", "url", "Only the start"},
		{web("https://shop.example.com?x=1"), "", "url", "Only the start"},
		{web("https://a:b@shop.example.com"), "", "url", "password"},
		{web("https://shop.example.com:0"), "", "url", "port"},
		{web("https://shop.example.com:"), "", "url", "port"},
		{web("https://"), "", "url", "Enter a name"},
		{core.NewMachine{Kind: core.AccessRootfs, Mount: "build-image"}, "rootfs:/mnt/build-image", "", ""},
		{core.NewMachine{Kind: core.AccessRootfs, Mount: "/etc"}, "", "mount", "no mounted file system"},
		{core.NewMachine{Kind: core.AccessRootfs, Mount: "../build-image"}, "", "mount", "no mounted file system"},
		{core.NewMachine{Kind: "local", Address: "x"}, "", "kind", "how the machine is reached"},
		{core.NewMachine{Kind: "docker", Address: "x"}, "", "kind", "how the machine is reached"},
		{core.NewMachine{}, "", "kind", "how the machine is reached"},
	} {
		m, err := v.machines.Create(bg, operator, tc.in)
		if tc.field != "" {
			var e *core.Error
			if !errors.As(err, &e) || e.Code != core.CodeInvalid || e.Field != tc.field || !strings.Contains(e.Message, tc.says) {
				t.Errorf("%+v: got %v, want %s: %s", tc.in, err, tc.field, tc.says)
			}
			continue
		}
		if err != nil || m.Target != tc.target {
			t.Errorf("%+v: got %q, %v, want %q", tc.in, m.Target, err, tc.target)
			continue
		}
		if err := scan.CheckTarget(m.Target); err != nil {
			t.Errorf("the scanner refuses %q: %v", m.Target, err)
		}
		_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{m.ID}}, "")
		no(t, err)
	}
}

func TestCreateMachine(t *testing.T) {
	v := newInventory(t)
	key := v.key("fleet")
	v.names["good.example.com"] = []string{"10.0.0.7"}
	v.names["cloud.example.com"] = []string{"169.254.169.254"}
	v.names["both.example.com"] = []string{"203.0.113.40"}

	// Every problem at once.
	_, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: "a b", Port: 99999, User: "x y", Name: "a\u202eb", Tags: []string{"a,b"}, Notes: strings.Repeat("x", 5000),
		Importance: "huge", Internet: "maybe", Owner: "a\nb", CredentialID: "nope"})
	var fields []string
	for _, f := range core.AsError(err).FieldErrors() {
		fields = append(fields, f.Field)
	}
	if !slices.Equal(fields, []string{"address", "port", "user", "name", "tags", "notes", "importance", "internet", "owner", "credential_id"}) {
		t.Errorf("problems in %v", fields)
	}
	for address, says := range map[string]string{
		"169.254.169.254":   "metadata",
		"127.0.0.1":         "loopback",
		"203.0.113.40":      "outside of network.allowed_networks",
		"cloud.example.com": "metadata",
		"both.example.com":  "203.0.113.40",
		"::1":               "loopback",
		"::ffff:127.0.0.1":  "loopback",
	} {
		_, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: address})
		if e := core.AsError(err); e == nil || e.Field != "address" || !strings.Contains(e.Message, says) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if _, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "http://169.254.169.254"}); core.AsError(err) == nil || core.AsError(err).Field != "url" {
		t.Errorf("a web address of the metadata service: %v", err)
	}

	m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: "good.example.com", CredentialID: key.ID, Tags: []string{" web ", "", "Web", "edge"}, Notes: "note"})
	no(t, err)
	if m.Name != "good.example.com" || !slices.Equal(m.Tags, []string{"edge", "web"}) || m.CredentialName != "fleet" || !m.Enabled || m.HostKey != core.HostKeyNone || m.CreatedBy.Name != "otto" || m.Importance != core.ImportanceNormal || m.Internet != core.ReachUnknown || m.NextStep() != core.StepHostKey {
		t.Errorf("the machine is %+v", m)
	}
	v.audited(operator, core.ActionMachineCreate)
	// The same address, also with another account.
	for _, user := range []string{"", "root"} {
		_, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: "GOOD.example.com", User: user, Name: "again"})
		wantError(t, err, core.CodeConflict, "as good.example.com")
	}
	for _, in := range []core.NewMachine{
		{Kind: core.AccessSSH, Address: "good.example.com", Port: 2222},
		{Kind: core.AccessSSH, Address: "ood.example.com"},
		{Kind: core.AccessWeb, URL: "https://good.example.com"},
		{Kind: core.AccessRootfs, Mount: "build-image"},
	} {
		if _, err := v.machines.Create(bg, operator, in); err != nil {
			t.Errorf("%+v: %v", in, err)
		}
	}
	_, err = v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://x.example.com", CredentialID: key.ID})
	wantError(t, err, core.CodeInvalid, "Only a machine that is reached over SSH")
	_, err = v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: "y.example.com", CredentialID: core.NewID()})
	wantError(t, err, core.CodeInvalid, "key does not exist")
	if names, err := v.machines.Mounts(bg, operator); err != nil || !slices.Equal(names, []string{"build-image"}) {
		t.Errorf("mounts: %v, %v", names, err)
	}
}

func TestUpdateMachine(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	key := v.key("fleet")
	name, notes, off, high, owner := " web-one ", "text", false, core.ImportanceHigh, " Web "
	got, err := v.machines.Update(bg, operator, m.ID, core.MachineChange{Name: &name, Notes: &notes, Enabled: &off, Importance: &high, Owner: &owner, CredentialID: &key.ID, Tags: &[]string{"b", "a"}})
	no(t, err)
	if got.Name != "web-one" || got.Notes != "text" || got.Enabled || got.DisabledAt.IsZero() || got.Importance != high || got.Owner != "Web" || got.CredentialID != key.ID || !slices.Equal(got.Tags, []string{"a", "b"}) || got.Target != m.Target {
		t.Errorf("the machine is %+v", got)
	}
	if owner != " Web " {
		t.Error("the input was changed")
	}
	e := v.audited(operator, core.ActionMachineUpdate)
	if fmt.Sprint(e.Details) != fmt.Sprint(map[string]string{"name": "web-one", "notes": "changed", "enabled": "false", "importance": "high", "owner": "Web", "credential": "fleet", "tags": "a, b"}) {
		t.Errorf("the entry has %v", e.Details)
	}
	// Nothing new makes no entry.
	before := len(v.audit())
	_, err = v.machines.Update(bg, operator, m.ID, core.MachineChange{Name: &name, Enabled: &off})
	no(t, err)
	if len(v.audit()) != before {
		t.Error("a change that changes nothing is in the log")
	}
	empty, bad := "", core.Importance("x")
	_, err = v.machines.Update(bg, operator, m.ID, core.MachineChange{Name: &empty, Importance: &bad, Tags: &[]string{"a;b"}})
	if got := core.AsError(err).FieldErrors(); len(got) != 3 {
		t.Errorf("problems: %+v", got)
	}
	_, err = v.machines.Update(bg, operator, core.NewID(), core.MachineChange{Name: &name})
	wantError(t, err, core.CodeNotFound)
	_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{m.ID}}, " moved away ")
	no(t, err)
	if e := v.audited(operator, core.ActionMachineDelete); e.Details["reason"] != "moved away" || e.Object.Name != "web-one" {
		t.Errorf("%+v", e)
	}
	_, err = v.machines.Update(bg, operator, m.ID, core.MachineChange{Name: &name})
	wantError(t, err, core.CodeNotFound)
	_, err = v.machines.Get(bg, viewer, m.ID)
	wantError(t, err, core.CodeNotFound)
	_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{m.ID}}, "")
	wantError(t, err, core.CodeNotFound)
	_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{m.ID}}, strings.Repeat("x", 501))
	wantError(t, err, core.CodeInvalid)
	v.add("web-01", "10.0.0.1") // the address is free again
}

func TestChangeMany(t *testing.T) {
	defer core.SetMachinePart(3)()
	v := newInventory(t)
	key := v.key("fleet")
	var ids []string
	for i := range 10 {
		m := v.add(fmt.Sprintf("m%d", i), fmt.Sprintf("10.0.0.%d", i+1))
		ids = append(ids, m.ID)
	}
	web, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.0.0.1", Tags: []string{"old"}})
	no(t, err)
	everything := core.MachineSelection{Filter: &core.MachineFilter{}}
	owner := "Web"
	n, err := v.machines.ChangeMany(bg, operator, everything, core.MachineBulkChange{AddTags: []string{"new"}, RemoveTags: []string{"OLD"}, Owner: &owner, CredentialID: &key.ID})
	no(t, err)
	if n != 11 {
		t.Errorf("%d machines are different", n)
	}
	list, err := v.machines.List(bg, viewer, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{})
	no(t, err)
	for _, m := range list.Items {
		if !slices.Equal(m.Tags, []string{"new"}) || m.Owner != "Web" || (m.CredentialID == key.ID) != (m.Kind == core.AccessSSH) {
			t.Errorf("%+v", m)
		}
	}
	if n, err = v.machines.ChangeMany(bg, operator, everything, core.MachineBulkChange{Owner: &owner}); n != 0 || err != nil {
		t.Errorf("the same once more: %d, %v", n, err)
	}
	entries := 0
	for _, e := range v.audit() {
		if e.Action == core.ActionMachineUpdate {
			entries++
		}
	}
	if entries != 11 {
		t.Errorf("%d entries for 11 machines", entries)
	}
	// A key for a selection without a machine that takes one.
	if n, err := v.machines.ChangeMany(bg, operator, core.MachineSelection{IDs: []string{web.ID}}, core.MachineBulkChange{CredentialID: &key.ID}); n != 0 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	for name, tc := range map[string]struct {
		sel    core.MachineSelection
		change core.MachineBulkChange
	}{
		"nothing to change":      {everything, core.MachineBulkChange{}},
		"nobody":                 {core.MachineSelection{}, core.MachineBulkChange{Owner: &owner}},
		"both ways":              {core.MachineSelection{IDs: ids, Filter: &core.MachineFilter{}}, core.MachineBulkChange{Owner: &owner}},
		"too many":               {core.MachineSelection{IDs: make([]string, 1001)}, core.MachineBulkChange{Owner: &owner}},
		"a filter without a hit": {core.MachineSelection{Filter: &core.MachineFilter{Tag: "x"}}, core.MachineBulkChange{Owner: &owner}},
		"a bad tag":              {everything, core.MachineBulkChange{AddTags: []string{"a,b"}}},
		"a key that is gone":     {everything, core.MachineBulkChange{CredentialID: ptr(core.NewID())}},
	} {
		if _, err := v.machines.ChangeMany(bg, operator, tc.sel, tc.change); core.AsError(err) == nil || core.AsError(err).Code != core.CodeInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	// More tags than a machine can have.
	var tags []string
	for i := range core.MaxTags {
		tags = append(tags, fmt.Sprint("t", i))
	}
	_, err = v.machines.ChangeMany(bg, operator, everything, core.MachineBulkChange{AddTags: tags})
	wantError(t, err, core.CodeInvalid, "at most 20 tags")
	// Deleting a part, one after the other.
	n, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: append(ids[:4], core.NewID())}, "")
	if n != 4 || err != nil {
		t.Errorf("%d were deleted, %v", n, err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestCheckAccess(t *testing.T) {
	v := newInventory(t)
	key := v.key("fleet")
	m := v.add("web-01", "10.0.0.1")
	calls := 0
	v.engine.access = func(core.Machine) (core.AccessResult, error) {
		calls++
		return core.AccessResult{FactsSummary: &model.FactsSummary{Facts: []string{"os", "pkg"}}, Unknown: []model.UnknownFact{{Path: "sshd", Reason: "permission denied"}}, Needed: []string{"sshd"}, Affected: []string{"CVE-2024-6387"}}, nil
	}
	_, err := v.machines.CheckAccess(bg, operator, m.ID)
	wantError(t, err, core.CodeConflict, "no SSH key")
	_, err = v.machines.Update(bg, operator, m.ID, core.MachineChange{CredentialID: &key.ID})
	no(t, err)
	_, err = v.machines.CheckAccess(bg, operator, m.ID)
	wantError(t, err, core.CodeConflict, "not approved")
	_, err = v.machines.AccessResult(bg, viewer, m.ID)
	wantError(t, err, core.CodeNotFound, "not checked yet")
	v.approve(v.fetched(m, newHostKey(t)))
	if calls != 0 {
		t.Fatal("the console has connected before the approval")
	}
	r, err := v.machines.CheckAccess(bg, operator, m.ID)
	no(t, err)
	stored, err := v.machines.AccessResult(bg, viewer, m.ID)
	no(t, err)
	if !r.CheckedAt.Equal(v.now()) || !stored.CheckedAt.Equal(v.now()) || len(stored.Unknown) != 1 || len(stored.Affected) != 1 {
		t.Errorf("%+v, stored %+v", r, stored)
	}
	if got := v.reload(m); got.Access.Level != core.AccessReduced || got.NextStep() != core.StepScan {
		t.Errorf("%+v", got.Access)
	}
	v.audited(operator, core.ActionMachineCheck)

	// A failed check is a result and not an error.
	v.engine.access = func(core.Machine) (core.AccessResult, error) {
		return core.AccessResult{Error: "permission denied", ErrorKind: core.ErrorLogin}, nil
	}
	v.wait(time.Minute)
	_, err = v.machines.CheckAccess(bg, operator, m.ID)
	no(t, err)
	if got := v.reload(m); got.Access.Level != core.AccessNone || got.Access.ErrorKind != core.ErrorLogin {
		t.Errorf("%+v", got.Access)
	}
	overview, err := v.machines.Access(bg, viewer)
	no(t, err)
	if overview.None != 1 || len(overview.Groups) != 1 || overview.Groups[0].ErrorKind != core.ErrorLogin {
		t.Errorf("%+v", overview)
	}

	// Many at once are a scan of the kind "access".
	s, err := v.machines.CheckAccessMany(bg, operator, core.MachineSelection{Filter: &core.MachineFilter{ErrorKind: core.ErrorLogin}})
	no(t, err)
	if s.Kind != core.KindAccess || s.Machines != 1 || v.engine.woken != 1 {
		t.Errorf("%+v, woken %d times", s, v.engine.woken)
	}

	// A lost fact that is meant to be unreadable.
	v.update(func(tx core.Tx) error {
		return tx.SetAccess(bg, m.ID, core.AccessState{Level: core.AccessReduced, Unknown: []string{"sshd"}, Lost: []string{"sshd"}})
	})
	n, err := v.machines.AcknowledgeAccess(bg, operator, core.MachineSelection{IDs: []string{m.ID}})
	no(t, err)
	if n != 1 || len(v.reload(m).Access.Lost) != 0 {
		t.Errorf("%d, %+v", n, v.reload(m).Access)
	}
	if e := v.audited(operator, core.ActionMachineAcknowledge); e.Details["facts"] != "sshd" {
		t.Errorf("%+v", e)
	}
	if n, err := v.machines.AcknowledgeAccess(bg, operator, core.MachineSelection{IDs: []string{m.ID}}); n != 0 || err != nil {
		t.Errorf("once more: %d, %v", n, err)
	}
}

// TestInventoryRoles calls every method as everybody.
func TestInventoryRoles(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	c := v.key("fleet")
	k := v.fetched(m, newHostKey(t))
	v.engine.access = func(core.Machine) (core.AccessResult, error) { return core.AccessResult{}, nil }
	sel := core.MachineSelection{IDs: []string{m.ID}}
	file := func() io.Reader { return strings.NewReader("address\n10.0.0.2\n") }
	calls := []struct {
		name  string
		role  core.Role
		proof bool
		call  func(core.Principal) error
	}{
		{"Machines.List", core.RoleViewer, false, func(p core.Principal) error {
			_, err := v.machines.List(bg, p, core.MachineFilter{}, "", core.Ascending, core.Page{})
			return err
		}},
		{"Machines.Get", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.Get(bg, p, m.ID); return err }},
		{"Machines.Tags", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.Tags(bg, p); return err }},
		{"Machines.Access", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.Access(bg, p); return err }},
		{"Machines.AccessResult", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.AccessResult(bg, p, m.ID); return err }},
		{"Machines.Health", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.Health(bg, p); return err }},
		{"Machines.Preview", core.RoleViewer, false, func(p core.Principal) error { _, err := v.machines.Preview(bg, p, sel); return err }},
		{"Machines.CreateMany", core.RoleOperator, false, func(p core.Principal) error { _, err := v.machines.CreateMany(bg, p, nil); return err }},
		{"HostKeys.Get", core.RoleViewer, false, func(p core.Principal) error { _, err := v.hostKeys.Get(bg, p, k.ID); return err }},
		{"Machines.Mounts", core.RoleOperator, false, func(p core.Principal) error { _, err := v.machines.Mounts(bg, p); return err }},
		{"Machines.Create", core.RoleOperator, false, func(p core.Principal) error { _, err := v.machines.Create(bg, p, core.NewMachine{}); return err }},
		{"Machines.Update", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.Update(bg, p, m.ID, core.MachineChange{})
			return err
		}},
		{"Machines.Delete", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.Delete(bg, p, core.MachineSelection{}, "")
			return err
		}},
		{"Machines.ChangeMany", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.ChangeMany(bg, p, sel, core.MachineBulkChange{})
			return err
		}},
		{"Machines.PreviewImport", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.PreviewImport(bg, p, file(), core.ImportOptions{})
			return err
		}},
		{"Machines.Import", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.Import(bg, p, file(), core.ImportOptions{Expect: 9})
			return err
		}},
		{"Machines.CheckAccess", core.RoleOperator, false, func(p core.Principal) error { _, err := v.machines.CheckAccess(bg, p, m.ID); return err }},
		{"Machines.CheckAccessMany", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.machines.CheckAccessMany(bg, p, core.MachineSelection{})
			return err
		}},
		{"Machines.AcknowledgeAccess", core.RoleOperator, false, func(p core.Principal) error { _, err := v.machines.AcknowledgeAccess(bg, p, sel); return err }},
		{"HostKeys.List", core.RoleViewer, false, func(p core.Principal) error { _, err := v.hostKeys.List(bg, p, m.ID); return err }},
		{"HostKeys.Waiting", core.RoleViewer, false, func(p core.Principal) error { _, err := v.hostKeys.Waiting(bg, p, core.Page{}); return err }},
		{"HostKeys.Fetch", core.RoleOperator, false, func(p core.Principal) error { _, err := v.hostKeys.Fetch(bg, p, m.ID); return err }},
		{"HostKeys.Compare", core.RoleOperator, false, func(p core.Principal) error { _, err := v.hostKeys.Compare(bg, p, k.ID, k.Fingerprint); return err }},
		{"HostKeys.ApproveFirst", core.RoleOperator, false, func(p core.Principal) error {
			_, err := v.hostKeys.ApproveFirst(bg, p, core.FirstApproval{})
			return err
		}},
		{"HostKeys.Reject", core.RoleOperator, false, func(p core.Principal) error { return v.hostKeys.Reject(bg, p, core.NewID()) }},
		{"HostKeys.ApproveChanged", core.RoleAdmin, true, func(p core.Principal) error {
			_, err := v.hostKeys.ApproveChanged(bg, p, k.ID, core.ChangedKey{})
			return err
		}},
		{"Credentials.List", core.RoleOperator, false, func(p core.Principal) error { _, err := v.credentials.List(bg, p, core.Page{}); return err }},
		{"Credentials.Get", core.RoleOperator, false, func(p core.Principal) error { _, err := v.credentials.Get(bg, p, c.ID); return err }},
		{"Credentials.Generate", core.RoleAdmin, true, func(p core.Principal) error { _, err := v.credentials.Generate(bg, p, ""); return err }},
		{"Credentials.Import", core.RoleAdmin, true, func(p core.Principal) error { _, err := v.credentials.Import(bg, p, core.ImportedKey{}); return err }},
		{"Credentials.Delete", core.RoleAdmin, true, func(p core.Principal) error { return v.credentials.Delete(bg, p, core.NewID()) }},
	}
	nobody := benchUser("nobody")
	halfway := v.admin
	halfway.Pending = core.PendingCode
	token := v.admin
	token.Kind = core.KindToken
	for _, c := range calls {
		wantError(t, c.call(core.Principal{}), core.CodeUnauthenticated)
		wantError(t, c.call(halfway), core.CodeCodeRequired)
		for _, p := range []core.Principal{nobody, viewer, reviewer, operator, v.admin} {
			err := core.AsError(c.call(p))
			if refused := err != nil && err.Code == core.CodeForbidden; refused == p.Roles.Has(c.role) {
				t.Errorf("%s as %s: %v", c.name, p.Name, err)
			}
		}
		for who, p := range map[string]core.Principal{"without a fresh proof": admin, "with a token": token} {
			err := core.AsError(c.call(p))
			if got := err != nil && err.Code == core.CodeProofRequired; got != c.proof {
				t.Errorf("%s %s: %v", c.name, who, err)
			}
		}
	}
}

// TestCreateMany adds machines that a search has found: all of them or none.
func TestCreateMany(t *testing.T) {
	v := newInventory(t)
	key := v.key("fleet")
	v.add("web-01", "10.0.0.1")
	found := func(addresses ...string) (in []core.NewMachine) {
		for _, a := range addresses {
			in = append(in, core.NewMachine{Kind: core.AccessSSH, Name: "found " + a, Address: a, CredentialID: key.ID, Tags: []string{"new"}, Owner: "Platform"})
		}
		return in
	}
	count := func() int {
		list, err := v.machines.List(bg, viewer, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{})
		no(t, err)
		return len(list.Items)
	}
	for name, c := range map[string]struct {
		in   []core.NewMachine
		says string
	}{
		"nothing":                 {nil, "Nothing is selected"},
		"a known address":         {found("10.0.0.2", "10.0.0.1"), "10.0.0.1: "},
		"the same address twice":  {found("10.0.0.2", "10.0.0.2"), "10.0.0.2: "},
		"an address out of reach": {found("10.0.0.2", "169.254.169.254"), "169.254.169.254: "},
		"another way in":          {[]core.NewMachine{{Kind: core.AccessWeb, URL: "https://10.0.0.2/"}}, "SSH"},
		"too many":                {found(strings.Split(strings.Repeat("10.0.0.2 ", core.MaxSelection+1), " ")[:core.MaxSelection+1]...), "At most"},
	} {
		_, err := v.machines.CreateMany(bg, operator, c.in)
		wantError(t, err, core.CodeInvalid, c.says)
		if n := count(); n != 1 {
			t.Fatalf("%s: there are %d machines now", name, n)
		}
	}
	unknown := found("10.0.0.2")
	unknown[0].CredentialID = core.NewID()
	_, err := v.machines.CreateMany(bg, operator, unknown)
	wantError(t, err, core.CodeInvalid, "key")

	n, err := v.machines.CreateMany(bg, operator, found("10.0.0.2", "10.0.0.3"))
	if err != nil || n != 2 || count() != 3 {
		t.Fatalf("%d, %v", n, err)
	}
	list, err := v.machines.List(bg, viewer, core.MachineFilter{Tag: "new"}, core.SortMachineName, core.Ascending, core.Page{})
	if err != nil || len(list.Items) != 2 || list.Items[0].CredentialID != key.ID || list.Items[0].Owner != "Platform" || list.Items[0].HostKey != core.HostKeyNone {
		t.Errorf("%+v, %v", list, err)
	}
	v.audited(operator, core.ActionMachineCreate)
}

// TestPreviewMachines: the numbers between a selection and its effect.
func TestPreviewMachines(t *testing.T) {
	v := newInventory(t)
	a, b := v.add("a", "10.0.0.1"), v.add("b", "10.0.0.2")
	web, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.0.0.3/", Name: "c"})
	no(t, err)
	off := false
	_, err = v.machines.Update(bg, operator, b.ID, core.MachineChange{Enabled: &off})
	no(t, err)
	v.scanned(a, "d1", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh), benchFinding("CVE-2", model.VerdictVersionUnknown, model.LevelLow))
	for name, c := range map[string]struct {
		sel                             core.MachineSelection
		machines, enabled, ssh, finding int
	}{
		"ids":    {core.MachineSelection{IDs: []string{a.ID, web.ID}}, 2, 2, 1, 2},
		"filter": {core.MachineSelection{Filter: &core.MachineFilter{Kind: core.AccessSSH}}, 2, 1, 2, 2},
		"all":    {core.MachineSelection{Filter: &core.MachineFilter{}}, 3, 2, 2, 2},
		"none":   {core.MachineSelection{Filter: &core.MachineFilter{Tag: "nothing"}}, 0, 0, 0, 0},
	} {
		p, err := v.machines.Preview(bg, viewer, c.sel)
		if err != nil || p.Machines != c.machines || p.Enabled != c.enabled || p.SSH != c.ssh || p.OpenFindings.N != c.finding || len(p.Examples) != c.machines {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	_, err = v.machines.Preview(bg, viewer, core.MachineSelection{})
	wantError(t, err, core.CodeInvalid)
	h, err := v.machines.Health(bg, viewer)
	if err != nil || h.Enabled != 2 || h.Disabled != 1 {
		t.Errorf("%+v, %v", h, err)
	}
}

// TestMoveAMachine: a machine gets another address and stays the same one. A key that was
// confirmed goes along, one that only waits was shown by whoever had the address before.
func TestMoveAMachine(t *testing.T) {
	v := newInventory(t)
	m, other := v.add("web-01", "10.20.1.11"), v.add("web-02", "10.20.1.12")
	move := func(id, address string) (core.Machine, error) {
		return v.machines.Update(bg, operator, id, core.MachineChange{Address: &address})
	}
	v.fetched(m, newHostKey(t))
	got, err := move(m.ID, " 10.20.1.15 ")
	no(t, err)
	if got.Target != "ssh://provaset@10.20.1.15:22" || got.Name != "web-01" || got.HostKey != core.HostKeyNone || !got.CreatedAt.Equal(m.CreatedAt) {
		t.Errorf("%+v", got)
	}
	if keys := ask(v.bench, func(r core.Reader) ([]core.HostKey, error) { return r.HostKeysOf(bg, m.ID) }); len(keys) != 0 {
		t.Errorf("the key of the address before still waits: %+v", keys)
	}
	if e := v.audited(operator, core.ActionMachineUpdate); e.Details["target"] != "ssh://provaset@10.20.1.15:22" {
		t.Errorf("the audit log: %+v", e)
	}
	v.approve(v.fetched(got, newHostKey(t)))
	if got, err = move(m.ID, "web-01.example.com"); err != nil || got.HostKey != core.HostKeyApproved || got.Target != "ssh://provaset@web-01.example.com:22" {
		t.Errorf("%+v %v", got, err)
	}
	_, err = move(m.ID, "10.20.1.12")
	wantError(t, err, core.CodeConflict)
	if e := core.AsError(err); e.Field != "address" || !strings.Contains(e.Message, other.Name) {
		t.Errorf("%+v", e)
	}
	_, err = move(m.ID, "10.20.1.300")
	wantError(t, err, core.CodeInvalid)
	// One without a name of its own is called as its address, also after the move.
	plain, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Address: "10.20.1.20"})
	no(t, err)
	if got, err = move(plain.ID, "10.20.1.21"); err != nil || got.Name != "10.20.1.21" {
		t.Errorf("%+v %v", got, err)
	}
	site, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.20.1.40"})
	no(t, err)
	if got, err = move(site.ID, "https://10.20.1.41:8443/"); err != nil || got.Target != "https://10.20.1.41:8443" {
		t.Errorf("%+v %v", got, err)
	}
}

// TestTheWayIntoAMachine: the account and the port can change, and a mistake keeps them.
func TestTheWayIntoAMachine(t *testing.T) {
	v := newInventory(t)
	m, other := v.add("web-01", "10.20.1.11"), v.add("web-02", "10.20.1.12")
	set := func(id, user string, port int) (core.Machine, error) {
		in := core.MachineChange{User: &user, Port: &port}
		if user == "-" {
			in.User = nil
		}
		return v.machines.Update(bg, operator, id, in)
	}
	got, err := set(m.ID, "scan", 2222)
	no(t, err)
	if got.Target != "ssh://scan@10.20.1.11:2222" || got.HostKey != m.HostKey || got.Name != "web-01" {
		t.Errorf("%+v", got)
	}
	got, err = set(m.ID, "-", 22)
	no(t, err)
	if got.Target != "ssh://scan@10.20.1.11:22" {
		t.Errorf("only the port: %s", got.Target)
	}
	for name, x := range map[string]struct {
		user  string
		port  int
		field string
	}{"no port": {"-", 0, "port"}, "a large one": {"-", 70000, "port"}, "no account": {" ", 22, "user"}, "an option": {"-oProxyCommand=x", 22, "user"}, "a space": {"a b", 22, "user"}} {
		_, err := set(m.ID, x.user, x.port)
		wantError(t, err, core.CodeInvalid)
		if core.AsError(err).FieldErrors()[0].Field != x.field {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Another entry for the same address with another port keeps its place.
	two, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: "web-02b", Address: "10.20.1.12", Port: 2222})
	no(t, err)
	_, err = set(two.ID, "someone", 22)
	wantError(t, err, core.CodeConflict)
	if e := core.AsError(err); e.Field != "port" || !strings.Contains(e.Message, other.Name) {
		t.Errorf("%+v", e)
	}
	site, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.20.1.40"})
	no(t, err)
	_, err = set(site.ID, "root", 22)
	wantError(t, err, core.CodeInvalid)
	_, err = v.machines.Update(bg, viewer, m.ID, core.MachineChange{Port: new(int)})
	wantError(t, err, core.CodeForbidden)
	six, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: "six", Address: "fd00::12"})
	no(t, err)
	if got, err = set(six.ID, "-", 2200); err != nil || got.Target != "ssh://provaset@[fd00::12]:2200" {
		t.Errorf("%s %v", got.Target, err)
	}
	if e := v.audited(operator, core.ActionMachineUpdate); e.Details["target"] != "ssh://provaset@[fd00::12]:2200" {
		t.Errorf("the audit log: %+v", e)
	}
}
