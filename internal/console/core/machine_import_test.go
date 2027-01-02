package core_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"provaset/internal/console/core"
)

func (v *inventory) preview(text string, opts core.ImportOptions) core.ImportPreview {
	v.t.Helper()
	p, err := v.machines.PreviewImport(bg, operator, strings.NewReader(text), opts)
	no(v.t, err)
	return p
}

func TestImport(t *testing.T) {
	v := newInventory(t)
	fleet, database := v.key("fleet"), v.key("database")
	v.add("web-01", "10.20.1.11")
	v.names["cdn.example.com"] = []string{"203.0.113.9"}
	const file = "\xef\xbb\xbfName, Address,port,USER,credential,tags,owner,comment\r\n" +
		"web-05,10.20.1.15,22,provaset,Fleet,web;Frankfurt,Web,the fifth\r\n" +
		"web-06,Web-06.example.internal,,,,web,Web,\r\n" +
		"\r\n" +
		"db-07,10.30.0.300,,,,,,\r\n" +
		"again,10.20.1.11,,root,,,,\r\n" +
		"shard,10.30.7.1,,,database-2025,,,\r\n" +
		"cdn,cdn.example.com,,,,,,\r\n" +
		"meta,169.254.169.254,,,,,,\r\n" +
		"twice,10.20.1.15,,other,,,,\r\n" +
		"many,10.0.0.9,0,a b,,\"x,y\",,\r\n" +
		"\"quoted, name\",10.0.0.10,2222,scan,database,,\"Team A, B\",\r\n" +
		",10.0.0.11\r\n" +
		"long,10.0.0.12,,,,,,,too,many\r\n"
	opts := core.ImportOptions{CredentialID: fleet.ID, Tag: "imported"}
	p := v.preview(file, opts)
	type short struct {
		line    int
		target  string
		key     string
		tags    string
		problem string // field: part of the message, all of them
	}
	var got []short
	for _, l := range p.Lines {
		var problems []string
		for _, x := range l.Problems {
			problems = append(problems, x.Field+": "+x.Message)
		}
		got = append(got, short{l.Line, l.Target, l.CredentialName, strings.Join(l.Input.Tags, "|"), strings.Join(problems, " ")})
	}
	want := []short{
		{2, "ssh://provaset@10.20.1.15:22", "fleet", "Frankfurt|imported|web", ""},
		{3, "ssh://provaset@web-06.example.internal:22", "fleet", "imported|web", ""},
		{5, "", "fleet", "imported", "address: This is no IP address and no name."},
		{6, "ssh://root@10.20.1.11:22", "fleet", "imported", "address: This address is in the list already, as web-01."},
		{7, "ssh://provaset@10.30.7.1:22", "database-2025", "imported", "credential: There is no stored key named database-2025."},
		{8, "ssh://provaset@cdn.example.com:22", "fleet", "imported", "203.0.113.9"},
		{9, "ssh://provaset@169.254.169.254:22", "fleet", "imported", "metadata"},
		{10, "ssh://other@10.20.1.15:22", "fleet", "imported", "address: Line 2 has the same address."},
		{11, "", "fleet", "imported|x|y", "port: The port is a number from 1 to 65535. user: An account name has"},
		{12, "ssh://scan@10.0.0.10:2222", "database", "imported", ""},
		{13, "ssh://provaset@10.0.0.11:22", "fleet", "imported", ""},
		{14, "ssh://provaset@10.0.0.12:22", "fleet", "imported", "10 columns"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d lines: %+v", len(got), got)
	}
	for i, w := range want {
		g := got[i]
		if g.line != w.line || g.target != w.target || g.key != w.key || g.tags != w.tags || !strings.Contains(g.problem, w.problem) || (g.problem == "") != (w.problem == "") {
			t.Errorf("got  %+v\nwant %+v", g, w)
		}
	}
	if p.Good != 4 || p.Bad != 8 || !slices.Equal(p.Ignored, []string{"comment"}) {
		t.Errorf("%d good, %d bad, ignored %v", p.Good, p.Bad, p.Ignored)
	}
	if l := p.Lines[9]; l.Input.Name != "quoted, name" || l.Input.Owner != "Team A, B" || p.Lines[10].Input.Name != "10.0.0.11" {
		t.Errorf("%+v, %+v", l, p.Lines[10])
	}
	count := func() int {
		list, err := v.machines.List(bg, viewer, core.MachineFilter{}, "", core.Ascending, core.Page{Limit: 200})
		no(t, err)
		return len(list.Items)
	}
	if count() != 1 {
		t.Fatal("a preview has stored something")
	}

	// All or nothing, and leaving lines out only when somebody has said so.
	_, err := v.machines.Import(bg, operator, strings.NewReader(file), opts)
	wantError(t, err, core.CodeInvalid, "8 lines have a problem", "Nothing was stored")
	opts.SkipBad, opts.Expect = true, 5
	_, err = v.machines.Import(bg, operator, strings.NewReader(file), opts)
	wantError(t, err, core.CodeConflict, "4 lines are ready now, and you have seen 5")
	if count() != 1 {
		t.Fatal("an import that failed has stored something")
	}
	opts.Expect = 4
	n, err := v.machines.Import(bg, operator, strings.NewReader(file), opts)
	no(t, err)
	if n != 4 || count() != 5 {
		t.Errorf("%d imported, %d there", n, count())
	}
	if e := v.audited(operator, core.ActionMachineImport); e.Details["machines"] != "4" || e.Details["left_out"] != "8" {
		t.Errorf("%+v", e)
	}
	m := ask(v.bench, func(r core.Reader) (core.Machine, error) { return r.MachineByTarget(bg, "ssh://scan@10.0.0.10:2222") })
	if m.CredentialID != database.ID || m.Owner != "Team A, B" || m.HostKey != core.HostKeyNone || m.CreatedBy.Name != "otto" {
		t.Errorf("the machine is %+v", m)
	}
	// The same file again: nothing is stored twice.
	opts.Expect = 0
	_, err = v.machines.Import(bg, operator, strings.NewReader(file), opts)
	wantError(t, err, core.CodeInvalid, "No line can be stored")
}

func TestImportRefuses(t *testing.T) {
	v := newInventory(t)
	big := "address\n" + strings.Repeat("10.0.0.1\n", core.MaxImportMachines+1)
	for name, tc := range map[string]struct {
		file string
		code core.Code
		says string
	}{
		"nothing":               {"", core.CodeInvalid, "empty"},
		"white space":           {" \n\n", core.CodeInvalid, "empty"},
		"no address":            {"name,port\na,22", core.CodeInvalid, "The first line is name,port. Call the column with the addresses address."},
		"a column twice":        {"address,name,Address\na,b,c", core.CodeInvalid, "twice"},
		"only the first line":   {"name,address\n", core.CodeInvalid, "no machine"},
		"an open quote":         {"name,address\n\"a,10.0.0.1\nb,10.0.0.2\n", core.CodeInvalid, "Line 2 cannot be read"},
		"UTF-16":                {"\xff\xfea\x00d\x00d\x00r\x00e\x00s\x00s\x00", core.CodeInvalid, "UTF-8"},
		"Latin-1":               {"name,address\nB\xfcro,10.0.0.1", core.CodeInvalid, "UTF-8"},
		"a program":             {"\x7fELF\x00\x00", core.CodeInvalid, "UTF-8"},
		"too many machines":     {big, core.CodeInvalid, "more than 10000"},
		"too large":             {"address\n" + strings.Repeat("x", 6<<20), core.CodeTooLarge, "5 MB"},
		"a hidden sign in head": {"Ho\u202est;name\nx;y", core.CodeInvalid, "[U+202E]"},
	} {
		_, err := v.machines.PreviewImport(bg, operator, strings.NewReader(tc.file), core.ImportOptions{})
		if e := core.AsError(err); e == nil || e.Code != tc.code || e.Field != "csv" || !strings.Contains(e.Message, tc.says) {
			t.Errorf("%s: got %v, want %s", name, err, tc.says)
		}
		if _, err := v.machines.Import(bg, operator, strings.NewReader(tc.file), core.ImportOptions{SkipBad: true}); err == nil {
			t.Errorf("%s is imported", name)
		}
	}
	_, err := v.machines.PreviewImport(bg, operator, strings.NewReader("address\n10.0.0.1"), core.ImportOptions{CredentialID: core.NewID()})
	wantError(t, err, core.CodeInvalid, "does not exist")
	_, err = v.machines.PreviewImport(bg, operator, strings.NewReader("address\n10.0.0.1"), core.ImportOptions{Tag: "a,b"})
	wantError(t, err, core.CodeInvalid, "tag")
	// Hostile text in the cells is data and is shown as such.
	p := v.preview("name,address,credential\n<script>alert(1)</script>,10.0.0.1,\n=1+1,10.0.0.2,\u202ekey\n", core.ImportOptions{})
	if p.Lines[0].Input.Name != "<script>alert(1)</script>" || p.Good != 1 || !strings.Contains(p.Lines[1].Problems[0].Message, "[U+202E]key") {
		t.Errorf("%+v", p)
	}
	// The sample files of the design have the columns that are read here.
	head, err := os.ReadFile("../../../design/data/machines-import-template.csv")
	no(t, err)
	if strings.TrimSpace(string(head)) != strings.Join(core.ImportColumns(), ",") {
		t.Errorf("the template has %s", head)
	}
}

// TestImportOfOrdinaryLists: what comes out of a spreadsheet, a list of addresses, and lines as
// the page shows them are read without a first line that names the columns. Every number is that
// of the line as somebody has it.
func TestImportOfOrdinaryLists(t *testing.T) {
	v := newInventory(t)
	for name, tc := range map[string]struct{ list, want string }{
		"a name without a dot":    {"shop-05,shop05,Web,shop", "1 shop-05 shop05 Web shop"},
		"only addresses":          {"10.20.99.111\n10.20.99.112\n", "1 10.20.99.111 10.20.99.111  |2 10.20.99.112 10.20.99.112  "},
		"only names":              {"shop05\nshop06", "1 shop05 shop05  |2 shop06 shop06  "},
		"semicolons":              {"shop-10;10.20.99.110;Web;shop", "1 shop-10 10.20.99.110 Web shop"},
		"tabs":                    {"Name\tIP\tTeam\nshop-10\t10.20.99.110\tWeb\n", "2 shop-10 10.20.99.110 Web "},
		"two tags with a comma":   {"shop-02,10.20.86.12,Web,\"shop, internet\"", "1 shop-02 10.20.86.12 Web internet|shop"},
		"two tags behind":         {"shop-02,10.20.86.12,Web,shop,internet", "1 shop-02 10.20.86.12 Web internet|shop"},
		"two tags, semicolon":     {"shop-02,10.20.86.12,Web,shop;internet", "1 shop-02 10.20.86.12 Web internet|shop"},
		"other names":             {"Host,IP,Team\nweb-05,10.20.1.15,Web\n", "2 web-05 10.20.1.15 Web "},
		"a host alone":            {"hostname;owner\nweb05;Web", "2 web05 web05 Web "},
		"the address in front":    {"10.20.1.15,web-05,Web", "1 web-05 10.20.1.15 Web "},
		"an empty line, and more": {"\n\nweb-05,10.20.1.15\n\nweb-06,10.20.1.16,Web", "3 web-05 10.20.1.15  |5 web-06 10.20.1.16 Web "},
	} {
		p := v.preview(tc.list, core.ImportOptions{})
		var got []string
		for _, l := range p.Lines {
			got = append(got, fmt.Sprintf("%d %s %s %s %s", l.Line, l.Input.Name, l.Input.Address, l.Input.Owner, strings.Join(l.Input.Tags, "|")))
			for _, x := range l.Problems {
				t.Errorf("%s: line %d: %s", name, l.Line, x.Message)
			}
		}
		if s := strings.Join(got, "|"); s != tc.want && strings.ReplaceAll(s, "internet|shop", "shop|internet") != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", name, s, tc.want)
		}
	}
	// A line that is left out takes the address from nobody, and the messages have the numbers of
	// the lines that somebody pasted.
	long := strings.Repeat("t", core.MaxTagLength+1)
	p := v.preview("shop-10,10.20.99.110,Web,"+long+"\nshop-11,10.20.99.110,Web,shop\nshop-12,10.20.99.110,Web,shop", core.ImportOptions{})
	if p.Good != 1 || len(p.Lines[1].Problems) != 0 || len(p.Lines[2].Problems) != 1 || p.Lines[2].Problems[0].Message != "Line 2 has the same address." {
		t.Errorf("%+v", p.Lines)
	}
}

// TestImportOfWhatPeopleKnow: the importance and whether the internet reaches a machine
// come with the file, and an empty cell stays "not known".
func TestImportOfWhatPeopleKnow(t *testing.T) {
	v := newInventory(t)
	const file = "address,importance,internet\n10.0.1.1,High,YES\n10.0.1.2,,\n10.0.1.3,low,no\n10.0.1.4,urgent,perhaps\n"
	p := v.preview(file, core.ImportOptions{})
	if len(p.Lines) != 4 || p.Good != 3 || p.Bad != 1 || len(p.Ignored) != 0 {
		t.Fatalf("%+v", p)
	}
	if x := p.Lines[3].Problems; len(x) != 2 || x[0].Field != "importance" || x[1].Field != "internet" {
		t.Errorf("%+v", x)
	}
	n, err := v.machines.Import(bg, operator, strings.NewReader(file), core.ImportOptions{SkipBad: true})
	no(t, err)
	list, err := v.machines.List(bg, operator, core.MachineFilter{}, core.SortMachineName, core.Ascending, core.Page{})
	no(t, err)
	got := ""
	for _, m := range list.Items {
		got += m.Name + " " + string(m.Importance) + " " + string(m.Internet) + "\n"
	}
	if want := "10.0.1.1 high yes\n10.0.1.2 normal unknown\n10.0.1.3 low no\n"; n != 3 || got != want {
		t.Errorf("%d machines:\n%s", n, got)
	}
}

// TestImportTenThousand is the largest import.
func TestImportTenThousand(t *testing.T) {
	v := newInventory(t)
	key := v.key("fleet")
	var b strings.Builder
	b.WriteString("name,address,tags\n")
	for i := range core.MaxImportMachines {
		fmt.Fprintf(&b, "m-%d,10.%d.%d.%d,a;b\n", i, 1+i/62500, i/250%250, 1+i%250)
	}
	n, err := v.machines.Import(bg, operator, strings.NewReader(b.String()), core.ImportOptions{CredentialID: key.ID, Expect: core.MaxImportMachines})
	if err != nil || n != core.MaxImportMachines {
		t.Fatalf("%d, %v", n, err)
	}
}
