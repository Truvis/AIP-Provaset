package applies

import (
	"fmt"
	"strings"
	"testing"

	"provaset/internal/model"
)

// A condition can ask four servers beside sshd, each from its own list, and list only values that
// the answer can have.
func TestQuestionsToServers(t *testing.T) {
	for _, server := range Servers() {
		keys := ServerKeys(server)
		if len(keys) == 0 {
			t.Errorf("%s has no questions", server)
		}
		for _, key := range keys {
			a := Ask{Fact: FactInstances, Name: server, Key: key}
			if err := a.Check(); err != nil {
				t.Error(err)
			}
			values := ServerValues(server, key)
			if len(values) < 4 || values[len(values)-1] != AnotherServer || values[len(values)-2] != NoServer {
				t.Errorf("%s: %v", a.Reading(), values)
			}
		}
		if err := (Ask{Fact: FactInstances, Name: server, Key: "no-such-key"}).Check(); err == nil {
			t.Errorf("%s takes a question that is not in its list", server)
		}
	}
	for _, a := range []Ask{{Name: "named", Key: "dns"}, {Name: "rsyslogd"}, {Key: "dns"}, {Name: "dnsmasq", Key: "dns", Names: []string{"x"}}, {Name: "dnsmasq", Key: "/etc/passwd"}} {
		a.Fact = FactInstances
		if a.Check() == nil {
			t.Errorf("%+v is taken", a)
		}
	}
	if ServerValues("dnsmasq", "listens") != nil || ServerKeys("sshd") != nil {
		t.Error("a list for what nobody can ask")
	}
}

// serverFile is a file about one flaw of dnsmasq that takes its TFTP server.
func serverFile(t *testing.T, form, open, shut string) (*File, error) {
	t.Helper()
	c := condition("a-tftp", "server-setting", `{"fact":"instances","name":"dnsmasq","key":"tftp"}`, open, shut, "not_in_use", "", provenIn)
	line := `{"package":"dnsmasq","versions":["2.90-4"],"ids":["2099-0001"],"all":["a-tftp"],"read_by":["reader"],"checked_by":["checker"]}`
	before, _, _ := strings.Cut(fmt.Sprintf(head, 1), `,"builds":`) // those of a kernel ask for the newer form too
	raw := []byte(strings.Replace(before, FormatBuilds, form, 1) + "}\n" + c + "\n" + line + "\n")
	return Parse(entryOf(raw), raw)
}

// A server that nobody could read stands beside the values of the others, and then nothing is shut.
func TestAnotherServerShutsNothing(t *testing.T) {
	if _, err := serverFile(t, FormatVersion, `["used"]`, `["not used","no server"]`); err == nil {
		t.Error("an engine before 0.7.0 would take this file for a broken one, and the form does not say so")
	}
	for _, shut := range []string{`["not used","another server"]`, `["off"]`} {
		if _, err := serverFile(t, FormatBuilds, `["used"]`, shut); err == nil {
			t.Errorf("%s is taken", shut)
		}
	}
	file, err := serverFile(t, FormatBuilds, `["used"]`, `["not used","no server"]`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		read model.Reading
		want model.Answer
	}{
		{model.ReadValue(NotUsed, ""), model.AnswerNotInUse},
		{model.ReadValue(NoServer, ""), model.AnswerNotInUse},
		{model.ReadValue(Used, ""), model.AnswerYes},
		{model.Reading{Values: []string{NotUsed, AnotherServer}}, model.AnswerNotChecked},
		{model.Reading{Values: []string{NotUsed, NoServer, Used}}, model.AnswerYes},
		{model.Reading{Values: []string{Used, AnotherServer}}, model.AnswerYes},
		{model.NotRead("Nobody could look."), model.AnswerNotChecked},
	} {
		facts := machine("", "", "", "")
		facts.Readings["instances:dnsmasq#tftp"] = c.read
		facts.Pkg["dnsmasq-base"] = model.PkgFact{Version: "2.90-4", Manager: model.ManagerDpkg, Arch: "amd64", Source: "dnsmasq"}
		f := finding("CVE-2099-0001", &model.Use{State: model.UseNow, How: model.HowRuns, Part: "dnsmasq"})
		f.Affected = []model.AffectedPackage{{Ecosystem: model.EcosystemDeb, Source: "dnsmasq", Package: "dnsmasq-base", InstalledVersion: "2.90-4"}}
		if got := New(file, facts, nil).Of(&f); got.Answer != c.want {
			t.Errorf("%v: %s (%s), want %s", c.read, got.Answer, got.Why, c.want)
		}
	}
}
