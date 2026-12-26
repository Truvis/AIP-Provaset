package rows

import (
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

func machineFacts(made time.Time) *model.Facts {
	with := func(version, source string) model.PkgFact {
		return model.PkgFact{Version: version, Source: source, Manager: model.ManagerRPM, Vendor: "Oracle America"}
	}
	return &model.Facts{
		OS:  &model.OSFact{ID: "ol", VersionID: "9.9"},
		Pkg: map[string]model.PkgFact{"openssl-libs": with("1:3.0-2.el9", "openssl"), "openssl": with("1:3.0-2.el9", "openssl"), "bash": with("5.1-3.el9", "bash"), "zlib": with("1.2-1.el9", "zlib")},
		Advisories: &model.AdvisoriesFact{
			Repos: []model.AdvisoryRepo{{ID: "ol9_baseos", Time: made}},
			Packages: []model.AdvisedPackage{
				{Name: "bash", Fixed: map[string][]string{"5.1-3.el9": {"CVE-2099-0002"}}},
				{Name: "openssl", Fixed: map[string][]string{"1:3.0-9.el9": {"CVE-2099-0001"}}},
				{Name: "openssl-libs", Fixed: map[string][]string{"1:3.0-9.el9": {"CVE-2099-0001"}}},
			},
		},
	}
}

func TestTheAnswerOfTheMachine(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	facts := machineFacts(now.AddDate(0, 0, -2))
	shared := data(nil, parseRows(t, "rhel", "9", `{"package":"zlib","unfixed":["2099-0003"]}`))
	d := shared.On(facts, now)
	r := d.Host(facts)
	expect(t, r, "2099-0001", "2099-0002", "2099-0003")
	f := d.Finding(r, "CVE-2099-0001", nil)
	if f.FixedVersion != "1:3.0-9.el9" || len(f.Affected) != 1 || f.Affected[0].Source != "openssl" || f.MatchedRow.Source.Name != machineFeed {
		t.Errorf("finding %+v, row %+v", f, f.MatchedRow)
	}
	contains(t, "review", f.Review, "package manager of the machine")
	text := strings.Join(r.Incomplete, "\n")
	contains(t, "the report", text, "there is no version data for ol 9.9", "ol9_baseos", "none that is still open")
	if strings.Contains(text, "from 2026") || d.Complete(facts.OS) {
		t.Errorf("two days old, and never complete: %s", text)
	}
	// The data of all targets stays as it was.
	if shared.Covers(facts.OS) || shared.machine != nil || len(shared.byDistro["ol"]) != 0 {
		t.Error("the answer of one machine got into the data of all")
	}
	// An update ends the finding, and what the list does not name any more is no fix.
	q := Question{ID: "CVE-2099-0001", Packages: []string{"openssl-libs"}, Distro: "ol", Release: "9.9", Feed: true}
	if a := d.Answer(r, q); a.Outcome != Open {
		t.Errorf("before the update: %+v", a)
	}
	for _, name := range []string{"openssl", "openssl-libs"} {
		p := facts.Pkg[name]
		p.Version = "1:3.0-9.el9"
		facts.Pkg[name] = p
	}
	after := shared.On(facts, now)
	if a := after.Answer(after.Host(facts), q); a.Outcome != Settled || a.Finding.Verdict != model.VerdictNotAffected {
		t.Errorf("after the update: %+v", a)
	}
	facts.Advisories.Packages = facts.Advisories.Packages[:1]
	silent := shared.On(facts, now)
	if a := silent.Answer(silent.Host(facts), q); a.Outcome == Settled {
		t.Errorf("the list is silent: %+v", a)
	}
}

func TestWhatTheMachineCannotKnowIsSaid(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	facts := machineFacts(now.AddDate(0, -8, 0))
	facts.Advisories.Pinned, facts.Advisories.Missing = "2023.5", []string{"ol9_uek"}
	var none *Data
	r := none.On(facts, now).Host(facts)
	expect(t, r, "2099-0001", "2099-0002", "")
	contains(t, "the report", strings.Join(r.Incomplete, "\n"), "from 2026-04-25", "held at the release 2023.5", "ol9_uek")
	facts.Advisories.Repos[0].Time = time.Time{}
	contains(t, "without a time", strings.Join(none.On(facts, now).Host(facts).Incomplete, "\n"), "how old")

	// No list: nothing is compared, and the report says so.
	facts.Advisories = nil
	facts.AddUnknown(model.UnknownAdvisories, "the package manager keeps no copy")
	r = none.On(facts, now).Host(facts)
	if len(r.Files) != 0 || len(r.clean) != 0 {
		t.Errorf("%+v", r)
	}
	contains(t, "without a list", strings.Join(r.Incomplete, "\n"), "there is no version data for ol 9.9", "has no answer", "keeps no copy")

	// A feed for the release goes before the list of the machine.
	facts = machineFacts(now)
	facts.OS = &model.OSFact{ID: "rhel", VersionID: "9.4"}
	if d := data(nil); d.On(facts, now) != d {
		t.Error("a distribution with rows of its own was asked")
	}
}

// A build of somebody else is not called clean by the list of the distribution.
func TestTheMachineSaysNothingAboutOtherVendors(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	facts := machineFacts(now)
	p := facts.Pkg["bash"]
	p.Version, p.Vendor = "9.9-1", "Somebody"
	facts.Pkg["bash"] = p
	var none *Data
	d := none.On(facts, now)
	if state := d.Host(facts).State("CVE-2099-0002", nil); state != Undetermined {
		t.Errorf("state %v", state)
	}
}
