package windows

import (
	"slices"
	"strings"
	"testing"

	"provaset/internal/model"
)

// Rows as the real ones are: the first flaw has no build, because no update repairs it.
func settingsFile(t *testing.T) *File {
	t.Helper()
	f, err := Parse([]byte(`{"kind":"rows","schema_version":"1.2","distro":"windows-server","release":"2016","ecosystem":"windows","package_kind":"binary","feed":"cve-list","feed_time":"2026-12-25T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"x","line":"10.0.14393","months":{"10.0.14393.1480":"2017-07","10.0.14393.8246":"2025-07"}}
{"package":"windows-x64","fixed":{"10.0.14393.1480":["2017-8563"],"10.0.14393.8246":["2023-24932"]},"undetermined":["2013-3900"],"step":["2017-8563","2023-24932"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The three flaws that an update alone does not end, on a machine that has every update.
func TestTheSettingDecidesAfterTheUpdate(t *testing.T) {
	f := settingsFile(t)
	yes, no := model.Bool(true), model.Bool(false)
	machine := func(change func(*model.Facts)) *model.Facts {
		facts := &model.Facts{
			OS:         &model.OSFact{ID: "windows-server", VersionID: "2016", Installation: InstallServer, Arch: "x64", Edition: "ServerStandard", Build: "10.0.14393.8246", PrettyName: "Windows Server 2016"},
			WinUpdate:  &model.WinUpdateFact{KB: []model.WinKB{}, RestartDue: no, StartedBuild: "10.0.14393.8246", KernelFile: "10.0.14393.8246", LCUVersion: "10.0.14393.8246"},
			WinReg:     map[string]model.WinRegFact{"wintrust_padding_check": {Exists: true, Value: "1"}, "wintrust_padding_check_32": {Exists: true, Value: "1"}, "ldap_channel_binding": {Exists: true, Value: "2"}},
			WinRole:    map[string]model.WinRoleFact{"ad-ds": {Installed: true}},
			SecureBoot: &model.SecureBootFact{Enabled: yes, CA2011Revoked: yes},
		}
		change(facts)
		return facts
	}
	answers := func(r *Result) string {
		var out []string
		for _, h := range r.Affected {
			out = append(out, "affected "+strings.TrimPrefix(h.ID.String(), "CVE-"))
		}
		for _, o := range r.Unknown {
			out = append(out, "unknown "+strings.TrimPrefix(o.ID.String(), "CVE-"))
		}
		for _, id := range r.NotAffected {
			out = append(out, "good "+strings.TrimPrefix(id.String(), "CVE-"))
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	set := func(name, value string) func(*model.Facts) {
		return func(f *model.Facts) { f.WinReg[name] = model.WinRegFact{Exists: value != "", Value: value} }
	}
	proven := Rules{NumberFollowsRestart: []string{"windows-server 2016"}}
	for _, c := range []struct {
		name   string
		change func(*model.Facts)
		want   string
	}{
		{"everything is set", func(*model.Facts) {}, "good 2013-3900, good 2017-8563, good 2023-24932"},
		// CVE-2013-3900: both places, as a number or as text, and nothing but 1.
		{"no value at all", func(f *model.Facts) {
			set("wintrust_padding_check", "")(f)
			set("wintrust_padding_check_32", "")(f)
		}, "affected 2013-3900, good 2017-8563, good 2023-24932"},
		{"only the place for 64 bit", set("wintrust_padding_check_32", ""), "affected 2013-3900, good 2017-8563, good 2023-24932"},
		{"only the place for 32 bit", set("wintrust_padding_check", ""), "affected 2013-3900, good 2017-8563, good 2023-24932"},
		{"switched off again", set("wintrust_padding_check", "0"), "affected 2013-3900, good 2017-8563, good 2023-24932"},
		{"a value that Microsoft does not name", set("wintrust_padding_check", "2"), "good 2017-8563, good 2023-24932, unknown 2013-3900"},
		{"one place refused, the other set", func(f *model.Facts) { delete(f.WinReg, "wintrust_padding_check_32") }, "good 2017-8563, good 2023-24932, unknown 2013-3900"},
		{"one place refused, the other missing", func(f *model.Facts) {
			delete(f.WinReg, "wintrust_padding_check_32")
			set("wintrust_padding_check", "")(f)
		}, "affected 2013-3900, good 2017-8563, good 2023-24932"},
		// CVE-2017-8563: only 2 ends it, and only at a domain controller.
		{"no channel binding", set("ldap_channel_binding", ""), "affected 2017-8563, good 2013-3900, good 2023-24932"},
		{"channel binding off", set("ldap_channel_binding", "0"), "affected 2017-8563, good 2013-3900, good 2023-24932"},
		{"channel binding when supported", set("ldap_channel_binding", "1"), "good 2013-3900, good 2023-24932, unknown 2017-8563"},
		{"no domain controller", func(f *model.Facts) { f.WinRole["ad-ds"] = model.WinRoleFact{}; set("ldap_channel_binding", "")(f) }, "good 2013-3900, good 2023-24932, unknown 2017-8563"},
		{"the role is not known", func(f *model.Facts) { delete(f.WinRole, "ad-ds") }, "good 2013-3900, good 2023-24932, unknown 2017-8563"},
		// CVE-2023-24932.
		{"the certificate is not revoked", func(f *model.Facts) { f.SecureBoot.CA2011Revoked = no }, "affected 2023-24932, good 2013-3900, good 2017-8563"},
		{"an ordinary account may not see it", func(f *model.Facts) { f.SecureBoot.CA2011Revoked = nil }, "good 2013-3900, good 2017-8563, unknown 2023-24932"},
		{"no Secure Boot", func(f *model.Facts) { f.SecureBoot.Enabled = no }, "good 2013-3900, good 2017-8563, unknown 2023-24932"},
		// Without the update every setting is worth nothing, and the settings of the third flaw come with it.
		{"without the update", func(f *model.Facts) {
			f.OS.Build, f.WinUpdate.StartedBuild, f.WinUpdate.KernelFile, f.WinUpdate.LCUVersion = "10.0.14393.1066", "10.0.14393.1066", "10.0.14393.1066", "10.0.14393.1066"
		}, "affected 2017-8563, affected 2023-24932, good 2013-3900"},
	} {
		facts := machine(c.change)
		if got := answers(Decide(f, facts, proven)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
		// Until test W5 has run nothing is called good.
		r := Decide(f, facts, Proven)
		if len(r.NotAffected) > 0 || strings.Count(c.want, "good") != r.Held {
			t.Errorf("%s: %d not affected, %d held back", c.name, len(r.NotAffected), r.Held)
		}
	}

	facts := machine(func(f *model.Facts) {
		set("wintrust_padding_check_32", "")(f)
		f.SecureBoot.CA2011Revoked = nil
		f.AddUnknown("secureboot.ca2011_revoked", "the machine refused the answer to an ordinary account")
	})
	found := f.Findings(Decide(f, facts, Proven), facts.OS)
	if len(found) != 2 {
		t.Fatalf("%d findings", len(found))
	}
	notes := strings.Join(found[0].Notes, "\n")
	if found[0].ID != "CVE-2013-3900" || found[0].Basis != model.BasisConditionMet || found[0].FixedVersion != "" || !strings.Contains(notes, "is not switched on in the settings for 32 bit") || !strings.Contains(notes, "no update ends it") ||
		!slices.ContainsFunc(found[0].Evidence, func(e model.FactValue) bool { return e.Path == "winreg.wintrust_padding_check_32" }) {
		t.Errorf("%+v", found[0])
	}
	if notes := strings.Join(found[1].Notes, "\n"); !strings.Contains(notes, "refused the answer to an ordinary account") {
		t.Error(notes)
	}
}
