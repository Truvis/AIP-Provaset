package scan

import (
	"cmp"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
)

// The tables of this repository as they are: content/retired.json and the systems of
// devices in content/platforms.json.
func tables(t *testing.T) *model.Index {
	t.Helper()
	var idx model.Index
	for _, name := range []string{"retired.json", "platforms.json"} {
		raw, err := os.ReadFile("../../content/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &idx); err != nil {
			t.Fatal(err)
		}
	}
	return &idx
}

var numbered = regexp.MustCompile(`CVE-|[0-9]{4}-[0-9]{4,}[^-0-9]`)

// A device that announces a model without support gets one line. The line names no flaw,
// says neither "affected" nor "exposed", and counts as no found flaw.
func TestEveryRetiredModel(t *testing.T) {
	idx := tables(t)
	set := &content.Set{Rows: makerFiles(t, idx, makerFile("netscaler", "device", "netscaler", "", `{"package":"netscaler","undetermined":["2099-0001"]}`+"\n"))}
	for _, r := range idx.Retired {
		if r.Kind != model.RetiredModel {
			continue
		}
		for _, name := range r.Matches {
			asked(t, appliance(model.DeviceFact{System: "announced", Model: name, Read: model.ReadAnnounce}, ""))
			tr := scanDevice(t, set)
			if len(tr.Findings) != 1 || tr.Findings[0].ID != model.ModelEOLID || tr.Findings[0].Verdict != model.VerdictPotential || tr.RowData.CVEsAffected != 0 || tr.Counts.NotAffected != 0 {
				t.Errorf("%s: %+v, %+v", name, tr.Findings, tr.Counts)
				continue
			}
			f := tr.Findings[0]
			if text := f.Title + " " + strings.Join(f.Notes, " ") + " "; numbered.MatchString(text) || strings.Contains(text, "affected") || !strings.Contains(f.Title, "no security fixes") {
				t.Errorf("%s: %s", name, text)
			}
			if !slices.ContainsFunc(tr.Incomplete, func(s string) bool { return strings.Contains(s, "its flaws were not checked") }) {
				t.Errorf("%s: the report does not say that nothing was checked: %q", name, tr.Incomplete)
			}
		}
	}
	// Another hardware revision, a longer name and a name inside of another are other devices.
	for _, name := range []string{"DIR-820L rev B", "DIR-820", "DIR-605L", "DIR-300NRUB5", "DGN2200v4", "xDIR-645", "DNS-32"} {
		asked(t, appliance(model.DeviceFact{System: "announced", Model: name, Read: model.ReadAnnounce}, ""))
		if tr := scanDevice(t, set); len(tr.Findings) != 0 {
			t.Errorf("%s: %+v", name, tr.Findings)
		}
	}
}

// A device whose release gets no repairs any more: the flaws that no row decides are
// unknown, and one more line says that the support has ended.
func TestEveryEndedReleaseOfADevice(t *testing.T) {
	idx := tables(t)
	behind := map[string]string{"esxi": ".0-1234567", "vcenter": ".1-1234567", "fortios": ".9", "panos": ".3-h1", "netscaler": "-12.34", "bigip": ".5.4", "iosxe": ".4a", "gaia": " Take 12", "sma100": "10.2.1.14-75sv"}
	schemes := map[string]string{"esxi": "vsphere", "vcenter": "vsphere"}
	now, seen := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), map[string]int{}
	for _, p := range idx.Platforms {
		rest, ours := behind[p.Distro]
		if !ours {
			continue
		}
		version := p.Release + rest
		if p.Release == model.ReleaseAll {
			version = rest
		}
		set := &content.Set{Rows: makerFiles(t, idx, makerFile(p.Distro, "device", cmp.Or(schemes[p.Distro], p.Distro), "", `{"package":"`+p.Distro+`","undetermined":["2099-0001"]}`+"\n"))}
		asked(t, appliance(model.DeviceFact{System: p.Distro, Read: model.ReadSSH, Approved: true}, version))
		tr := scanDevice(t, set)
		last, err := time.Parse(time.DateOnly, p.EndOfSupport)
		if err != nil {
			t.Fatal(err)
		}
		ended := now.After(last.AddDate(0, 0, 1))
		var got []string
		for _, f := range tr.Findings {
			got = append(got, f.ID+" "+string(f.Verdict))
		}
		want := []string{"CVE-2099-0001 version_unknown"}
		if ended {
			want = append(want, "PLATFORM-EOL exposed")
			seen[p.Distro]++
		}
		if !slices.Equal(got, want) || tr.Counts.NotAffected != 0 {
			t.Errorf("%s %s: %v, %q", p.Distro, version, got, tr.Incomplete)
		}
	}
	for system := range behind {
		if seen[system] == 0 {
			t.Errorf("%s has no ended release in content/platforms.json", system)
		}
	}
}
