package engine

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
	"provaset/internal/scan"
	"provaset/internal/vercmp"
)

// world makes version data and machines by chance. The numbers are the same in every
// run.
type world struct{ *rand.Rand }

func (w world) one(list ...string) string { return list[w.IntN(len(list))] }

const worldIDs = 14

// files is the version data of some releases. Each package of a release has every CVE
// in at most one list.
func (w world) files() map[string][]string {
	out := map[string][]string{}
	add := func(name string, packages []string, versions []string) {
		var lines []string
		for _, p := range packages {
			if w.IntN(4) == 0 {
				continue
			}
			module := ""
			if at := strings.IndexByte(p, '/'); at > 0 {
				p, module = p[:at], `,"module":"`+p[at+1:]+`"`
			}
			lists := map[string][]string{}
			for i := range worldIDs {
				id := fmt.Sprintf(`"2099-%04d"`, i+1)
				if kind := w.IntN(12); kind < 5 {
					k := []string{"fixed", "unfixed", "undetermined", "not_affected", "ranges"}[kind]
					lists[k] = append(lists[k], id)
				}
			}
			line := `{"package":"` + p + `"` + module
			for _, k := range []string{"fixed", "unfixed", "undetermined", "not_affected", "ranges"} {
				ids := strings.Join(lists[k], ",")
				switch {
				case ids == "":
				case k == "fixed":
					line += `,"fixed":{"` + versions[1+w.IntN(len(versions)-1)] + `":[` + ids + `]}`
				case k == "ranges":
					line += `,"ranges":[{"introduced":"` + versions[1] + `","fixed":"` + versions[2] + `","ids":[` + ids + `]}]`
				default:
					line += `,"` + k + `":[` + ids + `]`
				}
			}
			if len(lists) > 0 {
				lines = append(lines, line+"}")
			}
		}
		if len(lines) > 0 {
			out[name] = lines
		}
	}
	deb := []string{"1.0-1", "1.1-1", "1.2-1", "1.3-1"}
	add("debian 11", []string{"linux", "openssl", "python3.9"}, deb)
	add("debian 12", []string{"linux", "openssl", "python3.11"}, deb)
	add("debian 13", []string{"linux", "openssl", "python3.13"}, deb)
	rpm := []string{"0:1.0-1.el9", "0:1.1-1.el9", "0:1.2-1.el9", "0:1.3-1.el9"}
	add("rhel 9", []string{"kernel", "nodejs", "nodejs/nodejs:18", "nodejs/nodejs:20", "openssl"}, rpm)
	return out
}

func (w world) facts() *model.Facts {
	f := &model.Facts{Pkg: map[string]model.PkgFact{}, Unknown: []model.UnknownFact{}}
	if w.IntN(3) > 0 {
		release := w.one("11", "12", "13")
		f.OS = &model.OSFact{ID: "debian", VersionID: release}
		put := func(name, source string) model.PkgFact {
			p := model.PkgFact{Version: w.one("1.0-1", "1.1-1", "1.2-1", "1.3-1", "1.3-1+acme1"), Source: source, Manager: model.ManagerDpkg, Arch: "amd64"}
			if w.IntN(8) == 0 {
				p.Vendor = "Acme"
			}
			f.Pkg[name] = p
			return p
		}
		put("base-files", "base-files")
		for _, x := range [][2]string{{"libssl3", "openssl"}, {"openssl", "openssl"}, {"python3.9", "python3.9"}, {"python3.11", "python3.11"}, {"python3.13", "python3.13"}} {
			if w.IntN(3) == 0 {
				put(x[0], x[1])
			}
		}
		if w.IntN(2) == 0 {
			old, new := "linux-image-6.1.0-1-amd64", "linux-image-6.1.0-2-amd64"
			var there []string
			for _, name := range []string{old, new} {
				if w.IntN(3) > 0 {
					put(name, "linux")
					there = append(there, name)
				}
			}
			switch k := w.IntN(5); {
			case k == 0:
				f.Kernel = &model.KernelFact{Release: "6.9.1-custom"}
			case k == 1 || len(there) == 0:
				f.Unknown = append(f.Unknown, model.UnknownFact{Path: "kernel", Reason: "permission denied"})
			default:
				// Debian replaces a kernel by a newer build of the same name, and an old one
				// can run on after its package is gone.
				name := there[w.IntN(len(there))]
				yes := true
				f.Kernel = &model.KernelFact{Release: strings.TrimPrefix(name, "linux-image-"), Package: name, PackageVersion: w.one("1.0-1", f.Pkg[name].Version, f.Pkg[name].Version)}
				if f.Kernel.PackageVersion != f.Pkg[name].Version {
					f.Kernel.NewerInstalled = &yes
				}
			}
		}
		return f
	}
	f.OS = &model.OSFact{ID: "rhel", VersionID: w.one("9", "9.4", "8.10")}
	f.Pkg["bash"] = model.PkgFact{Version: "0:5.1-1.el9", Source: "bash", Manager: model.ManagerRPM, Vendor: "Red Hat, Inc."}
	version := func() string { return w.one("0:1.0-1.el9", "0:1.1-1.el9", "0:1.2-1.el9", "0:1.3-1.el9") }
	if w.IntN(2) == 0 {
		f.Pkg["openssl-libs"] = model.PkgFact{Version: version(), Source: "openssl", Manager: model.ManagerRPM, Vendor: w.one("Red Hat, Inc.", "Red Hat, Inc.", "Acme", model.NoVendor)}
	}
	if w.IntN(2) == 0 {
		p := model.PkgFact{Version: version(), Source: "nodejs", Module: w.one("", "nodejs:18", "nodejs:20", "nodejs:22"), Manager: model.ManagerRPM, Vendor: "Red Hat, Inc."}
		if p.Module != "" || w.IntN(6) == 0 { // the build of a stream says so also when its label is gone
			p.Version = strings.Replace(p.Version, ".el9", ".module+el9.4.0+22195+c221878e", 1)
		}
		f.Pkg["nodejs"] = p
	}
	return f
}

// TestTheQuickAnswerKnowsNoMore holds the page of a CVE, which answers from the store,
// against the answer from the facts, for version data and machines that are made by
// chance: when the page says that a machine does not have the flaw, the code of the
// scan says so too (docs/CONSOLE_NEXT.md M16).
func TestTheQuickAnswerKnowsNoMore(t *testing.T) {
	w := world{rand.New(rand.NewPCG(20261226, 1))}
	bad, clear, unsure := map[string]int{}, 0, 0
	for round := range 100 {
		old, now := feedSet(t, 1, w.files()), feedSet(t, 2, w.files())
		c := &Content{now: func() time.Time { return start }}
		c.active.Store(newActiveSet(now, start, nil))
		before, after := scan.NewExplainer(old, false), scan.NewExplainer(now, false)
		for range 12 {
			facts := w.facts()
			for i := range worldIDs {
				id := fmt.Sprintf("CVE-2099-%04d", i+1)
				flaw, _ := c.Flaw(id)
				for version, set := range map[int64]*scan.Explainer{1: before, 2: after} {
					scanned := old
					if version == 2 {
						scanned = now
					}
					// What the scan with that content has stored.
					host := scanned.Rows.Host(facts)
					row := core.CVEMachineRow{Kind: core.AccessSSH, Platform: strings.TrimSpace(facts.OS.ID + " " + facts.OS.VersionID), LastGoodScanAt: start, ContentVersion: version, NotComparedN: len(host.NotChecked), NotCompared: host.NotChecked}
					for _, p := range inventoryOf(facts).Packages {
						if slices.Contains(flaw.Sources(), p.Name) || slices.Contains(flaw.Sources(), p.Source) {
							row.Installed = append(row.Installed, p)
						}
					}
					was, err := set.Explain(t.Context(), facts, id)
					no(t, err)
					if f := was.Finding; f != nil && f.Verdict != model.VerdictNotAffected && f.Verdict != model.VerdictNotApplicable {
						row.Finding = &core.Finding{State: core.FindingOpen, Verdict: f.Verdict, Origin: core.OriginFeed, Package: f.Package, InstalledVersion: f.InstalledVersion, FixedVersion: f.FixedVersion}
					}
					got := flaw.AnswerFor(row, 2, vercmp.Compare, start)
					if got.Mark != model.MarkHasNot {
						continue
					}
					if got.Unsure() != "" {
						unsure++
						continue // ReadCVE asks the facts
					}
					clear++
					sure, err := after.Explain(t.Context(), facts, id)
					no(t, err)
					if sure.Mark == model.MarkHasNot {
						continue
					}
					key := fmt.Sprintf("content of the scan %v, %s, %s against %s", version == 2, facts.OS.ID, got.Answer, sure.Answer)
					if bad[key]++; bad[key] == 1 {
						t.Errorf("round %d, %s: %s\n  quick: %s %s %s %s\n  sure: %s\n  packages %+v, kernel %+v\n  statements %+v\n  not compared %+v", round, id, key, got.Reason, got.Package, got.Installed, got.Fixed, sure.Sentence, row.Installed, facts.Kernel, flaw.Statements, host.NotChecked)
					}
				}
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(bad)) {
		t.Errorf("%5d times: %s", bad[k], k)
	}
	if clear < 1500 || unsure < 1500 {
		t.Errorf("%d answers were clear and %d unsure: the machines are not of every kind", clear, unsure)
	}
}

// TestAFlawIsKept: the second question about a CVE searches nothing, other content answers anew,
// and whoever changes an answer changes only the own one.
func TestAFlawIsKept(t *testing.T) {
	w := world{rand.New(rand.NewPCG(20270102, 7))}
	c := &Content{now: func() time.Time { return start }}
	first := newActiveSet(feedSet(t, 1, w.files()), start, nil)
	c.active.Store(first)
	before := map[string]core.Flaw{}
	for i := range worldIDs {
		id := fmt.Sprintf("CVE-2099-%04d", i+1)
		f, _ := c.Flaw(id)
		want, _ := first.flaw(id)
		if !reflect.DeepEqual(f, want) {
			t.Fatalf("%s: %+v, want %+v", id, f, want)
		}
		before[id] = f
		_ = append(f.Statements, core.FlawStatement{})
	}
	first.set = nil // whoever searches now ends the test
	for id, want := range before {
		if f, _ := c.Flaw(id); !reflect.DeepEqual(f, want) {
			t.Errorf("%s the second time: %+v, want %+v", id, f, want)
		}
	}
	c.active.Store(newActiveSet(feedSet(t, 2, map[string][]string{}), start, nil))
	for id := range before {
		if f, ok := c.Flaw(id); ok || len(f.Statements) > 0 {
			t.Errorf("%s has the answer of the content before: %+v", id, f)
		}
	}
	// It does not grow with everything that somebody looks at.
	for i := range 3 * keptFlaws {
		c.Flaw(fmt.Sprintf("CVE-2098-%04d", i+1))
	}
	if n := len(c.active.Load().flaws.byID); n != keptFlaws {
		t.Errorf("%d are kept, want %d", n, keptFlaws)
	}
}
