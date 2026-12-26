package kernelparts

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
	"provaset/schema"
)

const testHeader = `{"kind":"kernel","schema_version":"1.0","feed":"kernel-cna","feed_time":"2026-12-24T00:00:00Z","url":"https://www.cve.org/CVERecord?id={id}","licence":"CVE Terms of Use","trees":[` +
	`{"name":"6.1","version":"6.1.196","checked":[{"distro":"debian","release":"12","build":"6.1.176-1","parts":4022,"named":4021,"denied":0}]},` +
	`{"name":"6.12","version":"6.12.123","checked":[{"distro":"debian","release":"13","build":"6.12.117-1","parts":4230,"named":4226,"denied":0}]},` +
	`{"name":"7.4","version":"7.4","checked":[]},` +
	`{"name":"el9","version":"5.14.0-741.38.1.el9_9","checked":[{"distro":"rhel","release":"9","build":"5.14.0-741.38.1.el9_9","parts":2409,"named":2394,"denied":0}]}],"rules":%d}`

var testRules = []string{
	`{}`, // 0: every kernel has it
	`{"part":"nf_tables","needs":["NETFILTER","NF_TABLES"]}`,           // 1
	`{"part":"sctp","needs":["IP_SCTP"]}`,                              // 2
	`{"part":"amdgpu","needs":["DRM_AMDGPU"],"piece":["DEBUG_FS"]}`,    // 3
	`{"needs":["ARM64"],"unsure":true}`,                                // 4
	`{"part":"bcache","needs":["BCACHE"]}`,                             // 5
	`{"needs":["BPF_SYSCALL"]}`,                                        // 6
	`{"unsure":true}`,                                                  // 7
	`{"part":"amdgpu","needs":["DRM_AMDGPU"],"piece":["HSA_AMD_SVM"]}`, // 8
	`{"part":"cifs","needs":["CIFS"],"unsure":true}`,                   // 9
	`{"part":"renamed","needs":["OLD_NAME"]}`,                          // 10
}

var testPlaces = []string{
	`{"ids":["2099-0001"],"rules":[0]}`,
	`{"ids":["2099-0002"],"rules":[1]}`,
	`{"ids":["2099-0003"],"rules":[2]}`,
	`{"ids":["2099-0004"],"rules":[3]}`,
	`{"ids":["2099-0005"],"rules":[4]}`,
	`{"ids":["2099-0006"],"rules":[5],"else":[{"trees":[0,2],"rules":[7]}]}`,
	`{"ids":["2099-0007"],"rules":[6]}`,
	`{"ids":["2099-0008"],"rules":[]}`,
	`{"ids":["2099-0009"],"rules":[8]}`,
	`{"ids":["2099-0010","2099-0011"],"rules":[1,5]}`,
	`{"ids":["2099-0012"],"rules":[9]}`,
	`{"ids":["2099-0013"],"rules":[10]}`,
}

func testFile(rules, places []string) []byte {
	return []byte(fmt.Sprintf(testHeader, len(rules)) + "\n" + strings.Join(slices.Concat(rules, places), "\n") + "\n")
}

func entryOf(raw []byte) model.Bundle {
	return model.Bundle{Kind: model.BundleKernel, Path: "kernel.jsonl.gz", Feed: "kernel-cna", FeedTime: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
		URL: "https://www.cve.org/CVERecord?id={id}", Licence: "CVE Terms of Use", Records: bytes.Count(raw, []byte{'\n'}) - 1}
}

func testMap(t *testing.T) *Map {
	t.Helper()
	raw := testFile(testRules, testPlaces)
	m, err := Parse(entryOf(raw), raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The lines of the tests are lines that the schema allows, so that the pipeline and the
// engine speak about one form.
func TestLinesFitTheSchema(t *testing.T) {
	raw := testFile(testRules, testPlaces)
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		ref := schema.BundleID + "#/$defs/kernel_place"
		if i == 0 {
			ref = schema.BundleID + "#/$defs/kernel_header"
		} else if i <= len(testRules) {
			ref = schema.BundleID + "#/$defs/kernel_rule"
		}
		if err := schema.Validate(ref, []byte(line)); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
}

func TestTreeFor(t *testing.T) {
	m := testMap(t)
	for _, c := range []struct {
		distro, source, version, tree string
		proven                        bool
	}{
		{"debian", "linux", "6.12.90-2", "6.12", true},
		{"debian", "linux-6.12", "6.12.90-2~deb12u1", "6.12", true},
		{"debian", "linux", "6.1.176-1", "6.1", true},
		{"ubuntu", "linux", "6.12.0-1.1", "6.12", false}, // nobody held the rules against a build of Ubuntu
		{"debian", "linux", "6.5.13-1", "6.12", false},   // the next newer one
		{"debian", "linux", "5.10.223-1", "6.1", false},
		{"debian", "linux", "8.1.1-1", "7.4", false},
		{"rocky", "kernel", "5.14.0-427.13.1.el9_4", "el9", true},
		{"almalinux", "kernel-rt", "5.14.0-70.13.1.rt21.83.el9_0", "el9", true},
		{"ol", "kernel-uek", "6.12.0-100.28.2.el9uek", "6.12", false},
		{"rhel", "kernel", "4.18.0-553.el8_10", "6.1", false},
	} {
		p, ok := m.TreeFor(c.distro, c.source, c.version)
		if !ok || p.Tree.Name != c.tree || p.Proven != c.proven {
			t.Errorf("%s %s %s: %v %q proven %v, want %q %v", c.distro, c.source, c.version, ok, p.Tree.Name, p.Proven, c.tree, c.proven)
		}
	}
	if _, ok := m.TreeFor("debian", "linux", "strange"); ok {
		t.Error("a version without a series has a tree")
	}
	if _, ok := (*Map)(nil).TreeFor("debian", "linux", "6.12.90-2"); ok {
		t.Error("content without the file has a tree")
	}
}

func set(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func machine() *Machine {
	return &Machine{Loaded: set("amdgpu"), BuiltIn: set("ext4"), OnDisk: set("nf_tables", "sctp", "amdgpu", "cifs", "renamed"), SameBuild: true, Blocked: func(p string) bool { return p == "sctp" },
		Settings: map[string]byte{"NETFILTER": 'y', "NF_TABLES": 'm', "IP_SCTP": 'm', "DRM_AMDGPU": 'm', "DEBUG_FS": 'y', "BPF_SYSCALL": 'y', "CIFS": 'm'}}
}

func TestJudge(t *testing.T) {
	m := testMap(t)
	proven, _ := m.TreeFor("debian", "linux", "6.12.90-2")
	other, _ := m.TreeFor("ubuntu", "linux", "6.12.0-1.1")
	change := func(f func(*Machine)) *Machine {
		k := machine()
		f(k)
		return k
	}
	for _, c := range []struct {
		what, id string
		at       Place
		k        *Machine
		want     model.Use
	}{
		{"built into every kernel", "0001", proven, machine(), model.Use{State: model.UseNow, How: model.HowBuiltIn}},
		{"built into every kernel, and the machine tells nothing", "0001", proven, &Machine{}, model.Use{State: model.UseNow, How: model.HowBuiltIn}},
		{"on the disk", "0002", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "nf_tables"}},
		{"loaded", "0002", proven, change(func(k *Machine) { k.Loaded = set("nf_tables") }), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "nf_tables"}},
		{"blocked", "0003", proven, machine(), model.Use{State: model.UseBlocked, How: model.HowBlocked, Part: "sctp"}},
		{"blocked and loaded all the same", "0003", proven, change(func(k *Machine) { k.Loaded = set("sctp") }), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "sctp"}},
		{"nothing can be loaded any more", "0002", proven, change(func(k *Machine) { k.LoadingOff = true }), model.Use{State: model.UseBlocked, How: model.HowLoadingOff, Part: "nf_tables"}},
		{"a piece that is on, in a loaded part", "0004", proven, machine(), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "amdgpu"}},
		{"a piece that is off, in a loaded part", "0009", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "amdgpu"}},
		{"the same without a proof", "0009", other, machine(), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "amdgpu"}},
		{"another architecture", "0005", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"the part is not in this build", "0006", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "bcache"}},
		{"not proven for this distribution", "0006", other, machine(), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "bcache"}},
		{"another build lies on the disk", "0006", proven, change(func(k *Machine) { k.SameBuild = false }), model.Use{State: model.UseNotKnown, How: model.HowOtherBuild, Part: "bcache"}},
		{"the settings cannot be read", "0006", proven, change(func(k *Machine) { k.Settings = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "bcache"}},
		{"the list of the parts cannot be read", "0006", proven, change(func(k *Machine) { k.OnDisk = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "bcache"}},
		{"what is loaded cannot be read", "0002", proven, change(func(k *Machine) { k.Loaded = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"built in by a setting", "0007", proven, machine(), model.Use{State: model.UseNow, How: model.HowBuiltIn}},
		{"no file of a kernel", "0008", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoKernel}},
		{"in two parts, one of them on the disk", "0010", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "nf_tables"}},
		{"a rule from another tree leads to the part by its name", "0012", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "cifs"}},
		{"such a rule proves nothing", "0012", proven, change(func(k *Machine) { k.OnDisk = set("nf_tables"); delete(k.Settings, "CIFS") }), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "cifs"}},
		{"the part is there although its setting is off: the rule is wrong", "0013", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "renamed"}},
		{"in a package that is not installed", "0002", proven, change(func(k *Machine) { k.OnDisk, k.Built = set("sctp"), set("nf_tables") }), model.Use{State: model.UseNotInstalled, How: model.HowNoPackage, Part: "nf_tables"}},
		{"it has to be there and is not", "0002", proven, change(func(k *Machine) { k.OnDisk = set("sctp") }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"a flaw that the file does not have", "9999", proven, machine(), model.Use{State: model.UseNotKnown, How: model.HowNoData}},
	} {
		if got := m.Judge("CVE-2099-"+c.id, c.at, c.k); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.what, got, c.want)
		}
	}
	if !m.Missing("CVE-2099-0002", proven, change(func(k *Machine) { k.OnDisk = set("sctp") })) || m.Missing("CVE-2099-0002", proven, machine()) || m.Missing("CVE-2099-0006", proven, machine()) {
		t.Error("when the list of what was built is worth reading")
	}
}

// What nobody could read never makes a flaw less urgent, whatever is missing.
func TestUnreadNeverHelps(t *testing.T) {
	m := testMap(t)
	proven, _ := m.TreeFor("debian", "linux", "6.12.90-2")
	for name, blind := range map[string]func(*Machine){
		"loaded": func(k *Machine) { k.Loaded = nil }, "built in": func(k *Machine) { k.BuiltIn = nil }, "on the disk": func(k *Machine) { k.OnDisk = nil }, "settings": func(k *Machine) { k.Settings = nil },
		"blocked": func(k *Machine) { k.Blocked = nil }, "build": func(k *Machine) { k.SameBuild = false },
	} {
		for n := range 13 {
			id := fmt.Sprintf("CVE-2099-%04d", n+1)
			k := machine()
			blind(k)
			if with, without := m.Judge(id, proven, machine()), m.Judge(id, proven, k); without.State.Rank() < with.State.Rank() && !without.State.Counts() {
				t.Errorf("without %s, %s is %s and not %s any more", name, id, without.State, with.State)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	good := testFile(testRules, testPlaces)
	for name, change := range map[string]func(string) string{
		"no line feed at the end": func(s string) string { return strings.TrimSuffix(s, "\n") },
		"another version":         func(s string) string { return strings.Replace(s, `"1.0"`, `"1.1"`, 1) },
		"another feed":            func(s string) string { return strings.Replace(s, "kernel-cna", "other", 1) },
		"an unknown member": func(s string) string {
			return strings.Replace(s, `{"needs":["BPF_SYSCALL"]}`, `{"needs":["BPF_SYSCALL"],"x":1}`, 1)
		},
		"a name with a blank": func(s string) string { return strings.Replace(s, `"sctp"`, `"sc tp"`, 1) },
		"a rule that is not there": func(s string) string {
			return strings.Replace(s, `{"ids":["2099-0001"],"rules":[0]}`, `{"ids":["2099-0001"],"rules":[99]}`, 1)
		},
		"a negative rule":          func(s string) string { return strings.Replace(s, `"rules":[0]}`, `"rules":[-1]}`, 1) },
		"a tree that is not there": func(s string) string { return strings.Replace(s, `"trees":[0,2]`, `"trees":[0,4]`, 1) },
		"a tree twice":             func(s string) string { return strings.Replace(s, `"trees":[0,2]`, `"trees":[0,0]`, 1) },
		"a flaw twice":             func(s string) string { return strings.Replace(s, "2099-0002", "2099-0001", 1) },
		"no id":                    func(s string) string { return strings.Replace(s, `["2099-0001"]`, `[]`, 1) },
		"a line less":              func(s string) string { return strings.Replace(s, testPlaces[3]+"\n", "", 1) },
		"two trees of one name":    func(s string) string { return strings.Replace(s, `"name":"7.4"`, `"name":"6.1"`, 1) },
		"nothing":                  func(string) string { return "" },
	} {
		if _, err := Parse(entryOf(good), []byte(change(string(good)))); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	raw := testFile(testRules, testPlaces)
	f.Add(raw)
	f.Fuzz(func(t *testing.T, data []byte) {
		entry := entryOf(raw)
		entry.Records = bytes.Count(data, []byte{'\n'}) - 1
		m, err := Parse(entry, data)
		if err != nil {
			return
		}
		for i := range m.Trees {
			m.Judge("CVE-2099-0002", m.at(i, "debian"), machine())
		}
	})
}
