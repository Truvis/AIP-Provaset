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
	`{"part":"kvm","needs":["KVM_GUEST"]}`,                             // 11: arch/x86/kernel/kvm.c is in the kernel, and the part kvm is another one
	`{"part":"memcontrol_v1","needs":["MEMCG_V1"],"unsure":true}`,      // 12: the file is new, and its code was in a file without a setting
	`{"needs":["BUFFER_HEAD"]}`,                                        // 13: the setting is new in a minor release of Red Hat
	`{"part":"amdgpu","needs":["DRM_AMDGPU"],"piece":["DRM_FP"]}`,      // 14: the same for a piece
	`{"needs":["ARM64"]}`,                                              // 15
	`{"part":"af_alg","needs":["CRYPTO_USER_API"]}`,                    // 16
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
	`{"ids":["2099-0014"],"rules":[11]}`,
	`{"ids":["2099-0015"],"rules":[12]}`,
	`{"ids":["2099-0016"],"rules":[13]}`,
	`{"ids":["2099-0017"],"rules":[14]}`,
	`{"ids":["2099-0018"],"rules":[15]}`,
	`{"ids":["2099-0019"],"rules":[16]}`,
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
	return &Machine{Loaded: set("amdgpu"), BuiltIn: set("ext4"), OnDisk: set("nf_tables", "sctp", "amdgpu", "cifs", "renamed", "kvm", "af_alg"), SameBuild: true, Blocked: func(p string) bool { return p == "sctp" }, Asks: &Asks{},
		Settings: map[string]byte{"X86": 'y', "NETFILTER": 'y', "NF_TABLES": 'm', "IP_SCTP": 'm', "DRM_AMDGPU": 'm', "DEBUG_FS": 'y', "BPF_SYSCALL": 'y', "CIFS": 'm', "KVM_GUEST": 'y', "BCACHE": 'n', "HSA_AMD_SVM": 'n', "CRYPTO_USER_API": 'm'}}
}

func TestJudge(t *testing.T) {
	m := testMap(t)
	proven, _ := m.TreeFor("debian", "linux", "6.12.90-2")
	other, _ := m.TreeFor("ubuntu", "linux", "6.12.0-1.1")
	redhat, _ := m.TreeFor("rhel", "kernel", "5.14.0-741.20.1.el9_9")
	older, _ := m.TreeFor("rhel", "kernel", "5.14.0-284.30.1.el9_2")
	change := func(f func(*Machine)) *Machine {
		k := machine()
		f(k)
		return k
	}
	next := proven.Compared(false) // a build whose rules nobody has held against those of the tree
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
		{"a piece that is off, in a loaded part", "0009", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"the same without a proof", "0009", other, machine(), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "amdgpu"}},
		{"another architecture", "0005", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"the part is not in this build", "0006", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "bcache"}},
		{"not proven for this distribution", "0006", other, machine(), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "bcache"}},
		{"another build lies on the disk", "0006", proven, change(func(k *Machine) { k.SameBuild = false }), model.Use{State: model.UseNotKnown, How: model.HowOtherBuild, Part: "bcache"}},
		{"the settings cannot be read", "0006", proven, change(func(k *Machine) { k.Settings = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "bcache"}},
		{"the list of the parts cannot be read", "0006", proven, change(func(k *Machine) { k.OnDisk = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "bcache"}},
		{"on the disk, and the lists are those of the next build", "0002", proven, change(func(k *Machine) { k.SameBuild = false }), model.Use{State: model.UseNotKnown, How: model.HowOtherBuild, Part: "nf_tables"}},
		{"built with it, and nobody could read whether it lies on the disk", "0002", proven, change(func(k *Machine) { k.OnDisk, k.Built = nil, set("nf_tables") }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"what an account can have loaded could not be read", "0002", proven, change(func(k *Machine) { k.Asks = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"what is loaded cannot be read", "0002", proven, change(func(k *Machine) { k.Loaded = nil }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"built in by a setting", "0007", proven, machine(), model.Use{State: model.UseNow, How: model.HowBuiltIn}},
		{"no file of a kernel", "0008", proven, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoKernel}},
		{"in two parts, one of them on the disk", "0010", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "nf_tables"}},
		{"a rule from another tree leads to the part by its name", "0012", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "cifs"}},
		{"such a rule proves nothing", "0012", proven, change(func(k *Machine) { k.OnDisk = set("nf_tables"); k.Settings["CIFS"] = 'n' }), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "cifs"}},
		{"such a rule without a setting that makes a part", "0012", proven, change(func(k *Machine) { delete(k.Settings, "CIFS") }), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "cifs"}},
		{"in the kernel itself, and a part on the disk has the same name", "0014", proven, machine(), model.Use{State: model.UseNow, How: model.HowBuiltIn, Part: "kvm"}},
		{"a new file with a new setting, and the code is in this kernel under an old one", "0015", proven, machine(), model.Use{State: model.UseNotKnown, How: model.HowNoData, Part: "memcontrol_v1"}},
		{"a setting that this minor release does not have", "0016", older, machine(), model.Use{State: model.UseNotKnown, How: model.HowNoData}},
		{"the same in the minor release of the tree", "0016", redhat, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"a setting that the older release names and has off", "0016", older, change(func(k *Machine) { k.Settings["BUFFER_HEAD"] = 'n' }), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"a new setting for a piece of a loaded part", "0017", older, machine(), model.Use{State: model.UseNow, How: model.HowLoaded, Part: "amdgpu"}},
		{"another architecture, which no configuration names", "0018", older, machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting}},
		{"the part is there although its setting is off: the rule is wrong", "0013", proven, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "renamed"}},
		{"in a package that is not installed", "0002", proven, change(func(k *Machine) { k.OnDisk, k.Built = set("sctp"), set("nf_tables") }), model.Use{State: model.UseNotInstalled, How: model.HowNoPackage, Part: "nf_tables"}},
		{"it has to be there and is not", "0002", proven, change(func(k *Machine) { k.OnDisk = set("sctp") }), model.Use{State: model.UseNotKnown, How: model.HowNoList, Part: "nf_tables"}},
		{"another rule can build the part into the next kernel", "0006", next, machine(), model.Use{State: model.UseNotKnown, How: model.HowNewBuild, Part: "bcache"}},
		{"or the piece", "0009", next, machine(), model.Use{State: model.UseNotKnown, How: model.HowNewBuild}},
		{"or the file that is in no kernel", "0008", next, machine(), model.Use{State: model.UseNotKnown, How: model.HowNewBuild}},
		{"or the part whose package is not installed", "0002", next, change(func(k *Machine) { k.OnDisk, k.Built = set("sctp"), set("nf_tables") }), model.Use{State: model.UseNotKnown, How: model.HowNewBuild, Part: "nf_tables"}},
		{"what is there is there in the next kernel too", "0002", next, machine(), model.Use{State: model.UseOnDisk, How: model.HowNotLoaded, Part: "nf_tables"}},
		{"the rules were compared", "0006", proven.Compared(true), machine(), model.Use{State: model.UseNotBuilt, How: model.HowNoSetting, Part: "bcache"}},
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
		"blocked": func(k *Machine) { k.Blocked = nil }, "build": func(k *Machine) { k.SameBuild = false }, "what it asks for": func(k *Machine) { k.Asks = nil },
	} {
		for n := range len(testPlaces) + 1 {
			id := fmt.Sprintf("CVE-2099-%04d", n+1)
			k := machine()
			blind(k)
			if with, without := m.Judge(id, proven, machine()), m.Judge(id, proven, k); without.State.Rank() < with.State.Rank() && !slices.Contains([]model.UseState{model.UseNow, model.UseNotKnown, model.UseCanStart}, without.State) {
				t.Errorf("without %s, %s is %s and not %s any more", name, id, without.State, with.State)
			}
		}
	}
}

// What an ordinary account can have loaded with a socket, a device or a namespace of its own is
// no part that waits for hardware.
func TestCanLoad(t *testing.T) {
	m := testMap(t)
	proven, _ := m.TreeFor("debian", "linux", "6.12.90-2")
	asks := func() *Asks {
		return &Asks{Names: []Ask{{"net-pf-38", "af_alg"}, {"crypto-sm3", "sm3_generic"}, {"net-pf-2-proto-132", "sctp"}, {"devname:fuse", "fuse"}, {"devname:uhid", "uhid"}, {"tty-ldisc-21", "n_gsm"},
			{"fs-cifs", "cifs"}, {"nfnetlink-subsys-10", "nf_tables"}, {"snd-seq-client-14", "snd_seq_dummy"}, {"raid5", "raid456"}, {"net-pf-31", "bluetooth"}, {"rtnl-link-vxlan", "vxlan"}},
			Needs: map[string][]string{"sctp": {"libcrc32c"}, "bluetooth": {"ecdh_generic"}, "vxlan": {"udp_tunnel"}, "raid456": {"async_pq"}}, Nodes: map[string]bool{"null": true, "fuse": true}, Disciplines: true, Namespaces: true}
	}
	all := []string{"af_alg", "algif_aead", "sm3_generic", "sctp", "libcrc32c", "fuse", "uhid", "n_gsm", "cifs", "nf_tables", "snd_seq_dummy", "raid456", "async_pq", "bluetooth", "ecdh_generic", "vxlan", "udp_tunnel", "sch_teql", "nls_utf8", "iwlwifi", "nhc_udp"}
	for what, c := range map[string]struct {
		change func(*Machine)
		want   []string
	}{
		"as it comes":                   {func(*Machine) {}, []string{"af_alg", "algif_aead", "sm3_generic", "sctp", "libcrc32c", "fuse", "n_gsm", "cifs", "nf_tables", "bluetooth", "ecdh_generic", "vxlan", "udp_tunnel", "sch_teql", "nls_utf8", "nhc_udp"}},
		"no namespaces for accounts":    {func(k *Machine) { k.Asks.Namespaces = false }, []string{"af_alg", "algif_aead", "sm3_generic", "sctp", "libcrc32c", "fuse", "n_gsm", "bluetooth", "ecdh_generic", "nhc_udp"}},
		"line disciplines are for root": {func(k *Machine) { k.Asks.Namespaces, k.Asks.Disciplines = false, false }, []string{"af_alg", "algif_aead", "sm3_generic", "sctp", "libcrc32c", "fuse", "bluetooth", "ecdh_generic", "nhc_udp"}},
		"a blocked part, and those that come with it alone": {func(k *Machine) {
			k.Asks.Namespaces = false
			k.Blocked = func(p string) bool { return p == "sctp" || p == "af_alg" }
		}, []string{"algif_aead", "fuse", "n_gsm", "bluetooth", "ecdh_generic", "nhc_udp"}},
		"a part on the blacklist is left out when it is asked for by another name": {func(k *Machine) {
			k.Asks.Namespaces = false
			k.Asks.Ignored = func(p string) bool { return p == "bluetooth" }
		}, []string{"af_alg", "algif_aead", "sm3_generic", "sctp", "libcrc32c", "fuse", "n_gsm", "nhc_udp"}},
	} {
		k := machine()
		k.OnDisk, k.Blocked, k.Asks = set(all...), nil, asks()
		c.change(k)
		var got []string
		for _, part := range all {
			if k.canLoad(part) == yes {
				got = append(got, part)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", what, got, c.want)
		}
	}
	k := machine()
	k.OnDisk, k.Asks = set("af_alg"), asks()
	if got := m.Judge("CVE-2099-0019", proven, k); got != (model.Use{State: model.UseCanStart, How: model.HowLoadable, Part: "af_alg"}) {
		t.Errorf("a part that every account can have loaded: %+v", got)
	}
	k.LoadingOff = true
	if got := m.Judge("CVE-2099-0019", proven, k); got.State != model.UseBlocked {
		t.Errorf("nothing is loaded any more: %+v", got)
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
