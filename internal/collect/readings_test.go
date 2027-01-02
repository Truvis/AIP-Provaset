package collect

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"provaset/internal/applies"
	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

func asking(fact string, more ...string) applies.Ask {
	a := applies.Ask{Fact: fact}
	switch fact {
	case applies.FactSysctl:
		a.Key = more[0]
	case applies.FactMounts, applies.FactRights, applies.FactDiskOptions, applies.FactApplets:
		a.Names = more
	default:
		if len(more) > 0 {
			a.Name = more[0]
		}
	}
	return a
}

// readings asks a scripted machine.
func readings(t *testing.T, facts *model.Facts, kernel *kernelparts.Machine, answers []scriptedAnswer, asks ...applies.Ask) map[string]model.Reading {
	t.Helper()
	for _, a := range asks {
		if err := a.Check(); err != nil {
			t.Fatal(err)
		}
	}
	if facts == nil {
		facts = debianWith()
	}
	answers = append(slices.Clone(answers), wholeMachine, scriptedAnswer{pattern: `-path /proc/\*/ns/net`, out: "4026531840\n4026531840\n"})
	out := Readings(context.Background(), newScript(answers...), facts, &model.RunningFact{Complete: true}, kernel, asks)
	for _, a := range asks {
		if r, ok := out[a.Reading()]; !ok || len(r.Values) == 0 && r.Unread == "" {
			t.Errorf("%s has no answer: %+v", a.Reading(), r)
		}
	}
	return out
}

var wholeMachine = scriptedAnswer{pattern: `^find /proc/self/ns/pid`, out: "4026531836\n4026531837\n"}

func one(r model.Reading) string {
	if len(r.Values) == 0 {
		return "?"
	}
	return strings.Join(r.Values, "+")
}

func status(uid string) scriptedAnswer {
	return scriptedAnswer{pattern: `^head .*/proc/self/status`, out: "==> /proc/self/status <==\nName:\thead\nUid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"}
}

// The value that runs is read, and not the one in a file below /etc. What cannot be read is no
// value, also when the answer stops in the middle.
func TestReadSysctl(t *testing.T) {
	a, b := asking(applies.FactSysctl, "kernel.unprivileged_bpf_disabled"), asking(applies.FactSysctl, "kernel.perf_event_paranoid")
	got := readings(t, nil, nil, []scriptedAnswer{{pattern: `^head `, out: "==> /proc/self/status <==\nUid:\t0\t0\t0\t0\n\n==> /proc/sys/kernel/unprivileged_bpf_disabled <==\n0\n"}}, a, b)
	if v := one(got[a.Reading()]); v != "0" {
		t.Errorf("bpf: %s", v)
	}
	if v := one(got[b.Reading()]); v != "?" {
		t.Errorf("a setting that the machine did not tell: %s", v)
	}
}

// A service or a container can have mounted what process 1 does not see, and an ordinary
// account is not told.
func TestReadMounts(t *testing.T) {
	btrfs := asking(applies.FactMounts, "btrfs")
	usual := "m /dev/vda1 / ext4 rw,relatime\nm - - proc -\n"
	fstab := scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "f ext4 defaults\n> /etc/fstab 0\n"}
	for _, c := range []struct {
		what, mounts, uid string
		fstab             scriptedAnswer
		pkg               string
		want              string
	}{
		{"none", usual + "end 0\n", "0", fstab, "", "none"},
		{"in a container", usual + "m /dev/vdb /data btrfs rw\nend 0\n", "0", fstab, "", "mounted"},
		{"an account that may not look everywhere", usual + "end 120\n", "1000", fstab, "", "?"},
		{"a process that ended meanwhile", usual + "end 1\n", "0", fstab, "", "none"},
		{"cut off", usual, "0", fstab, "", "?"},
		{"nothing at all", "end 0\n", "0", fstab, "", "?"},
		{"a line for users", usual + "end 0\n", "0", scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "f btrfs noauto,user\n> /etc/fstab 0\n"}, "", "by a user"},
		{"any type for users", usual + "end 0\n", "0", scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "f auto noauto,users\n> /etc/fstab 0\n"}, "", "by a user"},
		{"at the first look", usual + "end 0\n", "0", scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "f btrfs noauto,x-systemd.automount\n> /etc/fstab 0\n"}, "", "on demand"},
		{"fstab cannot be read", usual + "end 0\n", "0", scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "> /etc/fstab -1\n"}, "", "?"},
		{"udisks2 mounts for a person", usual + "end 0\n", "0", fstab, "udisks2", "by a user"},
	} {
		facts := debianWith()
		if c.pkg != "" {
			facts = debianWith(c.pkg)
		}
		got := readings(t, facts, nil, []scriptedAnswer{status(c.uid), {pattern: `-name mounts -exec awk`, out: c.mounts}, c.fstab}, btrfs)
		if v := one(got[btrfs.Reading()]); v != c.want {
			t.Errorf("%s: %s, want %s (%+v)", c.what, v, c.want, got[btrfs.Reading()])
		}
	}
}

// A setting below net is that of one network. A container with a network of its own begins with
// the value of the kernel, whatever this one says.
func TestReadNetworkSettings(t *testing.T) {
	mptcp, v6 := asking(applies.FactSysctl, "net.mptcp.enabled"), asking(applies.FactSysctl, "net.ipv6.conf.all.disable_ipv6")
	values := func(uid string) scriptedAnswer {
		return scriptedAnswer{pattern: `^head `, out: "==> /proc/self/status <==\nUid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n\n==> /proc/sys/net/ipv6/conf/all/disable_ipv6 <==\n1\n\n==> /proc/sys/net/mptcp/enabled <==\n0\n"}
	}
	networks := func(out string) scriptedAnswer { return scriptedAnswer{pattern: `-path /proc/\*/ns/net`, out: out} }
	cards := func(out string) scriptedAnswer { return scriptedAnswer{pattern: `-name disable_ipv6`, out: out} }
	for _, c := range []struct {
		what, uid, networks, cards string
		stat                       scriptedAnswer
		mptcp, v6                  string
	}{
		{"one network", "0", "7\n7\n7\n", "1\n1\n1\n1\n", wholeMachine, "0", "1"},
		{"a card that was switched on again", "0", "7\n7\n", "1\n1\n1\n0\n", wholeMachine, "0", "0+1"},
		{"a container with its own network", "0", "7\n8\n", "1\n1\n1\n", wholeMachine, "0+another network", "1+another network"},
		{"an account that may not look", "1000", "", "1\n1\n1\n", wholeMachine, "0+another network", "1+another network"},
		{"nobody said which networks there are", "0", "", "1\n1\n1\n", wholeMachine, "0+another network", "1+another network"},
		{"inside of a container", "0", "7\n", "1\n1\n1\n", scriptedAnswer{pattern: `^find /proc/self/ns/pid`, out: "4026532201\n4026531837\n"}, "0+another network", "1+another network"},
		{"no list of cards", "0", "7\n", "", wholeMachine, "0", "?"},
	} {
		got := readings(t, nil, nil, []scriptedAnswer{values(c.uid), networks(c.networks), cards(c.cards), c.stat}, mptcp, v6)
		if a, b := one(got[mptcp.Reading()]), one(got[v6.Reading()]); a != c.mptcp || b != c.v6 {
			t.Errorf("%s: %s and %s, want %s and %s", c.what, a, b, c.mptcp, c.v6)
		}
	}
}

// Inside of a container "nobody has it" is true for the container alone.
func TestReadInsideAContainer(t *testing.T) {
	asks := []applies.Ask{asking(applies.FactRights, "CAP_BPF"), asking(applies.FactMounts, "btrfs"), asking(applies.FactDevices, "sound"), asking(applies.FactFileMode, "tracing")}
	answers := []scriptedAnswer{status("0"), {pattern: `-name status -exec awk`, out: "first\nend\n"}, {pattern: `^getcap`, out: ""}, {pattern: `-name mounts -exec awk`, out: "m /dev/vda1 / ext4 rw\nend 0\n"},
		{pattern: `^find -L /etc/fstab`, out: "> /etc/fstab 0\n"}}
	for _, space := range []string{"4026531836\n4026532999\n", "4026532200\n4026531837\n", "", "stat: unknown option\n"} {
		got := readings(t, nil, nil, append([]scriptedAnswer{{pattern: `^find /proc/self/ns/pid`, out: space}}, answers...), asks...)
		for _, a := range asks {
			if v := one(got[a.Reading()]); v != "?" {
				t.Errorf("%q: %s is %s", space, a.Reading(), v)
			}
		}
	}
	got := readings(t, nil, nil, answers, asks[:2]...)
	if a, b := one(got[asks[0].Reading()]), one(got[asks[1].Reading()]); a != "none" || b != "none" {
		t.Errorf("on the machine itself: %s, %s", a, b)
	}
}

// The rights of containers and accounts. Who cannot see process 1 cannot see the others.
func TestReadRights(t *testing.T) {
	bpf := asking(applies.FactRights, "CAP_BPF", "CAP_SYS_ADMIN")
	const all, docker, netBPF = "000001ffffffffff", "00000000a80425fb", "0000008000003000"
	for _, c := range []struct{ what, out, caps, want string }{
		{"nobody", "first\np 0000000000000000 1 12\nend\n", "", "none"},
		{"a container of Docker", "first\nc " + docker + " 1 3\nend\n", "", "none"},
		{"a container with every right", "first\nc " + all + " 1 1\nend\n", "", "some"},
		{"a container with a space of users", "first\nc " + all + " 0 1\nend\n", "", "none"},
		{"a service of systemd", "first\np " + netBPF + " 1 1\nend\n", "", "none"},
		{"a program of a person", "first\nu " + netBPF + " 1 1\nend\n", "", "some"},
		{"a file with the right", "first\nend\n", "/usr/bin/bpftrace cap_bpf,cap_perfmon=ep\n", "some"},
		{"a file with every right", "first\nend\n", "/usr/local/bin/x =ep\n", "some"},
		{"a file with another right", "first\nend\n", "/usr/bin/ping cap_net_raw=ep\n", "none"},
		{"/proc hides the others", "u 0000000000000000 1 1\nend\n", "", "?"},
		{"cut off", "first\nc " + docker + " 1 3\n", "", "?"},
		{"no number", "first\nc zz 1 3\nend\n", "", "?"},
	} {
		got := readings(t, nil, nil, []scriptedAnswer{status("0"), {pattern: `-name status -exec awk`, out: c.out}, {pattern: `^getcap`, out: c.caps}, {pattern: `-name mounts -exec awk`, out: "m /dev/vda1 / ext4 rw\nend 0\n"}}, bpf)
		if v := one(got[bpf.Reading()]); v != c.want {
			t.Errorf("%s: %s, want %s", c.what, v, c.want)
		}
	}
	// A network that was made in a space of users belongs to the root of that space.
	net := asking(applies.FactRights, "CAP_NET_ADMIN", "CAP_SYS_ADMIN")
	for _, line := range []string{"c " + all + " 0 1", "u " + all + " 0 1"} {
		got := readings(t, nil, nil, []scriptedAnswer{status("0"), {pattern: `-name status -exec awk`, out: "first\n" + line + "\nend\n"}, {pattern: `^getcap`}}, net)
		if v := one(got[net.Reading()]); v != "some" {
			t.Errorf("%s: %s", line, v)
		}
	}
	// A file system of BPF can hand the right to a container.
	for mounts, want := range map[string]string{"m none /b bpf rw,delegate_cmds=any\nend 0\n": "some", "m - - bpf -\nend 0\n": "none", "m - - bpf -\nend 3\n": "?", "": "?"} {
		got := readings(t, nil, nil, []scriptedAnswer{status("1000"), {pattern: `-name status -exec awk`, out: "first\nc " + docker + " 0 1\nend\n"}, {pattern: `^getcap`}, {pattern: `-name mounts -exec awk`, out: mounts}}, bpf)
		if v := one(got[bpf.Reading()]); v != want {
			t.Errorf("%q: %s, want %s", mounts, v, want)
		}
	}
	got := readings(t, nil, nil, []scriptedAnswer{status("0"), {pattern: `-name status -exec awk`, out: "first\nend\n"}, {pattern: `-name \*\.postinst`, out: "", stderr: "find: Permission denied"}}, bpf)
	if v := one(got[bpf.Reading()]); v != "?" {
		t.Errorf("nobody knows which files have rights: %s", v)
	}
}

// Root can load programs of BPF whatever the settings say.
func TestReadProgramsOfBPF(t *testing.T) {
	a := asking(applies.FactBPFPrograms)
	for _, c := range []struct{ what, out, want string }{
		{"those of systemd", "b sd_devices\nb restrict_filesystems\nb sd_fw_egress\nend 210000\n", "none"},
		{"systemd-networkd with a function of its program", "b sd_devices\nb sysctl_monitor\nb cut_last\nend 210000\n", "none"},
		{"the same function in a program of somebody else", "b sd_devices\nb cut_last\nend 210000\n", "?"},
		{"a tool that watches the machine", "b sd_devices\nb sys_enter_connect\nend 210000\n", "?"},
		{"a name that only begins like one", "b sd_devices\nb sd_devices_of_mine\nend 210000\n", "?"},
		{"a program without a name", "b sd_devices\nb \nend 210000\n", "?"},
		{"the kernel keeps no list", "end 210000\n", "?"},
		{"cut off", "b sd_devices\n", "?"},
	} {
		if v := one(readings(t, nil, nil, []scriptedAnswer{status("0"), {pattern: `^find /proc/kallsyms`, out: c.out}}, a)[a.Reading()]); v != c.want {
			t.Errorf("%s: %s, want %s", c.what, v, c.want)
		}
	}
}

func kernelWith(t *testing.T, config modprobeConfig) *kernelparts.Machine {
	t.Helper()
	set := func(names ...string) map[string]bool {
		out := map[string]bool{}
		for _, n := range names {
			out[n] = true
		}
		return out
	}
	m := &kernelparts.Machine{Loaded: set("ext4", "mac80211"), BuiltIn: set("unix"), SameBuild: true, Settings: map[string]byte{"X86": 'y', "SCHED_CORE": 'n', "SCTP_X": 'm'},
		OnDisk: set("ext4", "sctp", "sctp_diag", "bnxt_en", "bnxt_re", "gs_usb", "can_dev", "xt_mark", "snd_seq", "nbd", "odd", "mac80211", "cfg80211", "iwlwifi"),
		Buses:  map[string][]string{"bnxt_en": {"pci"}, "gs_usb": {"usb"}, "iwlwifi": {"pci"}},
		Asks: &kernelparts.Asks{Needs: map[string][]string{"bnxt_re": {"bnxt_en"}, "gs_usb": {"can_dev"}, "sctp_diag": {"sctp"}, "mac80211": {"cfg80211"}, "iwlwifi": {"cfg80211"}},
			Names: []kernelparts.Ask{{Name: "net-pf-2-proto-132", Part: "sctp"}, {Name: "mpt2sas", Part: "bnxt_en"}, {Name: "devname:snd/seq", Part: "snd_seq"}, {Name: "block-major-43-*", Part: "nbd"}, {Name: "a-name-nobody-knows-", Part: "odd"}}}}
	m.Listed = func(p string) bool { return config.blacklist[p] }
	m.Blocked = config.blocks
	return m
}

// Who can have a part loaded. "blacklist" takes the names away and nothing else.
func TestReadParts(t *testing.T) {
	nodes := scriptedAnswer{pattern: `^find /dev -maxdepth 2`, out: "21b6 root 1 3 /dev/null\n21b0 audio 74 1 /dev/snd/seq\n61b0 disk 2b 0 /dev/nbd0\n"}
	group := func(audio string) scriptedAnswer {
		return scriptedAnswer{pattern: `^find -L /etc/group`, out: "g audio " + audio + "\ng disk 0\n> /etc/group 0\n"}
	}
	none := modprobeConfig{blacklist: map[string]bool{}}
	for _, c := range []struct {
		what, part string
		config     modprobeConfig
		group      scriptedAnswer
		kernel     func(*kernelparts.Machine)
		want       string
	}{
		{"loaded", "ext4", none, group("0"), nil, model.ModuleLoaded},
		{"built in", "unix", none, group("0"), nil, model.ModuleBuiltIn},
		{"a socket asks for it", "sctp", none, group("0"), nil, model.ModuleAccounts},
		{"a card asks for it, and an old name that the kernel does not use", "bnxt_en", none, group("0"), nil, model.ModuleDevice},
		{"a device with a plug", "gs_usb", none, group("0"), nil, model.ModulePlug},
		{"loaded with a device that has a plug", "can_dev", none, group("0"), nil, model.ModulePlug},
		{"the firewall asks for it by its own name", "xt_mark", none, group("0"), nil, model.ModuleAccounts},
		{"an unknown kind of name counts", "odd", none, group("0"), nil, model.ModuleAccounts},
		{"a device of a group without members", "snd_seq", none, group("0"), nil, model.ModuleDevice},
		{"a device of a group with a member", "snd_seq", none, group("1"), nil, model.ModuleAccounts},
		{"nobody knows who is in the group", "snd_seq", none, scriptedAnswer{pattern: `^find -L /etc/group`, out: "> /etc/group -1\n"}, nil, model.ModuleAccounts},
		{"a block device that root alone opens", "nbd", none, group("0"), nil, model.ModuleDevice},
		{"not on the disk", "amdgpu", none, group("0"), nil, model.ModuleMissing},
		{"install runs another program", "sctp", modprobeConfig{install: []modprobeInstall{{"sctp", "/bin/false"}}, blacklist: map[string]bool{}}, group("0"), nil, model.ModuleBlocked},
		{"the line is there, and the part is loaded since before", "ext4", modprobeConfig{install: []modprobeInstall{{"ext4", "/bin/false"}}, blacklist: map[string]bool{}}, group("0"), nil, model.ModuleLoaded + "+" + model.ModuleBlocked},
		{"blacklist, and it is asked for by another name", "sctp", modprobeConfig{blacklist: map[string]bool{"sctp": true}}, group("0"), nil, model.ModuleBlacklisted},
		{"blacklist, and it is asked for by its own name", "xt_mark", modprobeConfig{blacklist: map[string]bool{"xt_mark": true}}, group("0"), nil, model.ModuleAccounts},
		{"the kernel loads nothing more", "sctp", none, group("0"), func(k *kernelparts.Machine) { k.LoadingOff = true }, model.ModuleBlocked},
		{"another build lies on the disk", "sctp", none, group("0"), func(k *kernelparts.Machine) { k.SameBuild = false }, "?"},
		{"nobody knows the names", "bnxt_en", none, group("0"), func(k *kernelparts.Machine) { k.Asks = nil }, "?"},
		{"nobody knows what is loaded", "bnxt_en", none, group("0"), func(k *kernelparts.Machine) { k.Loaded = nil }, "?"},
	} {
		k := kernelWith(t, c.config)
		if c.kernel != nil {
			c.kernel(k)
		}
		a := asking(applies.FactKmod, c.part)
		if v := one(readings(t, nil, k, []scriptedAnswer{status("0"), nodes, c.group}, a)[a.Reading()]); v != c.want {
			t.Errorf("%s: %s, want %s", c.what, v, c.want)
		}
	}
}

// A setting of the build is on, or the list says that it is not. A name with a mistake in it stands
// nowhere in the list, and that says nothing.
func TestReadKernelConfig(t *testing.T) {
	k := kernelWith(t, modprobeConfig{blacklist: map[string]bool{}})
	for name, want := range map[string]string{"X86": "y", "SCTP_X": "m", "SCHED_CORE": "not set", "SCHED_CLASSEXT": "not named"} {
		a := asking(applies.FactKernelConfig, name)
		if v := one(readings(t, nil, k, []scriptedAnswer{status("0")}, a)[a.Reading()]); v != want {
			t.Errorf("%s: %s, want %s", name, v, want)
		}
		k.SameBuild = false
		if v := one(readings(t, nil, k, []scriptedAnswer{status("0")}, a)[a.Reading()]); v != "?" {
			t.Errorf("%s of another build than the one that runs: %s", name, v)
		}
		k.SameBuild = true
	}
}

// A radio that a container got is gone from the list of the machine, and its driver is not.
func TestReadDevices(t *testing.T) {
	a := asking(applies.FactDevices, "wifi")
	list := func(out string) scriptedAnswer { return scriptedAnswer{pattern: `^find -H /sys/`, out: out} }
	for _, c := range []struct {
		what, out string
		loaded    string
		want      string
	}{
		{"no card", "/sys/class/net/eth0\n", "", "none"},
		{"no card, and a plug for a stick", "/sys/class/net/eth0\n/sys/bus/usb/devices/usb1\n", "", "waits for a plug"},
		{"no card, and a slot for a card", "/sys/class/net/eth0\n/sys/class/mmc_host/mmc0\n", "", "waits for a plug"},
		{"a card", "/sys/class/net/eth0\n/sys/class/ieee80211/phy0\n", "iwlwifi", "some"},
		{"a card in a container", "/sys/class/net/eth0\n", "iwlwifi", "?"},
		{"no /sys", "", "", "?"},
	} {
		k := kernelWith(t, modprobeConfig{blacklist: map[string]bool{}})
		delete(k.Loaded, "mac80211")
		if c.loaded != "" {
			k.Loaded[c.loaded] = true
		}
		if v := one(readings(t, nil, k, []scriptedAnswer{status("0"), list(c.out)}, a)[a.Reading()]); v != c.want {
			t.Errorf("%s: %s, want %s", c.what, v, c.want)
		}
	}
	if v := one(readings(t, nil, nil, []scriptedAnswer{status("0"), list("/sys/class/net/eth0\n")}, a)[a.Reading()]); v != "?" {
		t.Errorf("nobody knows which drivers are loaded: %s", v)
	}
}

// The superblock of every mounted disk with ext4, and the options of the mount.
func TestReadDiskOptions(t *testing.T) {
	fast, old, journal := asking(applies.FactDiskOptions, "fast_commit"), asking(applies.FactDiskOptions, applies.NoExtent), asking(applies.FactDiskOptions, "data=journal", "journal_data")
	dump := func(disk, features, more string) scriptedAnswer {
		return scriptedAnswer{pattern: `^dumpe2fs -h ` + disk + `$`, out: "Filesystem features:      " + features + "\n" + more}
	}
	mounts := func(out string) scriptedAnswer {
		return scriptedAnswer{pattern: `-name mounts -exec awk`, out: out + "end 0\n"}
	}
	check := func(what string, answers []scriptedAnswer, want ...string) {
		t.Helper()
		answers = append(answers, scriptedAnswer{pattern: `^find -L /etc/fstab`, out: "f ext4 defaults\n> /etc/fstab 0\n"})
		got := readings(t, nil, nil, append([]scriptedAnswer{status("0")}, answers...), fast, old, journal)
		for i, a := range []applies.Ask{fast, old, journal} {
			if v := one(got[a.Reading()]); v != want[i] {
				t.Errorf("%s: %s is %s, want %s", what, a.Reading(), v, want[i])
			}
		}
	}
	root := "m /dev/vda1 / ext4 rw,relatime\n"
	check("as Debian makes it", []scriptedAnswer{mounts(root), dump("/dev/vda1", "has_journal extent 64bit", "Default mount options:    user_xattr acl\n")}, "off", "off", "off")
	check("on a second disk", []scriptedAnswer{mounts(root + "m /dev/vdb /data ext4 rw\n"), dump("/dev/vda1", "extent", ""), dump("/dev/vdb", "extent fast_commit", "")}, "on", "off", "off")
	check("made as ext3", []scriptedAnswer{mounts(root), dump("/dev/vda1", "has_journal dir_index", "")}, "off", "on", "off")
	check("the superblock says what the mount does not show", []scriptedAnswer{mounts(root), dump("/dev/vda1", "extent", "Default mount options:    journal_data user_xattr\n")}, "off", "off", "on")
	check("with an option of the mount", []scriptedAnswer{mounts("m /dev/vda1 / ext4 rw,data=journal\n"), dump("/dev/vda1", "extent", "")}, "off", "off", "on")
	check("a disk that cannot be read", []scriptedAnswer{mounts(root + "m /dev/vdb /data ext4 rw\n"), dump("/dev/vda1", "extent", "")}, "?", "?", "?")
	check("a name of a disk that is none", []scriptedAnswer{mounts("m /dev/../etc/shadow / ext4 rw\n")}, "?", "?", "?")
	check("a disk that a user can mount", []scriptedAnswer{mounts(root), dump("/dev/vda1", "extent", ""), {pattern: `^find -L /etc/fstab`, out: "f auto noauto,user\n> /etc/fstab 0\n"}}, "?", "?", "?")
	check("no disk with ext4", []scriptedAnswer{mounts("m /dev/vda1 / xfs rw\n")}, "off", "off", "off")
}

// What people write into files can be a password. The small program gives back words from its
// own list, and names of options, and nothing of the rest.
func TestSmallProgramKeepsSecrets(t *testing.T) {
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Skip("no awk")
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The program knows its files by their paths, so they are put in the place of the real ones.
	program := strings.NewReplacer("/etc/passwd", dir+"/passwd", `/^\/etc\/fstab/`, `/fstab$/`, "/etc/group", dir+"/group").Replace(smallProgram)
	files := []string{write("passwd", "root:x:0:0:Jane Doe:/root:/bin/bash\njane:x:1000:1000:Jane Doe,555-1234:/home/jane:/bin/bash\nwww:x:33:33::/var/www:/usr/sbin/nologin\n"),
		write("fstab", "//srv/x /mnt cifs username=jane,password=hunter2,user,uid=1000 0 0\n# a comment with hunter2\nLABEL=x / ext4 defaults 0 1\n"),
		write("group", "audio:x:29:jane,joe\nsecretteam:x:1000:jane\n"),
		write("pam", "auth required pam_userdb.so db=/etc/hunter2 crypt=none # jane\n"), write("grub.cfg", "set superusers=\"jane\"\npassword_pbkdf2 jane grub.pbkdf2.sha512.hunter2\n")}
	out, err := exec.Command(awk, append([]string{program}, files...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(out), dir, "")
	for _, secret := range []string{"hunter2", "jane", "Jane", "555", "secretteam", "//srv"} {
		if strings.Contains(text, secret) {
			t.Errorf("%q leaves the machine:\n%s", secret, text)
		}
	}
	for _, want := range []string{"n 1 1\n", "f cifs username,password,user,uid\n", "f ext4 defaults\n", "g audio 2\n", "w pam_userdb\n", "w password_pbkdf2\n", "> /grub.cfg 0\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if _, err := json.Marshal(text); err != nil {
		t.Error(err)
	}
}

// A machine that sends what it likes can say what it likes about itself. It can bring no
// control character into a report, and no scan to its end.
func TestHostileReadings(t *testing.T) {
	everything := []applies.Ask{asking(applies.FactSysctl, "kernel.x"), asking(applies.FactMounts, "btrfs"), asking(applies.FactRights, "CAP_BPF"), asking(applies.FactDiskOptions, "fast_commit"), asking(applies.FactAccounts), asking(applies.FactVirt), asking(applies.FactDevices, "wifi"),
		asking(applies.FactDevices, "sound"), asking(applies.FactDevices, "kvm"), asking(applies.FactBoot, "secure-boot"), asking(applies.FactBoot, "network"), asking(applies.FactNetSetup, "ipsec"), asking(applies.FactNetSetup, "card-that-decrypts"), asking(applies.FactNetSetup, "load-balancer"),
		asking(applies.FactSettings, "pam-userdb"), asking(applies.FactSettings, "huge-pages"), asking(applies.FactLSM, "selinux"), asking(applies.FactFileMode, "tracing"), asking(applies.FactKmod, "sctp"), asking(applies.FactApplets, "httpd"),
		{Fact: applies.FactInstances, Name: "sshd", Key: "permittunnel"}, {Fact: applies.FactLibraryUsers, Name: "libxml2"}}
	for _, text := range []string{"", "\x00\x1b[2J\xff", "m \x1b]0;x\x07 / btrfs rw\nend -1\nfirst\nc ffffffffffffffffffff 1 1\nend\n> /etc/passwd 0\n", strings.Repeat("==> /proc/sys/kernel/x <==\n", 5000), "end 99999999999999999999\nend\nend 0\n==> /proc/sys/kernel/x <==\n" + strings.Repeat("9", 70000)} {
		got := readings(t, debianWith("libxml2"), kernelWith(t, modprobeConfig{blacklist: map[string]bool{}}), []scriptedAnswer{{pattern: ".", out: text, stderr: text}}, everything...)
		data, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for name, r := range got {
			if text := r.Text() + r.Unread; len(text) > 400 {
				t.Errorf("%s has %d bytes of the machine", name, len(text))
			}
		}
		if strings.Contains(string(data), `\u001b`) || strings.Contains(string(data), `\u0000`) {
			t.Errorf("a control character of the machine: %.300s", data)
		}
	}
}

// Every sshd counts, with what each Match block and each option of the start says. One that is
// not understood leaves nothing known.
func TestReadSSHD(t *testing.T) {
	set := func(values ...string) model.Settings {
		out := model.Settings{}
		for _, v := range values {
			key, value, _ := strings.Cut(v, "=")
			value, match := strings.CutSuffix(value, "@match")
			s := model.Setting{Value: value}
			if match {
				s.Context = matchContext
			}
			out[key] = append(out[key], s)
		}
		return out
	}
	server := func(s model.Settings, unknown ...model.UnknownFact) model.Instance {
		return model.Instance{Start: "systemd", Enabled: model.Bool(true), Running: model.Bool(true), Settings: s, Unknown: unknown}
	}
	stopped := server(set("permittunnel=yes", "subsystem=internal-sftp", "forcecommand=none"))
	stopped.Enabled, stopped.Running = model.Bool(false), model.Bool(false)
	maybe := stopped
	maybe.Running = nil
	shut := server(set("permittunnel=no", "subsystem=sftp /usr/lib/openssh/sftp-server", "forcecommand=none"))
	for _, c := range []struct {
		what    string
		servers []model.Instance
		unknown []model.UnknownFact
		tunnel  string
		sftp    string
	}{
		{"shut", []model.Instance{shut}, nil, "no", "not used"},
		{"a second one with a file of its own", []model.Instance{shut, server(set("permittunnel=ethernet", "subsystem=sftp internal-sftp", "forcecommand=none"))}, nil, "no+ethernet", "not used+used"},
		{"a Match block for one account", []model.Instance{server(set("permittunnel=no", "permittunnel=yes@match", "subsystem=sftp x", "forcecommand=internal-sftp@match"))}, nil, "no+yes", "used"},
		{"one that an administrator starts by hand", []model.Instance{shut, stopped}, nil, "no", "not used"},
		{"one of which nobody knows whether it runs", []model.Instance{shut, maybe}, nil, "no+yes", "not used+used"},
		{"a file that was changed after the start", []model.Instance{shut, server(set("permittunnel=no"), model.UnknownFact{Path: model.InstanceSettings, Reason: "changed"})}, nil, "?", "?"},
		{"a start that nobody understands", []model.Instance{shut, server(set("permittunnel=no"), model.UnknownFact{Path: model.InstanceArgs, Reason: "odd"})}, nil, "?", "?"},
		{"one setting that nobody understands", []model.Instance{server(set("permittunnel=no", "subsystem=x", "forcecommand=none"), model.UnknownFact{Path: model.InstanceSetting("permittunnel"), Reason: "odd"})}, nil, "?", "not used"},
		{"a list that can have holes", []model.Instance{shut}, []model.UnknownFact{{Path: model.UnknownInstances("sshd") + ".complete", Reason: "no rights"}}, "?", "?"},
		{"none at all", []model.Instance{}, nil, "no server", "no server"},
	} {
		facts := &model.Facts{Instances: map[string][]model.Instance{"sshd": c.servers}, Unknown: c.unknown}
		if a, b := one(sshdReading(facts, "permittunnel")), one(sshdReading(facts, applies.SSHDInternalSFTP)); a != c.tunnel || b != c.sftp {
			t.Errorf("%s: %s and %s, want %s and %s", c.what, a, b, c.tunnel, c.sftp)
		}
	}
	if v := one(sshdReading(&model.Facts{}, "permittunnel")); v != "?" {
		t.Errorf("nobody asked for sshd: %s", v)
	}
	// What a detection has read is used again, when it is everything that is asked now.
	a := applies.Ask{Fact: applies.FactInstances, Name: "sshd", Key: "permittunnel"}
	facts := debianWith()
	facts.Instances = map[string][]model.Instance{"sshd": {shut}}
	if v := one(readings(t, facts, nil, nil, a)[a.Reading()]); v != "no" {
		t.Errorf("read a moment ago: %s", v)
	}
	a.Key = "compression"
	if v := one(readings(t, facts, nil, nil, a)[a.Reading()]); v != "?" {
		t.Errorf("another setting than the one that was read: %s", v)
	}
}

// On a Debian 13 with the kernel 6.12.122-1 two ordinary accounts asked for everything that the
// kernel can load by itself: every device file, family of sockets, protocol, file system, kind
// of link, rule of the firewall, cipher and line, also in a space of their own. Everything that
// they brought into the kernel has to be known here as something that an account can load, and no
// driver of a card in the machine may be among the rest.
func TestReadPartsOfARealKernel(t *testing.T) {
	file, err := os.Open("testdata/debian13-knocked.txt.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	zip, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zip)
	if err != nil {
		t.Fatal(err)
	}
	lists, name := map[string][]string{}, ""
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		if head, ok := strings.CutPrefix(line, "= "); ok {
			name = head
		} else {
			lists[name] = append(lists[name], line)
		}
	}
	set := func(names []string) map[string]bool {
		out := map[string]bool{}
		for _, n := range names {
			out[moduleName(n)] = true
		}
		return out
	}
	m := &kernelparts.Machine{Loaded: set(lists["loaded"]), BuiltIn: set(lists["builtin"]), SameBuild: true, Settings: map[string]byte{"CRYPTO_USER_API": 'm'}}
	script := newScript(scriptedAnswer{pattern: `-name modules.dep`, out: strings.Join(lists["parts"], "\n") + "\n"}, scriptedAnswer{pattern: `^find -H /dev -type c`, out: strings.Join(lists["open"], "\n") + "\n"})
	c := &collector{t: script, live: true, facts: debianWith()}
	c.partLists(t.Context(), "/lib/modules/x", m)
	if m.Asks == nil {
		t.Fatal("no lists")
	}
	c.openNodes(t.Context(), m)
	var asks []applies.Ask
	for _, part := range slices.Sorted(maps.Keys(m.OnDisk)) {
		asks = append(asks, asking(applies.FactKmod, part))
	}
	got := readings(t, nil, m, []scriptedAnswer{status("0"), {pattern: `^find /dev -maxdepth 2`, out: strings.Join(lists["nodes"], "\n") + "\n"},
		{pattern: `^find -L /etc/group`, out: "g audio 1\ng video 1\ng cdrom 1\ng plugdev 1\ng disk 0\ng kvm 0\ng render 0\n> /etc/group 0\n"}}, asks...)
	came, count := 0, map[string]int{}
	for _, a := range asks {
		count[one(got[a.Reading()])]++
	}
	for _, part := range lists["came"] {
		switch v := one(got["kmod:"+part]); v {
		case model.ModuleLoaded, model.ModuleBuiltIn, model.ModuleAccounts:
			came++
		default:
			t.Errorf("an account had %s loaded, and it is %q here", part, v)
		}
	}
	t.Logf("%d parts came, and of all of them: %v", came, count)
	for _, part := range []string{"bnxt_en", "mlx5_core", "ice", "nvme", "amdgpu", "i915", "mpt3sas", "megaraid_sas", "qla2xxx", "iwlwifi"} {
		if v := one(got["kmod:"+part]); v != model.ModuleDevice {
			t.Errorf("%s waits for a card, and it is %q here", part, v)
		}
	}
	// Who asks about sockets of TIPC gets no TIPC, and who asks about those of TCP gets the part
	// that tells.
	for part, want := range map[string]string{"tipc": model.ModuleDevice, "tipc_diag": model.ModuleDevice, "rds": model.ModuleDevice, "tcp_diag": model.ModuleAccounts, "unix_diag": model.ModuleAccounts, "sctp_diag": model.ModuleAccounts} {
		if v := one(got["kmod:"+part]); v != want {
			t.Errorf("%s is %q here, want %q", part, v, want)
		}
	}
	// The line that the content advises: the family is blocked, and so is every protocol that
	// cannot do without it. What only wishes for it or has nothing to do with it is not.
	m.Blocked = func(part string) bool { return part == "can" || part == "l2tp_core" }
	shut := readings(t, nil, m, []scriptedAnswer{status("0"), {pattern: `^find /dev -maxdepth 2`, out: strings.Join(lists["nodes"], "\n") + "\n"}, {pattern: `^find -L /etc/group`, out: "> /etc/group 0\n"}}, asks...)
	for part, want := range map[string]string{"can": model.ModuleBlocked, "can_raw": model.ModuleBlocked, "can_bcm": model.ModuleBlocked, "can_isotp": model.ModuleBlocked, "can_j1939": model.ModuleBlocked, "l2tp_ip6": model.ModuleBlocked, "udp_tunnel": model.ModuleAccounts, "sctp": model.ModuleAccounts} {
		if v := one(shut["kmod:"+part]); v != want {
			t.Errorf("with can and l2tp_core blocked %s is %q, want %q", part, v, want)
		}
	}
	m.Blocked = nil
	for _, part := range []string{"usb_storage", "mt7921u", "ath9k_htc", "btusb", "snd_usb_audio"} {
		if v := one(got["kmod:"+part]); v != model.ModulePlug {
			t.Errorf("%s waits for a plug, and it is %q here", part, v)
		}
	}
}

// A stick with a few lines to switch makes a /dev/gpiochip, and /dev/kvm comes from the processor.
func TestReadDeviceFiles(t *testing.T) {
	gpio, kvm := asking(applies.FactDevices, "gpio"), asking(applies.FactDevices, "kvm")
	nodes := func(more string) scriptedAnswer {
		return scriptedAnswer{pattern: `^find /dev -maxdepth 2`, out: "21b6 root 1 3 /dev/null\n" + more}
	}
	sys := func(more string) scriptedAnswer {
		return scriptedAnswer{pattern: `^find -H /sys/`, out: "/sys/class/net/eth0\n" + more}
	}
	for _, c := range []struct{ what, nodes, sys, gpio, kvm string }{
		{"neither", "", "", "none", "none"},
		{"a plug for a stick", "", "/sys/bus/usb/devices/usb1\n", "waits for a plug", "none"},
		{"only root can open it", "2180 root fe 0 /dev/gpiochip0\n", "", "root only", "none"},
		{"a processor for virtual machines", "21b0 kvm a e8 /dev/kvm\n", "", "none", "some"},
	} {
		got := readings(t, nil, nil, []scriptedAnswer{status("0"), nodes(c.nodes), sys(c.sys)}, gpio, kvm)
		if a, b := one(got[gpio.Reading()]), one(got[kvm.Reading()]); a != c.gpio || b != c.kvm {
			t.Errorf("%s: %s and %s, want %s and %s", c.what, a, b, c.gpio, c.kvm)
		}
	}
}

// The list of settings has to be that of the kernel that runs, whatever its name is: a link to
// the list of another one would protect from everything that the other one does not have.
func TestConfigOfAnotherKernel(t *testing.T) {
	head := func(version string) string {
		return "#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 " + version + " Kernel Configuration\n#\nCONFIG_X86=y\n"
	}
	for _, c := range []struct {
		text, release string
		want          bool
	}{
		{head("6.12.122"), "6.12.122+deb13-amd64", true},
		{head("6.12.999"), "6.12.122+deb13-amd64", false},
		{head("6.1.122"), "6.12.122+deb13-amd64", false},
		{head("6.8.12"), "6.8.0-163-generic", true},
		{head("6.11.0"), "6.8.0-163-generic", false},
		{head("5.14.0-741.38.1.el9_9.x86_64"), "5.14.0-741.38.1.el9_9.x86_64", true},
		{"CONFIG_X86=y\n", "6.12.122+deb13-amd64", true},
	} {
		if got := configOf(c.text, c.release); got != c.want {
			t.Errorf("%.60q for %s: %v", c.text, c.release, got)
		}
	}
}
