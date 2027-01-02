package collect

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

// answers makes the readings of what files, reads.small, directories and processes have
// brought.
func (r *reader) answers() {
	for _, a := range r.by[applies.FactSysctl] {
		text, ok := r.proc[sysctlFile(a.Key)]
		value := strings.Join(strings.Fields(string(text)), " ")
		switch {
		case ok && value != "" && strings.HasPrefix(a.Key, "net."):
			r.set(a, r.ofNetwork(a.Key, value))
		case ok && value != "":
			r.set(a, model.ReadValue(value, ""))
		case r.absent(sysctlFile(a.Key)):
			r.set(a, model.ReadValue(model.ReadNotSet, "not there"))
		default:
			r.set(a, model.NotRead("`"+a.Key+"` could not be read."))
		}
	}
	for _, a := range r.by[applies.FactLSM] {
		text, ok := r.proc[lsmFile]
		switch {
		case !ok:
			r.set(a, model.NotRead("Which security module runs could not be read."))
		case slices.Contains(strings.Split(strings.TrimSpace(string(text)), ","), a.Name):
			r.set(a, model.ReadValue(applies.On, a.Name+" is on"))
		default:
			r.set(a, model.ReadValue(applies.Off, a.Name+" is off"))
		}
	}
	for _, a := range r.by[applies.FactKernelConfig] {
		k := r.kernel
		switch {
		case k == nil || k.Settings == nil || !k.SameBuild:
			r.set(a, model.NotRead("The settings of this kernel could not be read."))
		case k.Settings[a.Name] == 'y' || k.Settings[a.Name] == 'm':
			r.set(a, model.ReadValue(string(k.Settings[a.Name]), ""))
		case k.Settings[a.Name] == 'n':
			r.set(a, model.ReadValue(model.ReadNotSet, ""))
		default:
			// The list of settings leaves out those that this processor cannot have, and every name
			// with a mistake in it.
			r.set(a, model.ReadValue(model.ReadNotNamed, ""))
		}
	}
	for _, a := range r.by[applies.FactKernelService] {
		r.set(a, r.kernelService(a.Name))
	}
	for _, a := range r.by[applies.FactDevices] {
		r.set(a, r.device(a.Name))
	}
	for _, a := range r.by[applies.FactMounts] {
		r.set(a, r.mounted(a.Names))
	}
	for _, a := range r.by[applies.FactAccounts] {
		r.set(a, r.accounts())
	}
	for _, a := range r.by[applies.FactRights] {
		r.set(a, r.holds(a.Names))
	}
	for _, a := range r.by[applies.FactBoot] {
		r.set(a, r.boot(a.Name))
	}
	for _, a := range r.by[applies.FactVirt] {
		r.set(a, r.virt())
	}
	for _, a := range r.by[applies.FactSettings] {
		r.set(a, r.setting(a.Name))
	}
	for _, a := range r.by[applies.FactApplets] {
		r.set(a, r.applets(a.Names))
	}
	for _, a := range r.by[applies.FactFileMode] {
		r.set(a, r.tracing())
	}
	for _, a := range r.by[applies.FactBPFPrograms] {
		r.set(a, r.programsOfBPF())
	}
	if r.whole {
		return
	}
	for _, fact := range []string{applies.FactMounts, applies.FactDiskOptions, applies.FactAccounts, applies.FactRights, applies.FactDevices, applies.FactNetSetup, applies.FactFileMode, applies.FactBoot} {
		for _, a := range r.by[fact] {
			if v := r.out[a.Reading()].Values; len(v) == 1 && slices.Contains([]string{model.ReadNone, applies.RootOnly, applies.Off}, v[0]) {
				r.set(a, model.NotRead("This is a container, and nobody looked at the machine around it."))
			}
		}
	}
}

// ofNetwork is a setting that each network on the machine has for itself: a container with a
// network of its own starts with the value of the kernel and not with the one that stands
// here. Those below net.ipv6.conf.all are written into each card, and a card can be changed
// afterwards.
func (r *reader) ofNetwork(key, value string) model.Reading {
	values, shown := []string{value}, value
	for _, kind := range []string{"ipv4", "ipv6"} {
		name, ok := strings.CutPrefix(key, "net."+kind+".conf.all.")
		if !ok {
			continue
		}
		res, err := r.c.run(r.ctx, "find", "/proc/sys/net/"+kind+"/conf", "-name", name, "-exec", "cat", "{}", "+")
		each := strings.Fields(string(res.Stdout))
		if err != nil || len(each) < 3 { // all, default and lo
			return model.NotRead("`" + key + "` of each card could not be read.")
		}
		values = append(values, each...)
		slices.Sort(values)
		if values = slices.Compact(values); len(values) > 1 {
			shown += ", and another value for a card"
		}
	}
	if !r.oneNetwork {
		values, shown = append(values, applies.AnotherNetwork), shown+", and another network has its own"
	}
	return model.Reading{Values: values, Shown: shown}
}

// bpfProgram prints the names of the programs of BPF that are in the kernel, each once. The
// kernel lists them for everybody, without their place in the memory.
const bpfProgram = `$4=="[bpf]"&&sub(/^bpf_prog_[0-9a-f]+_?/,"",$3)&&!k[$3]++{print "b " substr($3,1,60)}END{print "end " NR}`

// ofSystemd are the programs of BPF that systemd loads for its units, and those that the
// kernel has with it.
var ofSystemd = regexp.MustCompile(`^(sd_(devices|fw_ingress|fw_egress|bind[46]|restrictif_[ei])|restrict_filesystems|sysctl_monitor|userns_restrict_[a-z_]+|hid_tail_call|dump_bpf_(map|prog))$`)

// inside are functions of a program of systemd that the kernel lists beside it, under their own
// names: cut_last of the one with which systemd-networkd watches the settings of the network. They
// come and go with it, and without it such a name belongs to somebody else.
var inside = map[string]string{"cut_last": "sysctl_monitor"}

// programsOfBPF says whether somebody has loaded programs of BPF into the kernel. Root can do so
// whatever the settings say, and then what every account does goes through them.
func (r *reader) programsOfBPF() model.Reading {
	res, err := r.c.run(r.ctx, "find", "/proc/kallsyms", "-exec", "awk", bpfProgram, "{}", "+")
	var names []string
	ends := false
	if err == nil {
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			if name, ok := strings.CutPrefix(line, "b "); ok {
				names = append(names, name)
			}
			ends = ends || strings.HasPrefix(line, "end ")
		}
	}
	// Without the list there is no name at all: the kernel can be told not to keep it, and then
	// those of systemd are missing too.
	if !ends || len(names) == 0 {
		return model.NotRead("Which programs of BPF are loaded could not be read.")
	}
	others := 0
	for _, n := range names {
		if !ofSystemd.MatchString(n) && (inside[n] == "" || !slices.Contains(names, inside[n])) {
			others++
		}
	}
	if others > 0 {
		return model.NotRead("Root has " + plural(others, "program") + " of BPF loaded, and nobody knows what they use.")
	}
	return model.ReadValue(model.ReadNone, "no program of BPF but those of systemd")
}

// absent reports whether a file is not there, and nothing else hides it.
func (r *reader) absent(p string) bool {
	_, err := r.c.t.Stat(r.ctx, p)
	return isNotExist(err)
}

// services are servers that are parts of the kernel. Somebody of root has to set each one up,
// and that loads its part. That the part is loaded by its name alone starts no server.
var services = map[string][]string{
	"ksmbd": {"ksmbd"}, "nfsd": {"nfsd"}, "target": {"target_core_mod"}, "nvmet": {"nvmet"}, "rds": {"rds"}, "rtrs": {"rtrs_server", "rtrs_client"},
}

func (r *reader) kernelService(name string) model.Reading {
	k := r.kernel
	if k == nil || k.Loaded == nil || k.BuiltIn == nil {
		return model.NotRead("The list of kernel parts could not be read.")
	}
	for _, part := range services[name] {
		if k.Loaded[part] || k.BuiltIn[part] {
			return model.ReadValue(applies.Runs, "`"+part+"` is loaded")
		}
	}
	return model.ReadValue(model.ReadNone, "`"+services[name][0]+"` is not loaded")
}

func (r *reader) device(name string) model.Reading {
	switch name {
	case "sound":
		text, ok := r.proc[asoundCards]
		switch {
		case ok && len(text) > 0 && !strings.Contains(string(text), "no soundcards"):
			return model.ReadValue(model.ReadSome, "a sound card")
		case ok && len(text) > 0, r.absent(asoundCards):
			return r.noneNow("no sound card")
		}
		return model.NotRead("The list of sound cards could not be read.")
	case "raid":
		text, ok := r.proc[mdstatFile]
		switch {
		case ok && strings.Contains(string(text), " active "):
			return model.ReadValue(model.ReadSome, "a RAID of Linux")
		case ok || r.absent(mdstatFile):
			return model.ReadValue(model.ReadNone, "no RAID of Linux")
		}
		return model.NotRead("`/proc/mdstat` could not be read.")
	case "nvme-tcp":
		switch k := r.kernel; {
		case k == nil || k.Loaded == nil || k.BuiltIn == nil:
			return model.NotRead("The list of kernel parts could not be read.")
		case k.Loaded["nvme_tcp"] || k.BuiltIn["nvme_tcp"]:
			return model.ReadValue(model.ReadSome, "`nvme_tcp` is loaded")
		}
		return model.ReadValue(model.ReadNone, "`nvme_tcp` is not loaded")
	case "kvm", "gpio":
		if r.nodes == nil {
			return model.NotRead("The devices below `/dev` could not be read.")
		}
		some := false
		for file, n := range r.nodes {
			base := path.Base(file)
			if name == "kvm" && file == "/dev/kvm" || name == "gpio" && strings.HasPrefix(base, "gpiochip") {
				some = true
				if name == "kvm" || r.open(n) {
					return model.ReadValue(model.ReadSome, "`"+file+"` is there")
				}
			}
		}
		if some {
			return model.ReadValue(applies.RootOnly, "only root can open it")
		}
		if name == "gpio" {
			return r.noneNow("no `/dev/gpiochip`")
		}
		return model.ReadValue(model.ReadNone, "no `/dev/kvm`")
	}
	class, ok := classes[name]
	if !ok || r.names == nil {
		return model.NotRead("The devices below `/sys` could not be read.")
	}
	n := 0
	for _, dir := range class.dirs {
		for _, entry := range r.names[dir] {
			if class.name == nil || class.name.MatchString(entry) {
				n++
			}
		}
	}
	if n > 0 {
		return model.ReadValue(model.ReadSome, fmt.Sprintf("%d in `%s`", n, class.dirs[0]))
	}
	if core := cardCores[name]; core != nil {
		// A radio that was given to a container is gone from the list of the machine.
		if k := r.kernel; k == nil || k.Loaded == nil || k.Asks == nil {
			return model.NotRead("Whether a driver for such a device is loaded could not be read.")
		} else if by := r.driverOf(k, core); by != "" {
			return model.NotRead("The driver `" + by + "` is loaded, and its device is not in `" + class.dirs[0] + "`.")
		}
	}
	if pluggable[name] {
		return r.noneNow("none in `" + class.dirs[0] + "`")
	}
	return model.ReadValue(model.ReadNone, "none in `"+class.dirs[0]+"`")
}

// noneNow is the answer for a device that is not there and that comes with a stick too. Where
// the machine has a plug for it, somebody who passes by can change the answer.
func (r *reader) noneNow(shown string) model.Reading {
	if r.names == nil {
		return model.NotRead("The devices below `/sys` could not be read.")
	}
	for _, dir := range plugDirs {
		if len(r.names[dir]) > 0 {
			return model.ReadValue(model.ModulePlug, shown+" now, and the machine has a plug for one")
		}
	}
	return model.ReadValue(model.ReadNone, shown)
}

// cardCores are the parts that every driver of a kind of device needs. Only a driver with a
// bus counts: the others are protocols on top.
var cardCores = map[string][]string{"wifi": {"cfg80211", "mac80211"}, "bluetooth": {"bluetooth"}, "wpan": {"mac802154"}}

// driverOf names a loaded driver that needs one of some parts.
func (r *reader) driverOf(k *kernelparts.Machine, core []string) string {
	for _, part := range slices.Sorted(maps.Keys(k.Loaded)) {
		if slices.Contains(core, part) && part != "mac80211" && part != "mac802154" {
			continue
		}
		needs := k.Asks.Needs[part]
		if slices.ContainsFunc(needs, func(n string) bool { return slices.Contains(core, n) }) && (len(k.Buses[part]) > 0 || core[0] != "bluetooth") {
			return part
		}
	}
	return ""
}

// mounted says whether a file system of some types is there, or can be put there by somebody
// who is not root: by a line of /etc/fstab with "user", or by the first look into a folder.
func (r *reader) mounted(types []string) model.Reading {
	if !r.mountsRead {
		return model.NotRead("The list of mounted disks could not be read.")
	}
	for _, m := range r.mounts {
		if slices.Contains(types, m.kind) {
			return model.ReadValue(applies.Mounted, m.kind+" is mounted")
		}
		if m.kind == "fuseblk" && slices.Contains(types, "ntfs") {
			return model.ReadValue(applies.Mounted, "ntfs is mounted")
		}
	}
	if _, there := r.facts.Pkg["udisks2"]; there {
		return model.ReadValue(applies.ByUser, "udisks2 lets a person mount a disk")
	}
	if r.mountsHidden {
		return model.NotRead("What containers and services have mounted could not be read.")
	}
	return r.mountable(types)
}

// mountable says whether somebody who is not root can have a disk of some types mounted.
func (r *reader) mountable(types []string) model.Reading {
	automount := slices.ContainsFunc(r.mounts, func(m diskMount) bool { return m.kind == "autofs" && m.place != "/proc/sys/fs/binfmt_misc" })
	lines, why := r.says("/etc/fstab", "/etc/fstab.d")
	if why != "" {
		return model.NotRead(why)
	}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "f" {
			continue
		}
		options := []string{}
		if len(f) > 2 {
			options = strings.Split(f[2], ",")
		}
		has := func(names ...string) bool {
			return slices.ContainsFunc(options, func(o string) bool { return slices.Contains(names, o) })
		}
		kinds := strings.Split(f[1], ",")
		if !slices.ContainsFunc(kinds, func(k string) bool { return slices.Contains(types, k) || k == "auto" }) {
			continue
		}
		if has("user", "users", "owner", "group") {
			return model.ReadValue(applies.ByUser, "a line of `/etc/fstab` lets users mount it")
		}
		if has("x-systemd.automount") {
			return model.ReadValue(applies.OnDemand, "it is mounted when somebody looks into the folder")
		}
	}
	if automount {
		return model.ReadValue(applies.OnDemand, "folders are mounted when somebody looks into them")
	}
	return model.ReadValue(model.ReadNone, "none mounted")
}

// accounts counts who can run a program here: accounts with a shell, programs in containers,
// and services that do not run as root. No name leaves the machine.
func (r *reader) accounts() model.Reading {
	lines, why := r.says("/etc/passwd", "/etc/nsswitch.conf")
	n, counted, far := 0, false, false
	for _, l := range lines {
		switch f := strings.Fields(l); {
		case len(f) == 3 && f[0] == "n":
			if x, err := strconv.Atoi(f[1]); err == nil {
				n, counted = n+x, true
			}
		case len(f) == 2 && f[0] == "s":
			far = far || !slices.Contains([]string{"files", "compat", "systemd", "db"}, f[1])
		}
	}
	containers := 0
	for _, x := range r.rights {
		if x.container {
			containers++
		}
	}
	shown := plural(n, "account")
	if containers > 0 {
		shown += ", and containers"
	}
	switch {
	case n > 0 || containers > 0:
		return model.ReadValue(model.ReadSome, shown)
	case far:
		return model.ReadValue(model.ReadSome, "accounts of a directory service")
	case r.others > 0:
		return model.ReadValue(model.ReadSome, "no account, but "+plural(r.others, "program")+" without root")
	case why != "" || !counted || !r.rightsRead:
		return model.NotRead("The accounts could not be read.")
	}
	return model.ReadValue(model.ReadNone, "nobody but root")
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// holds says whether a container, a program of a person, or a program that everybody can start
// has one of some rights on the machine. In a space of users of its own root is not root of the
// machine. It still has the rights on a network that was made there, so those count. A service with such a right is no account of somebody:
// systemd-networkd has several.
func (r *reader) holds(names []string) model.Reading {
	if !r.rightsRead {
		return model.NotRead("The rights of the programs could not be read.")
	}
	mask := uint64(0)
	for _, n := range names {
		bit, ok := capabilities[n]
		if !ok {
			return model.NotRead("Nobody has asked for " + n + ".")
		}
		mask |= 1 << bit
	}
	ofNetwork := slices.Contains(names, "CAP_NET_ADMIN") || slices.Contains(names, "CAP_NET_RAW")
	container, program, spaces := false, false, false
	for _, x := range r.rights {
		if (x.full || ofNetwork) && x.caps&mask != 0 {
			container, program = container || x.container, program || x.person
		}
		spaces = spaces || x.container || !x.full
	}
	// A file system of BPF can hand on a part of the right to a space of users.
	handed := slices.Contains(names, "CAP_BPF") && slices.ContainsFunc(r.mounts, func(m diskMount) bool { return m.kind == "bpf" && strings.Contains(m.options, "delegate_") })
	files, why := r.fileRights()
	onFile := slices.ContainsFunc(files, func(f string) bool { return slices.Contains(names, strings.ToUpper(f)) })
	switch {
	case container || handed:
		return model.ReadValue(model.ReadSome, "a container has the right")
	case program:
		return model.ReadValue(model.ReadSome, "a program without root has the right")
	case onFile:
		return model.ReadValue(model.ReadSome, "every account can start a program with the right")
	case why != "":
		return model.NotRead(why)
	case slices.Contains(names, "CAP_BPF") && spaces && (!r.mountsRead || r.mountsHidden):
		return model.NotRead("What containers have mounted could not be read.")
	}
	return model.ReadValue(model.ReadNone, "no container and no account has the right")
}

func (r *reader) boot(name string) model.Reading {
	secure := func() model.Reading {
		text, ok := r.proc[secureBoot]
		switch {
		case ok && len(text) == 5:
			// Four bytes of attributes, and then the value.
			if _ = binary.LittleEndian.Uint32(text); text[4] == 1 {
				return model.ReadValue(applies.On, "Secure Boot is on")
			}
			return model.ReadValue(applies.Off, "Secure Boot is off")
		case r.absent(efiDir):
			return model.ReadValue(applies.Off, "started without EFI, so Secure Boot is off")
		}
		return model.NotRead("Whether Secure Boot is on could not be read.")
	}
	if name == "secure-boot" {
		return secure()
	}
	lines, why := r.says(slices.Concat(grubFiles, []string{"/etc/default/grub", "/etc/default/grub.d"})...)
	if why != "" {
		return model.NotRead(why)
	}
	if !slices.ContainsFunc(grubFiles, func(f string) bool { _, ok := r.told[f]; return ok }) {
		return model.NotRead("No menu of GRUB was found.")
	}
	has := func(words ...string) bool {
		return slices.ContainsFunc(lines, func(l string) bool { w, ok := strings.CutPrefix(l, "w "); return ok && slices.Contains(words, w) })
	}
	switch name {
	case "network":
		if has("net_bootp", "net_add_addr", "net_dhcp", "(http", "(tftp", "(pxe") {
			return model.ReadValue(model.ReadSome, "GRUB uses the network")
		}
		return model.ReadValue(model.ReadNone, "GRUB starts from a disk of this machine")
	case "encrypted-disk":
		if has("cryptomount", "GRUB_ENABLE_CRYPTODISK=y") {
			return model.ReadValue(model.ReadSome, "GRUB opens an encrypted disk")
		}
		return model.ReadValue(model.ReadNone, "GRUB opens no encrypted disk")
	case "password":
		if has("password", "password_pbkdf2", "superusers") {
			return model.ReadValue(model.ReadSome, "GRUB asks for a password")
		}
		return model.ReadValue(model.ReadNone, "GRUB has no password")
	case "hfsplus":
		if has("hfspluscomp") {
			return model.ReadValue(model.ReadSome, "GRUB loads hfspluscomp")
		}
		return model.ReadValue(model.ReadNone, "GRUB does not load it")
	}
	return model.NotRead("Nobody has asked for it.")
}

func (r *reader) virt() model.Reading {
	vendor, okV := r.proc[dmiVendor]
	product, okP := r.proc[dmiProduct]
	hyper := strings.TrimSpace(string(r.proc[hypervisor]))
	text := strings.ToLower(string(vendor) + " " + string(product))
	switch {
	case hyper == "xen" || strings.Contains(text, "xen"):
		return model.ReadValue("xen", "Xen")
	case !okV && !okP:
		return model.NotRead("What the machine runs on could not be read.")
	case strings.Contains(text, "microsoft corporation") && strings.Contains(text, "virtual"):
		return model.ReadValue("microsoft", "Hyper-V")
	case strings.Contains(text, "vmware"):
		return model.ReadValue("vmware", "VMware")
	case strings.Contains(text, "qemu") || strings.Contains(text, "kvm") || strings.Contains(text, "proxmox"):
		return model.ReadValue("kvm", "KVM")
	}
	return model.ReadValue("other", "neither KVM nor Xen, Hyper-V or VMware")
}

func (r *reader) setting(name string) model.Reading {
	word := func(files []string, yes, no string, words ...string) model.Reading {
		lines, why := r.says(files...)
		if why != "" {
			return model.NotRead(why)
		}
		for _, l := range lines {
			if w, ok := strings.CutPrefix(l, "w "); ok && slices.Contains(words, w) {
				return model.ReadValue(model.ReadSome, yes)
			}
		}
		return model.ReadValue(model.ReadNone, no)
	}
	fstab := func(what string, takes func(options []string) bool) model.Reading {
		lines, why := r.says("/etc/fstab", "/etc/fstab.d")
		if why != "" {
			return model.NotRead(why)
		}
		for _, l := range lines {
			if f := strings.Fields(l); len(f) == 3 && f[0] == "f" {
				o := strings.Split(f[2], ",")
				if slices.ContainsFunc(o, func(s string) bool { return slices.Contains([]string{"user", "users", "owner", "group"}, s) }) && takes(o) {
					return model.ReadValue(model.ReadSome, what)
				}
			}
		}
		return model.ReadValue(model.ReadNone, "no such line in `/etc/fstab`")
	}
	switch name {
	case "resolver-no-aaaa":
		return word([]string{"/etc/resolv.conf", "/etc/environment"}, "`no-aaaa` is set", "`no-aaaa` is not set", "no-aaaa", "RES_OPTIONS")
	case "locale-yi":
		if _, all := r.facts.Pkg["locales-all"]; all {
			return model.ReadValue(model.ReadSome, "every language is installed")
		}
		return word([]string{"/etc/locale.gen"}, "yi_US is there", "yi_US is not there", "yi_US")
	case "pam-userdb":
		return word([]string{"/etc/pam.conf", "/etc/pam.d", "/usr/lib/pam.d"}, "a login uses pam_userdb", "no login uses pam_userdb", "pam_userdb")
	case "pam-namespace":
		return word([]string{"/etc/pam.conf", "/etc/pam.d", "/usr/lib/pam.d"}, "a login uses pam_namespace", "no login uses pam_namespace", "pam_namespace")
	case "pam-access":
		return word([]string{"/etc/pam.conf", "/etc/pam.d", "/usr/lib/pam.d"}, "a login uses pam_access", "no login uses pam_access", "pam_access")
	case "krb5-name-rules":
		return word([]string{"/etc/krb5.conf", "/etc/krb5.conf.d"}, "rules for names, or more files", "no rules for names", "auth_to_local", "includedir", "include")
	case "guest-agent-adds-keys":
		if _, there := r.facts.Pkg["qemu-guest-agent"]; !there {
			return model.ReadValue(model.ReadNone, "no guest agent")
		}
		lines, why := r.says("/etc/qemu/qemu-ga.conf")
		switch {
		case why != "":
			return model.NotRead(why)
		case slices.Contains(lines, "w guest-ssh-add-authorized-keys") && slices.Contains(lines, "w block-rpcs"):
			return model.ReadValue(model.ReadNone, "`block-rpcs` names it")
		case slices.Contains(lines, "w allow-rpcs"):
			return model.NotRead("`allow-rpcs` is set, and nobody has read what it allows.")
		}
		return model.ReadValue(model.ReadSome, "`block-rpcs` is empty")
	case "openvt-key":
		return word([]string{"/etc/inittab"}, "a key starts openvt", "no key starts openvt", "openvt")
	case "vim-haredoc":
		return word([]string{"/etc/vim/vimrc", "/etc/vim/vimrc.local"}, "`filetype_haredoc` is set", "`filetype_haredoc` is not set", "filetype_haredoc")
	case "user-mounts-idmap":
		return fstab("users may mount with other owners", func(o []string) bool {
			return slices.ContainsFunc(o, func(s string) bool { return strings.HasPrefix(s, "X-mount.") })
		})
	case "user-binds":
		return fstab("users may bind folders", func(o []string) bool { return slices.Contains(o, "bind") || slices.Contains(o, "rbind") })
	case "cd-for-users":
		return fstab("users may mount a disc", func(o []string) bool { return true })
	case "huge-pages":
		text, ok := r.proc[meminfoFile]
		if !ok {
			return model.NotRead("`/proc/meminfo` could not be read.")
		}
		// Each size of pages has its own number, and /proc/sys/vm has the one of the usual size.
		res, err := r.c.run(r.ctx, "find", "/sys/kernel/mm/hugepages", "-name", "nr_overcommit_hugepages", "-exec", "cat", "{}", "+")
		if err != nil || len(res.Stdout) == 0 {
			return model.NotRead("The huge pages could not be read.")
		}
		if slices.ContainsFunc(strings.Fields(string(res.Stdout)), func(n string) bool { return n != "0" }) {
			return model.ReadValue(model.ReadSome, "huge pages can be taken")
		}
		for line := range strings.SplitSeq(string(text), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "Hugetlb:" {
				if f[1] == "0" {
					return model.ReadValue(model.ReadNone, "no huge pages")
				}
				return model.ReadValue(model.ReadSome, "huge pages are set up")
			}
		}
		return model.NotRead("The huge pages could not be read.")
	case "foreign-architecture":
		lines, why := r.says("/var/lib/dpkg/arch")
		if why != "" {
			return model.NotRead(why)
		}
		for _, l := range lines {
			if a, ok := strings.CutPrefix(l, "w arch-"); ok && slices.Contains([]string{"i386", "armhf", "armel", "mipsel"}, a) {
				return model.ReadValue(model.ReadSome, "packages for "+a+" are allowed")
			}
		}
		if own := r.facts.Pkg["dpkg"].Arch; own != "" && !slices.Contains([]string{"amd64", "arm64", "ppc64el", "s390x", "riscv64", "mips64el"}, own) {
			return model.ReadValue(model.ReadSome, "the machine has 32 bits")
		}
		return model.ReadValue(model.ReadNone, "64 bits only")
	case "busybox-setuid":
		for _, p := range []string{"/usr/bin/busybox", "/bin/busybox"} {
			info, err := r.c.stat(r.ctx, p)
			if err == nil && !info.IsDir {
				if info.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
					return model.ReadValue(model.ReadSome, "busybox has the rights of its owner")
				}
				return model.ReadValue(model.ReadNone, "busybox has the rights of who starts it")
			}
			if err != nil && !isNotExist(err) {
				return model.NotRead("The rights of busybox could not be read.")
			}
		}
		return model.ReadValue(model.ReadNone, "no busybox")
	}
	return model.NotRead("Nobody has asked for it.")
}

// applets says whether a part of busybox runs. The list of programs has the name of the part
// for a process that busybox runs, and says when this account could not see every program.
func (r *reader) applets(names []string) model.Reading {
	if r.running == nil {
		return model.NotRead("What runs could not be read.")
	}
	for _, p := range r.running.Programs {
		ours := strings.HasPrefix(p.Package, "busybox") || p.Name == "busybox" || strings.HasSuffix(p.Place, "/busybox")
		if ours && slices.Contains(names, p.Name) {
			return model.ReadValue(applies.Runs, "`"+p.Name+"` of busybox runs")
		}
		if ours && p.Name == "busybox" {
			return model.NotRead("Which part of busybox runs could not be read.")
		}
	}
	if !r.running.Complete {
		return model.NotRead("This account may not see every program.")
	}
	return model.ReadValue(model.ReadNone, "it does not run")
}

// tracing says who may read the files that trace the kernel.
func (r *reader) tracing() model.Reading {
	open := ""
	for _, p := range []string{"/sys/kernel/tracing", "/sys/kernel/debug"} {
		info, err := r.c.t.Stat(r.ctx, p)
		switch {
		case isNotExist(err):
		case err != nil:
			return model.NotRead("The rights of `" + p + "` could not be read.")
		case info.Mode.Perm()&0o077 != 0:
			open = p
		}
	}
	if open != "" {
		return model.ReadValue(applies.Accounts, "`"+open+"` is open to others")
	}
	for _, m := range r.mounts {
		if m.kind == "tracefs" && m.place != "/sys/kernel/tracing" && m.place != "/sys/kernel/debug/tracing" {
			return model.NotRead("The trace files are mounted at a second place.")
		}
	}
	return model.ReadValue(applies.RootOnly, "only root can open `/sys/kernel/tracing`")
}
