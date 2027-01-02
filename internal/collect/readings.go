package collect

import (
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/applies"
	"provaset/internal/kernelparts"
	"provaset/internal/model"
)

// The answers to what the conditions of flaws ask (SPEC section 4, "readings"). It is one
// round of commands, whatever the number of flaws: only what a flaw of this machine asks is
// read, and every group of questions takes one command.
//
// What can hold a password or a name stays on the machine. The lines of /etc/passwd, of
// /etc/fstab, of the files of PAM and of the menu of GRUB are read by a small awk program
// there. It gives back numbers, types of file systems, and names of options and modules, and
// never a line. Nothing is written and no setting is changed.
//
// Nothing that goes wrong here is an error. What was not read has a reason, and the flaw is
// then "Not checked".

// readingsTime bounds the round.
const readingsTime = 150 * time.Second

// Readings asks the machine. running and kernel are what the look at the running programs
// and at the parts of the kernel has found, nil when nobody could look. There is no
// answer for a target on which nothing runs.
func Readings(ctx context.Context, t Transport, facts *model.Facts, running *model.RunningFact, kernel *kernelparts.Machine, asks []applies.Ask) map[string]model.Reading {
	if !t.Live() || len(asks) == 0 {
		return map[string]model.Reading{}
	}
	most := readingsTime
	if end, ok := ctx.Deadline(); ok {
		most = min(most, time.Until(end)/3)
	}
	ctx, cancel := context.WithTimeout(ctx, most)
	defer cancel()
	r := &reader{c: &collector{t: t, live: true, facts: &model.Facts{OS: facts.OS, Pkg: facts.Pkg, Kernel: facts.Kernel}}, ctx: ctx, facts: facts, running: running, kernel: kernel,
		by: map[string][]applies.Ask{}, out: map[string]model.Reading{}}
	for _, a := range asks {
		if a.Check() == nil {
			r.by[a.Fact] = append(r.by[a.Fact], a)
		}
	}
	r.files()
	r.spaces()
	r.views()
	r.small()
	r.directories()
	r.processes()
	r.modules()
	r.disks()
	r.tunnels()
	r.instances()
	r.libraries()
	r.answers()
	return r.out
}

type reader struct {
	c       *collector
	ctx     context.Context
	facts   *model.Facts
	running *model.RunningFact
	kernel  *kernelparts.Machine
	by      map[string][]applies.Ask
	out     map[string]model.Reading

	proc map[string][]byte // small files that hold nothing of people
	// told are the lines that the awk program gave for each file, and closed the files that are
	// there and could not be read.
	told   map[string][]string
	closed map[string]bool
	// names are the entries of the directories that were listed, nil when it failed.
	names map[string][]string
	nodes map[string]node // in /dev
	// rights are what containers and programs without root can do.
	rights     []rights
	rightsRead bool
	others     int  // processes without root
	root       bool // the scan looks with the rights of root
	mounts     []diskMount
	mountsRead bool
	// mountsHidden is true when some processes have a view of the disks that this account may not see.
	mountsHidden bool
	// whole is true when the scan sees the whole machine, and is not inside of a container.
	whole bool
	// oneNetwork is true when every process has the network of the scan.
	oneNetwork bool
	users      map[string][]string // of a library
	usersRead  bool
}

type node struct {
	mode  uint32
	group string
	kind  string // "10:200"
	block bool
}

type rights struct {
	caps      uint64
	container bool
	person    bool // the account of a person, and not of a service
	// full is true when the rights are those of the machine, and not of a space of users.
	full bool
}

type diskMount struct{ device, place, kind, options string }

func (r *reader) wants(fact string, names ...string) bool {
	return slices.ContainsFunc(r.by[fact], func(a applies.Ask) bool {
		return len(names) == 0 || slices.Contains(names, a.Name) || slices.Contains(names, a.Key)
	})
}

func (r *reader) set(a applies.Ask, value model.Reading) {
	value.Shown, value.Unread = printable(value.Shown, 100), printable(value.Unread, 100)
	for i, v := range value.Values {
		value.Values[i] = printable(v, 100)
	}
	r.out[a.Reading()] = value
}

func some(yes bool, shown string) model.Reading {
	if yes {
		return model.ReadValue(model.ReadSome, shown)
	}
	return model.ReadValue(model.ReadNone, "none")
}

// --- files ----------------------------------------------------------------------------------

const (
	lsmFile       = "/sys/kernel/security/lsm"
	efiDir        = "/sys/firmware/efi"
	secureBoot    = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
	asoundCards   = "/proc/asound/cards"
	mdstatFile    = "/proc/mdstat"
	meminfoFile   = "/proc/meminfo"
	dmiVendor     = "/sys/class/dmi/id/sys_vendor"
	dmiProduct    = "/sys/class/dmi/id/product_name"
	hypervisor    = "/sys/hypervisor/type"
	ipvsFile      = "/proc/net/ip_vs"
	ipvs6File     = "/proc/net/ip_vs_conn"
	maxSmallRead  = 64 << 10
	overflowPages = "/proc/sys/vm/nr_overcommit_hugepages"
)

// files reads small files of the kernel in one command. None of them holds anything of a
// person.
func (r *reader) files() {
	want := []string{ownStatusFile}
	for _, a := range r.by[applies.FactSysctl] {
		want = append(want, sysctlFile(a.Key))
	}
	add := func(yes bool, files ...string) {
		if yes {
			want = append(want, files...)
		}
	}
	add(r.wants(applies.FactLSM), lsmFile)
	add(r.wants(applies.FactDevices, "sound"), asoundCards)
	add(r.wants(applies.FactDevices, "raid"), mdstatFile)
	add(r.wants(applies.FactSettings, "huge-pages"), meminfoFile, overflowPages)
	add(r.wants(applies.FactVirt), dmiVendor, dmiProduct, hypervisor)
	add(r.wants(applies.FactBoot), secureBoot)
	add(r.wants(applies.FactNetSetup, "load-balancer"), ipvsFile)
	slices.Sort(want)
	r.proc = r.c.readProcs(r.ctx, slices.Compact(want), maxSmallRead)
	for line := range strings.SplitSeq(string(r.proc[ownStatusFile]), "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "Uid:" {
			r.root = f[2] == "0"
		}
	}
}

func sysctlFile(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

// The first space of processes and the first one of users have the same numbers in every
// kernel (PROC_PID_INIT_INO and PROC_USER_INIT_INO).
const firstSpaces = "4026531836 4026531837"

// spaces asks whether the scan sees the whole machine. Inside of a container "nobody has the
// right" and "nothing is mounted" are true for the container alone. Each network has settings
// of its own too, those below net.
func (r *reader) spaces() {
	if res, err := r.c.run(r.ctx, "find", "/proc/self/ns/pid", "/proc/self/ns/user", "-exec", "stat", "-L", "-c", "%i", "{}", "+"); err == nil {
		r.whole = strings.Join(strings.Fields(string(res.Stdout)), " ") == firstSpaces
	}
	net := slices.ContainsFunc(r.by[applies.FactSysctl], func(a applies.Ask) bool { return strings.HasPrefix(a.Key, "net.") })
	if !r.root || !r.whole || !net && !r.wants(applies.FactNetSetup) {
		return
	}
	res, err := r.c.run(r.ctx, "find", "/proc", "-mindepth", "1", "-maxdepth", "3", "-path", "/proc/[!0-9]*", "-prune", "-o", "-path", "/proc/*/*", "!", "-path", "/proc/*/ns", "!", "-path", "/proc/*/ns/*", "-prune",
		"-o", "-path", "/proc/*/ns/net", "-exec", "stat", "-L", "-c", "%i", "{}", "+")
	if err != nil {
		return
	}
	networks := strings.Fields(string(res.Stdout))
	slices.Sort(networks)
	r.oneNetwork = len(slices.Compact(networks)) == 1
}

// mountsProgram prints each mounted disk once, over all views that the processes of the
// machine have: a container and a service can have mounted more than what process 1 sees. Of
// the file systems of the kernel itself it prints the type alone. "hidden" counts views that
// this account may not read.
const mountsProgram = `BEGIN{for(i=1;i<ARGC;i++){n=0;while((r=(getline l<ARGV[i]))>0){n++;split(l,p," ");if(p[4]!~/delegate_/&&p[3]~/^(overlay|proc|sysfs|tmpfs|devtmpfs|devpts|mqueue|cgroup2?|bpf|securityfs|pstore|debugfs|configfs|fusectl|hugetlbfs|ramfs|nsfs)$/)p[1]=p[2]=p[4]="-";` +
	`k[p[1] " " p[2] " " p[3] " " p[4]]}close(ARGV[i]);if(r<0)h++}for(j in k)print "m " j;print "end " (h+0);exit}`

// views reads what is mounted, for every process.
func (r *reader) views() {
	if !r.wants(applies.FactMounts) && !r.wants(applies.FactDiskOptions) && !r.wants(applies.FactFileMode) && !r.wants(applies.FactRights) {
		return
	}
	res, err := r.c.run(r.ctx, "find", "/proc", "-mindepth", "2", "-maxdepth", "2", "-name", "mounts", "-exec", "awk", mountsProgram, "{}", "+")
	if err != nil {
		return
	}
	ends := 0
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		switch f := strings.Fields(line); {
		case len(f) == 5 && f[0] == "m":
			if m := (diskMount{f[1], f[2], f[3], f[4]}); !slices.Contains(r.mounts, m) {
				r.mounts = append(r.mounts, m)
			}
		case len(f) == 2 && f[0] == "end":
			// A process that ended in the middle of it looks like a hidden one. Few of them are no
			// doubt for root, who sees every process.
			ends++
			hidden, _ := strconv.Atoi(f[1])
			r.mountsHidden = r.mountsHidden || hidden > 0 && !r.root
		}
	}
	r.mountsRead = ends > 0 && len(r.mounts) > 0
}

// ownFiles are files that people write. They can hold passwords and names, so they are read
// by smallProgram on the machine.
var ownFiles = []string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/fstab", "/etc/resolv.conf", "/etc/environment", "/etc/locale.gen", "/etc/pam.conf", "/etc/krb5.conf",
	"/etc/qemu/qemu-ga.conf", "/etc/default/grub", "/etc/inittab", "/etc/vim/vimrc", "/etc/vim/vimrc.local", "/var/lib/dpkg/arch"}

// ownDirs are directories of such files. Only the files right in them are read.
var ownDirs = []string{"/etc/pam.d", "/usr/lib/pam.d", "/etc/krb5.conf.d", "/etc/default/grub.d", "/etc/security/namespace.d", "/etc/fstab.d"}

// grubFiles is where the menus of GRUB are. They can hold the hash of a password.
var grubFiles = []string{"/boot/grub/grub.cfg", "/boot/grub/custom.cfg", "/boot/grub/user.cfg", "/boot/grub2/grub.cfg", "/boot/grub2/custom.cfg", "/boot/grub2/user.cfg"}

// smallProgram reads the files that it is given and prints for each one "> name result", where
// a result below 0 says that the file could not be opened, and before it what the file says:
//
//	n 3 1        passwd: accounts with a shell, without and with the number 0
//	g audio 1    group: members of a few groups of the system
//	s sss        nsswitch: where accounts come from
//	f udf user   fstab: the type, and the names of the options without their values
//	w word       a word from a closed list that stands in a line that is no comment
const smallProgram = `BEGIN{for(i=1;i<ARGC;i++){f=ARGV[i];a=0;z=0;r=0;while((r=(getline l<f))>0){t=l;sub(/^[ \t]+/,"",t);if(t==""||substr(t,1,1)=="#")continue;` +
	`if(f=="/etc/passwd"){n=split(l,p,":");if(n>6&&p[7]!~/(nologin|false|sync|shutdown|halt)$/){if(p[3]=="0")z++;else a++}}` +
	`else if(f=="/etc/group"){n=split(l,p,":");if(p[1]~/^(audio|video|kvm|disk|render|cdrom|plugdev|docker)$/)print "g " p[1] " " (p[4]==""?0:split(p[4],q,","))}` +
	`else if(f=="/etc/nsswitch.conf"){if(t~/^passwd:/){n=split(t,p," ");for(j=2;j<=n;j++)if(p[j]~/^[a-z]+$/)print "s " p[j]}}` +
	`else if(f~/^\/etc\/fstab/){n=split(t,p," ");o="";if(n>3){m=split(p[4],q,",");for(j=1;j<=m;j++){sub(/=.*/,"",q[j]);if(q[j]~/^[A-Za-z0-9_.-]+$/)o=o "," q[j]}}if(p[3]~/^[A-Za-z0-9_,.-]+$/)print "f " p[3] " " substr(o,2)}` +
	`else if(f=="/var/lib/dpkg/arch"){if(t~/^[a-z0-9-]+$/)print "w arch-" t}` +
	`else{n=split("pam_userdb pam_namespace pam_access no-aaaa RES_OPTIONS auth_to_local yi_US block-rpcs allow-rpcs guest-ssh-add-authorized-keys openvt filetype_haredoc ` +
	`password_pbkdf2 superusers cryptomount hfspluscomp net_bootp net_add_addr net_dhcp (http (tftp (pxe GRUB_ENABLE_CRYPTODISK=y includedir include",p," ");for(j=1;j<=n;j++)if(index(t,p[j]))print "w " p[j];if(t~/^password[ \t]/)print "w password"}}` +
	`if(f=="/etc/passwd")print "n " a " " z;print "> " f " " r;close(f)}exit}`

// small runs the program over the files that somebody asks for.
func (r *reader) small() {
	var want []string
	need := func(yes bool, files ...string) {
		if yes {
			want = append(want, files...)
		}
	}
	need(r.wants(applies.FactAccounts), "/etc/passwd", "/etc/nsswitch.conf")
	need(r.wants(applies.FactKmod) || r.wants(applies.FactDevices, "gpio", "kvm", "sound") || r.wants(applies.FactFileMode), "/etc/group")
	need(r.wants(applies.FactMounts) || r.wants(applies.FactDiskOptions) || r.wants(applies.FactSettings, "user-mounts-idmap", "user-binds", "cd-for-users", "busybox-setuid"), "/etc/fstab", "/etc/fstab.d")
	need(r.wants(applies.FactSettings, "resolver-no-aaaa"), "/etc/resolv.conf", "/etc/environment")
	need(r.wants(applies.FactSettings, "locale-yi"), "/etc/locale.gen")
	need(r.wants(applies.FactSettings, "pam-userdb", "pam-namespace", "pam-access"), "/etc/pam.conf", "/etc/pam.d", "/usr/lib/pam.d")
	need(r.wants(applies.FactSettings, "krb5-name-rules"), "/etc/krb5.conf", "/etc/krb5.conf.d")
	need(r.wants(applies.FactSettings, "guest-agent-adds-keys"), "/etc/qemu/qemu-ga.conf")
	need(r.wants(applies.FactSettings, "openvt-key"), "/etc/inittab")
	need(r.wants(applies.FactSettings, "vim-haredoc"), "/etc/vim/vimrc", "/etc/vim/vimrc.local")
	need(r.wants(applies.FactSettings, "foreign-architecture"), "/var/lib/dpkg/arch")
	if r.wants(applies.FactBoot) {
		need(true, slices.Concat(grubFiles, []string{"/etc/default/grub", "/etc/default/grub.d"})...)
	}
	if len(want) == 0 {
		return
	}
	slices.Sort(want)
	want = slices.Compact(want)
	r.told, r.closed = map[string][]string{}, map[string]bool{}
	argv := append(append([]string{"find", "-L"}, want...), "-maxdepth", "1", "-type", "f", "-exec", "awk", smallProgram, "{}", "+")
	res, err := r.c.run(r.ctx, argv...)
	if err != nil {
		r.told = nil
		return
	}
	var lines []string
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		file, ok := strings.CutPrefix(line, "> ")
		if !ok {
			if line != "" {
				lines = append(lines, line)
			}
			continue
		}
		if i := strings.LastIndexByte(file, ' '); i > 0 {
			if file, result := file[:i], file[i+1:]; result == "0" {
				r.told[file] = append([]string{}, lines...)
			} else {
				r.closed[file] = true
			}
		}
		lines = nil
	}
	if len(r.told)+len(r.closed) == 0 && !strings.Contains(string(res.Stderr), "No such file") {
		r.told = nil // no awk, or no find
		return
	}
	// A file in a directory that this account may not enter looks as if it were not there.
	r.c.look(r.ctx, want)
	for _, p := range want {
		if known, ok := r.c.memo.stats[p]; ok && known.err != nil && !isNotExist(known.err) {
			r.closed[p] = true
		}
	}
}

// says returns the lines of some files, or of the files in some directories. ok is false with
// a reason when one that is there could not be read.
func (r *reader) says(files ...string) (lines []string, why string) {
	if r.told == nil {
		return nil, "The files below /etc could not be read."
	}
	for _, f := range files {
		for name := range r.closed {
			if name == f || path.Dir(name) == f {
				return nil, "`" + name + "` could not be read."
			}
		}
		for _, name := range slices.Sorted(maps.Keys(r.told)) {
			if name == f || path.Dir(name) == f {
				lines = append(lines, r.told[name]...)
			}
		}
	}
	return lines, ""
}

// --- directories ----------------------------------------------------------------------------

// classes are the places where devices of a kind stand, and what does not count there.
var classes = map[string]struct {
	dirs []string
	name *regexp.Regexp
}{
	"wifi":              {[]string{"/sys/class/ieee80211"}, nil},
	"bluetooth":         {[]string{"/sys/class/bluetooth"}, nil},
	"usb-gadget":        {[]string{"/sys/class/udc"}, nil},
	"wpan":              {[]string{"/sys/class/ieee802154"}, nil},
	"cxl":               {[]string{"/sys/bus/cxl/devices"}, nil},
	"power-supply":      {[]string{"/sys/class/power_supply"}, nil},
	"tpm":               {[]string{"/sys/class/tpm"}, nil},
	"thermal":           {[]string{"/sys/class/thermal"}, regexp.MustCompile(`^thermal_zone`)},
	"watchdog":          {[]string{"/sys/class/watchdog"}, nil},
	"rdma":              {[]string{"/sys/class/infiniband"}, nil},
	"nvme":              {[]string{"/sys/class/nvme"}, nil},
	"persistent-memory": {[]string{"/sys/bus/nd/devices", "/sys/bus/dax/devices"}, nil},
	"usb-host":          {[]string{"/sys/class/usbmon", "/sys/bus/usb/devices"}, regexp.MustCompile(`^usb[0-9]`)},
	"video":             {[]string{"/sys/class/video4linux"}, nil},
	"gpu":               {[]string{"/sys/class/drm"}, regexp.MustCompile(`^renderD`)},
}

const netClass = "/sys/class/net"

// directories lists the classes of devices and the nodes in /dev with two commands.
// pluggable are the kinds of devices that come as a stick or a card for a plug on the outside,
// and plugDirs say that the machine has such a plug.
var (
	pluggable = map[string]bool{"wifi": true, "bluetooth": true, "wpan": true, "sound": true, "gpio": true}
	plugDirs  = []string{"/sys/bus/usb/devices", "/sys/class/mmc_host", "/sys/class/pcmcia_socket", "/sys/bus/thunderbolt/devices"}
)

func (r *reader) directories() {
	var dirs []string
	for _, a := range r.by[applies.FactDevices] {
		dirs = append(dirs, classes[a.Name].dirs...)
		if pluggable[a.Name] {
			dirs = append(dirs, plugDirs...)
		}
	}
	if len(dirs) > 0 {
		slices.Sort(dirs)
		// The class of the network cards is on every machine. When it is not seen, /sys is not
		// there at all, as in some containers.
		argv := append(append([]string{"find", "-H"}, append(slices.Compact(dirs), netClass)...), "-mindepth", "1", "-maxdepth", "1")
		if res, err := r.c.run(r.ctx, argv...); err == nil {
			got := map[string][]string{}
			for line := range strings.SplitSeq(string(res.Stdout), "\n") {
				if strings.HasPrefix(line, "/") {
					got[path.Dir(line)] = append(got[path.Dir(line)], path.Base(line))
				}
			}
			if len(got[netClass]) > 0 {
				r.names = got
			}
		}
	}
	if r.wants(applies.FactKmod) || r.wants(applies.FactDevices, "gpio", "kvm") {
		res, err := r.c.run(r.ctx, "find", "/dev", "-maxdepth", "2", "(", "-type", "c", "-o", "-type", "b", ")", "-exec", "stat", "-c", "%f %G %t %T %n", "--", "{}", "+")
		if err == nil {
			for line := range strings.SplitSeq(string(res.Stdout), "\n") {
				f := strings.SplitN(line, " ", 5)
				if len(f) != 5 {
					continue
				}
				mode, err1 := strconv.ParseUint(f[0], 16, 32)
				major, err2 := strconv.ParseUint(f[2], 16, 32)
				minor, err3 := strconv.ParseUint(f[3], 16, 32)
				if err1 == nil && err2 == nil && err3 == nil {
					if r.nodes == nil {
						r.nodes = map[string]node{}
					}
					r.nodes[f[4]] = node{mode: uint32(mode), group: f[1], kind: fmt.Sprintf("%d-%d", major, minor), block: uint32(mode)&0xf000 == 0x6000}
				}
			}
		}
	}
}

// open reports whether an ordinary account can open a node: everybody, or a group with
// members in it.
func (r *reader) open(n node) bool {
	if n.mode&0o006 != 0 {
		return true
	}
	if n.mode&0o060 == 0 || n.group == "root" {
		return false
	}
	lines, why := r.says("/etc/group")
	if why != "" {
		return true // nobody knows who is in it
	}
	for _, l := range lines {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "g" && f[1] == n.group {
			return f[2] != "0"
		}
	}
	// A group that the program does not count, such as "tty": its members are not known.
	return !slices.Contains([]string{"tty", "dialout", "tape", "sgx", "lp", "floppy", "messagebus", "systemd-journal"}, n.group)
}

// --- processes ------------------------------------------------------------------------------

// rightsProgram prints for each process of a container and for each one without root what it
// may do: "c" for a container, "u" for the account of a person and "p" for a service, the
// rights as the kernel writes them, and 1 when they are those of the machine and not of a
// space of users. Equal ones are printed once with their number. "first" says that process 1
// was seen: an account from which /proc hides the others sees none of them.
const rightsProgram = `BEGIN{for(i=1;i<ARGC;i++){f=ARGV[i];u="";c="";n=0;while((getline l<f)>0){split(l,p," ");if(p[1]=="Uid:")u=p[3];else if(p[1]=="NSpid:")n=split(l,q," ")-1;else if(p[1]=="CapEff:"){c=p[2];break}}close(f);` +
	`if(f=="/proc/1/status"&&c!="")print "first";if(c==""||u==""||(u=="0"&&n<2))continue;g=f;sub(/status$/,"uid_map",g);m="";w=0;while((getline l<g)>0){m=l;w++}close(g);split(m,p," ");x=(w==1&&p[1]=="0"&&p[2]=="0"&&p[3]=="4294967295");` +
	`if(w==0)x=1;k[(n>1?"c":(u>=1000&&u<60000?"u":"p")) " " c " " x]++}for(j in k)print j " " k[j];print "end";exit}`

func (r *reader) processes() {
	if !r.wants(applies.FactRights) && !r.wants(applies.FactAccounts) && !r.wants(applies.FactNetSetup) {
		return
	}
	res, err := r.c.run(r.ctx, "find", "/proc", "-mindepth", "2", "-maxdepth", "2", "-name", "status", "-exec", "awk", rightsProgram, "{}", "+")
	if err != nil {
		return
	}
	first, ends := false, false
	defer func() { r.rightsRead = r.rightsRead && first && ends }()
	r.rightsRead = true
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		f := strings.Fields(line)
		if len(f) == 1 {
			first, ends = first || f[0] == "first", ends || f[0] == "end"
		}
		if len(f) != 4 {
			continue
		}
		caps, err := strconv.ParseUint(f[1], 16, 64)
		n, err2 := strconv.Atoi(f[3])
		if err != nil || err2 != nil {
			r.rightsRead = false
			return
		}
		if f[0] != "c" {
			r.others += n
		}
		r.rights = append(r.rights, rights{caps: caps, container: f[0] == "c", person: f[0] == "u", full: f[2] == "1"})
	}
}

// fileRights names the rights that programs get from their files, whoever starts them, and
// what it could not find out. Without the program getcap the scripts of the packages say it:
// no package of Debian brings a file with such rights, its script gives them.
func (r *reader) fileRights() (names []string, why string) {
	take := func(text string) {
		for line := range strings.SplitSeq(strings.ToLower(text), "\n") {
			found := capNameRE.FindAllString(line, -1)
			if strings.HasPrefix(line, "/") && len(found) == 0 && strings.Contains(line, "=") {
				found = []string{"cap_sys_admin"} // "=ep" stands for all of them
			}
			names = append(names, found...)
		}
	}
	if res, err := r.c.run(r.ctx, append([]string{"getcap", "-r"}, setuidDirs...)...); err == nil {
		take(string(res.Stdout))
		return names, ""
	}
	if r.facts.OS == nil || r.facts.Pkg["dpkg"].Manager != model.ManagerDpkg {
		return nil, "Which programs have rights of their own could not be read."
	}
	res, err := r.c.run(r.ctx, "find", dpkgInfo, "-name", "*.postinst", "-exec", "grep", "-hoE", "setcap .*", "{}", "+")
	if err != nil || strings.Contains(string(res.Stderr), "ermission denied") {
		return nil, "Which programs have rights of their own could not be read."
	}
	take(string(res.Stdout))
	return names, ""
}

var capNameRE = regexp.MustCompile(`cap_[a-z_]+`)

// capabilities are the numbers of the rights that a condition can name.
var capabilities = map[string]uint{"CAP_NET_ADMIN": 12, "CAP_NET_RAW": 13, "CAP_SYS_MODULE": 16, "CAP_SYS_ADMIN": 21, "CAP_PERFMON": 38, "CAP_BPF": 39, "CAP_SYS_RESOURCE": 24}

// --- parts of the kernel --------------------------------------------------------------------

// plainAlias is an old name of a driver, "mpt2sas". Only root can have a part loaded by a
// name that the kernel does not make itself: each request of the kernel has a word in front.
var (
	plainAlias = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	tableAlias = regexp.MustCompile(`^(ipt|ip6t|ebt|arpt|xt|tcp|ip_set|ip_conntrack|nf|ip|ip6|iptable|ip6table|arptable|ebtable)_`)
	nodeAlias  = regexp.MustCompile(`^(devname:|char-major-|block-major-)`)
	// rootAlias are names that only a program of root can make the kernel ask for: levels of a
	// RAID, kinds of the NVMe server, codecs that a sound card names.
	rootAlias = regexp.MustCompile(`^(md-|dm-raid|nvmet-transport-|snd-hda-codec-|tcp-ulp-|rpc-auth-gss-|scsi_dh)`)
)

// ways sorts the names of a part. account is true when an ordinary account can make the
// kernel ask for one of them, and node names what has to be opened for another one.
func (r *reader) way(alias string) bool {
	switch {
	case nodeAlias.MatchString(alias):
		for name, n := range r.nodes {
			if dev, ok := strings.CutPrefix(alias, "devname:"); ok {
				if name == "/dev/"+dev && r.open(n) {
					return true
				}
				continue
			}
			kind := "char-major-"
			if n.block {
				kind = "block-major-"
			}
			major, _, _ := strings.Cut(n.kind, "-")
			if (alias == kind+n.kind || alias == kind+major+"-*" || alias == kind+major) && r.open(n) {
				return true
			}
		}
		return r.nodes == nil // nobody knows which nodes there are
	case kernelparts.DiagName(alias), rootAlias.MatchString(alias):
		return false
	case plainAlias.MatchString(alias) && !tableAlias.MatchString(alias):
		return false
	}
	return true
}

func (r *reader) modules() {
	if !r.wants(applies.FactKmod) {
		return
	}
	k := r.kernel
	var look []string
	for _, a := range r.by[applies.FactKmod] {
		name := moduleName(a.Name)
		switch {
		case k == nil || k.Loaded == nil || k.BuiltIn == nil || k.OnDisk == nil:
			r.set(a, model.NotRead("The list of kernel parts could not be read."))
		case k.Loaded[name] && k.SameBuild && k.Stopped(name): // somebody has written the line, and it stops no part that is in already
			r.set(a, model.Reading{Values: []string{model.ModuleLoaded, model.ModuleBlocked}, Shown: "loaded, and modprobe holds it off after a restart"})
		case k.Loaded[name]:
			r.set(a, model.ReadValue(model.ModuleLoaded, ""))
		case k.BuiltIn[name]:
			r.set(a, model.ReadValue(model.ModuleBuiltIn, ""))
		case !k.SameBuild:
			r.set(a, model.NotRead("The kernel that runs is another build than the one on the disk."))
		case !k.OnDisk[name]:
			r.set(a, model.ReadValue(model.ModuleMissing, ""))
		case k.LoadingOff:
			r.set(a, model.ReadValue(model.ModuleBlocked, "blocked: the kernel loads nothing more"))
		case k.Stopped(name):
			r.set(a, model.ReadValue(model.ModuleBlocked, ""))
		default:
			look = append(look, name)
		}
	}
	if len(look) == 0 {
		return
	}
	var loads, listed, plugs map[string]bool
	if k.Asks != nil {
		loads, listed = r.loadable(k, false), r.loadable(k, true)
		plugs = r.opened(k, func(part string) bool {
			return slices.ContainsFunc(k.Buses[part], func(bus string) bool {
				return slices.Contains(outerBuses, bus) || bus == "pci" && k.Loaded["thunderbolt"] // a card in a box with a cable
			})
		})
	}
	for _, a := range r.by[applies.FactKmod] {
		switch name := moduleName(a.Name); {
		case !slices.Contains(look, name):
		case loads == nil:
			r.set(a, model.NotRead("By whom `"+name+"` can be loaded could not be read."))
		case loads[name]:
			r.set(a, model.ReadValue(model.ModuleAccounts, "not loaded, and an account can load it"))
		case listed[name]:
			r.set(a, model.ReadValue(model.ModuleBlacklisted, "blacklisted"))
		case plugs[name]:
			r.set(a, model.ReadValue(model.ModulePlug, "not loaded, and a device that is plugged in has it loaded"))
		default:
			r.set(a, model.ReadValue(model.ModuleDevice, "not loaded"))
		}
	}
}

// loadable are the parts that an ordinary account can have loaded, with those that come with
// them. It takes more for possible than package kernelparts does, which says "in use" and
// needs a proof for that. Here the proof is needed for the other answer: every name by which
// the kernel can ask for a part counts, when it is not known that nobody but root or a device
// makes it ask for that name. ignore leaves the "blacklist" lines out.
func (r *reader) loadable(k *kernelparts.Machine, ignore bool) map[string]bool {
	asked := map[string]bool{}
	for _, x := range k.Asks.Names {
		if !asked[x.Part] && r.way(x.Name) && (ignore || k.Listed == nil || !k.Listed(x.Part)) {
			asked[x.Part] = true
		}
	}
	rds := k.Loaded["rds"] || k.BuiltIn["rds"] || asked["rds"]
	out := r.opened(k, func(part string) bool { return asked[part] || k.ByName(part) || rds && strings.HasPrefix(part, "rds_") })
	there := func(part string) bool { return out[part] || k.Loaded[part] || k.BuiltIn[part] }
	diag := map[string]bool{}
	for _, x := range k.Asks.Names {
		if kernelparts.DiagName(x.Name) && (ignore || k.Listed == nil || !k.Listed(x.Part)) && k.Diag(x.Part, there) {
			diag[x.Part] = true
		}
	}
	maps.Copy(out, r.opened(k, func(part string) bool { return diag[part] }))
	return out
}

// opened are the parts on the disk that a rule names, with all that are loaded with them.
func (r *reader) opened(k *kernelparts.Machine, names func(part string) bool) map[string]bool {
	out := map[string]bool{}
	var open func(part string)
	open = func(part string) {
		if out[part] || k.Stopped(part) {
			return
		}
		out[part] = true
		for _, other := range k.Asks.Needs[part] {
			open(other)
		}
	}
	for part := range k.OnDisk {
		if names(part) {
			open(part)
		}
	}
	return out
}

// outerBuses are those with a plug on the outside of a machine. A card inside of it is not
// put in by somebody who passes by.
var outerBuses = []string{"usb", "hid", "sdio", "mmc", "memstick", "pcmcia", "ieee1394", "tbsvc", "typec", "serio", "input", "scsi", "parport", "greybus", "w1"}

// --- disks, tunnels, servers, libraries ---------------------------------------------------------

// maxDisks is how many disks with ext4 are asked for their features.
const maxDisks = 6

var devPathRE = regexp.MustCompile(`^/dev/[A-Za-z0-9/_.+-]{1,100}$`)

// disks asks the first block of each ext4 disk for its features. dumpe2fs opens the disk to
// read, and with -h it prints the header alone.
func (r *reader) disks() {
	if !r.wants(applies.FactDiskOptions) {
		return
	}
	set, why := map[string]bool{}, ""
	seen := map[string]bool{}
	switch _, there := r.facts.Pkg["udisks2"]; {
	case !r.mountsRead:
		why = "The list of mounted disks could not be read."
	case r.mountsHidden:
		why = "What containers and services have mounted could not be read."
	case there:
		why = "udisks2 lets a person mount a disk of its own."
	default:
		// A disk that is not mounted now has options that nobody can read.
		if more := r.mountable([]string{"ext4", "ext3", "ext2"}); !slices.Equal(more.Values, []string{model.ReadNone}) {
			why = "A disk with ext4 that is not mounted now can be mounted without root."
		}
	}
	for _, m := range r.mounts {
		if m.kind != "ext4" && m.kind != "ext3" && m.kind != "ext2" {
			continue
		}
		for o := range strings.SplitSeq(m.options, ",") {
			set[o] = true
		}
		if seen[m.device] {
			continue
		}
		seen[m.device] = true
		if len(seen) > maxDisks || !devPathRE.MatchString(m.device) || strings.Contains(m.device, "..") {
			why = "The options of a disk with ext4 could not be read."
			continue
		}
		res, err := r.c.run(r.ctx, "dumpe2fs", "-h", m.device)
		found := false
		if err == nil && res.ExitCode == 0 {
			for line := range strings.SplitSeq(string(res.Stdout), "\n") {
				if features, ok := strings.CutPrefix(line, "Filesystem features:"); ok {
					found = true
					list := strings.Fields(features)
					for _, f := range list {
						set[f] = true
					}
					// A disk that was made as ext3 has no extents, and its files take another way.
					set[applies.NoExtent] = set[applies.NoExtent] || !slices.Contains(list, "extent") && !slices.Contains(list, "extents")
				}
				// The superblock can switch an option on that the list of mounts does not show.
				if defaults, ok := strings.CutPrefix(line, "Default mount options:"); ok {
					for _, f := range strings.Fields(defaults) {
						set[f] = true
					}
				}
				if strings.HasPrefix(line, "Journal device:") {
					set[applies.OuterJournal] = true
				}
			}
		}
		if !found {
			why = "The options of the ext4 disks could not be read."
		}
	}
	for _, a := range r.by[applies.FactDiskOptions] {
		var on []string
		for _, n := range a.Names {
			if set[n] {
				on = append(on, n)
			}
		}
		switch {
		case len(on) > 0:
			r.set(a, model.ReadValue(applies.On, strings.Join(on, ", ")+" on"))
		case why != "":
			r.set(a, model.NotRead(why))
		case len(seen) == 0:
			r.set(a, model.ReadValue(applies.Off, "no disk with ext4"))
		default:
			r.set(a, model.ReadValue(applies.Off, "off"))
		}
	}
}

// plainCards are drivers of network cards whose code has nothing that decrypts, neither TLS
// nor IPsec nor MACsec. A driver that is not here is not known.
var plainCards = wordSet("virtio_net", "vmxnet3", "e1000", "e1000e", "xen_netfront", "vif", "hv_netvsc", "8139cp", "8139too", "pcnet32")

var countRE = regexp.MustCompile(`(?:SAD count|IN|OUT|FWD) +([0-9]+)`)

// tunnels asks for IPsec and for what the network cards can do.
func (r *reader) tunnels() {
	netAdmin := slices.ContainsFunc(r.rights, func(x rights) bool { return x.container && x.caps&(1<<capabilities["CAP_NET_ADMIN"]) != 0 })
	for _, a := range r.by[applies.FactNetSetup] {
		switch a.Name {
		case "ipsec":
			n, whole := 0, true
			for _, what := range []string{"state", "policy"} {
				res, err := r.c.run(r.ctx, "ip", "xfrm", what, "count")
				found := [][]string(nil)
				if err == nil && res.ExitCode == 0 {
					found = countRE.FindAllStringSubmatch(string(res.Stdout), -1)
				}
				whole = whole && len(found) > 0
				for _, m := range found {
					x, _ := strconv.Atoi(m[1])
					n += x
				}
			}
			switch {
			case n > 0:
				r.set(a, model.ReadValue(model.ReadSome, "IPsec is set up"))
			case !whole:
				r.set(a, model.NotRead("Whether IPsec is set up could not be read."))
			case netAdmin || !r.rightsRead || !r.oneNetwork:
				r.set(a, model.NotRead("Another network on the machine can have IPsec of its own, and nobody looked into it."))
			default:
				r.set(a, model.ReadValue(model.ReadNone, "no IPsec"))
			}
		case "card-that-decrypts":
			res, err := r.c.run(r.ctx, "find", netClass+"/", "-mindepth", "1", "-maxdepth", "1", "-exec", "awk",
				`BEGIN{for(i=1;i<ARGC;i++){f=ARGV[i] "/device/uevent";while((getline l<f)>0)if(l~/^DRIVER=/)print l;close(f)}print "end";exit}`, "{}", "+")
			drivers, other := []string{}, ""
			if err != nil || !strings.HasSuffix(strings.TrimSpace(string(res.Stdout)), "end") {
				r.set(a, model.NotRead("The drivers of the network cards could not be read."))
				continue
			}
			for line := range strings.SplitSeq(string(res.Stdout), "\n") {
				if d, ok := strings.CutPrefix(line, "DRIVER="); ok && !slices.Contains(drivers, d) {
					if drivers = append(drivers, d); !plainCards[d] {
						other = d
					}
				}
			}
			switch {
			case other != "":
				r.set(a, model.NotRead("Whether the driver "+other+" decrypts is not known."))
			case !r.oneNetwork:
				r.set(a, model.NotRead("Another network on the machine can have a card of its own, and nobody looked into it."))
			case len(drivers) == 0:
				r.set(a, model.ReadValue(model.ReadNone, "no network card"))
			default:
				r.set(a, model.ReadValue(model.ReadNone, "the network card is "+strings.Join(drivers, ", ")))
			}
		case "load-balancer":
			text, ok := r.proc[ipvsFile]
			switch n := strings.Count(string(text), "\n"); {
			case ok && n > 3:
				r.set(a, model.ReadValue(model.ReadSome, "the load balancer has services"))
			case r.kernel != nil && r.kernel.Loaded != nil && !r.kernel.Loaded["ip_vs"]:
				r.set(a, model.ReadValue(model.ReadNone, "no load balancer"))
			default:
				r.set(a, model.NotRead("Whether the load balancer has services could not be read."))
			}
		default:
			r.set(a, model.NotRead("Nobody has asked for it."))
		}
	}
}

// instances asks the settings of servers. Everything that starts something on the machine is
// looked at for it, once for all of them.
func (r *reader) instances() {
	of := map[string][]applies.Ask{}
	for _, a := range r.by[applies.FactInstances] {
		of[a.Name] = append(of[a.Name], a)
	}
	about := &model.Facts{OS: r.facts.OS, Pkg: r.facts.Pkg}
	c := &collector{t: r.c.t, live: true, facts: about}
	r.sshd(c, of["sshd"])
	for _, name := range applies.Servers() {
		list := of[name]
		if len(list) == 0 {
			continue
		}
		var keys []string
		for _, a := range list {
			keys = append(keys, a.Key)
		}
		answers := c.askServer(r.ctx, name, keys)
		for _, a := range list {
			r.set(a, answers[a.Key])
		}
	}
}

// sshd asks the settings of every sshd, with those of its Match blocks and of the options that it
// was started with.
func (r *reader) sshd(c *collector, list []applies.Ask) {
	if len(list) == 0 {
		return
	}
	keys := []string{}
	for _, a := range list {
		keys = append(keys, a.Settings()...)
	}
	slices.Sort(keys)
	// What a detection has asked a moment ago is not asked again: it is every file that starts
	// something on the machine.
	if hasSettings(r.facts, "sshd", keys) {
		for _, a := range list {
			r.set(a, sshdReading(r.facts, a.Key))
		}
		return
	}
	req := model.FactRequest{Fact: model.FactInstances, Name: "sshd", Keys: model.Keys(slices.Compact(keys)...)}
	if err := c.serve("reading the settings of sshd", r.ctx, []model.FactRequest{req}); err != nil {
		for _, a := range list {
			r.set(a, model.NotRead("The settings of sshd could not be read."))
		}
		return
	}
	for _, a := range list {
		r.set(a, sshdReading(c.facts, a.Key))
	}
}

// hasSettings reports whether all these settings of a server were asked for before, with an
// answer or a reason for each instance of it.
func hasSettings(facts *model.Facts, server string, keys []string) bool {
	all, listed := facts.Instances[server]
	return listed && !slices.ContainsFunc(all, func(x model.Instance) bool {
		return x.NotUnderstood() == "" && x.WhyUnknown(model.InstanceSettings) == "" && slices.ContainsFunc(keys, func(key string) bool {
			_, ok := x.Settings[key]
			return !ok && x.WhyUnknown(model.InstanceSetting(key)) == ""
		})
	})
}

// sshdReading is what every sshd of the machine has for a setting.
func sshdReading(facts *model.Facts, key string) model.Reading {
	why := func(list []model.UnknownFact) bool {
		return slices.ContainsFunc(list, func(u model.UnknownFact) bool { return strings.HasPrefix(u.Path, model.UnknownInstances("sshd")) })
	}
	all, listed := facts.Instances["sshd"]
	if !listed || why(facts.Unknown) {
		return model.NotRead("Whether another sshd is there could not be read.")
	}
	out, shown := []string{}, []string{}
	add := func(value, text string) {
		if !slices.Contains(out, value) {
			out, shown = append(out, value), append(shown, text)
		}
	}
	runs := 0
	for i := range all {
		x := &all[i]
		if use := x.InUse(); use != nil && !*use {
			continue
		}
		runs++
		if x.NotUnderstood() != "" || x.WhyUnknown(model.InstanceSettings) != "" {
			return model.NotRead("The settings of sshd could not be read.")
		}
		get := func(key string) ([]model.Setting, bool) {
			list, ok := x.Settings[key]
			return list, ok && x.WhyUnknown(model.InstanceSetting(key)) == ""
		}
		switch key {
		case applies.SSHDInternalSFTP:
			subsystem, ok1 := get("subsystem")
			force, ok2 := get("forcecommand")
			if !ok1 || !ok2 {
				return model.NotRead("The file transfer of sshd could not be read.")
			}
			used := slices.ContainsFunc(slices.Concat(subsystem, force), func(s model.Setting) bool { return s.Redacted || strings.Contains(s.Value, "internal-sftp") })
			if used {
				add(applies.Used, "internal-sftp")
			} else {
				add(applies.NotUsed, "sftp-server")
			}
		case applies.SSHDMatchNone:
			none := false
			for _, k := range []string{"authorizedprincipalsfile", "trustedusercakeys", "banner"} {
				list, ok := get(k)
				if !ok {
					return model.NotRead("The Match blocks of sshd could not be read.")
				}
				none = none || slices.ContainsFunc(list, func(s model.Setting) bool {
					return s.Context == matchContext && (s.Redacted || strings.EqualFold(s.Value, "none"))
				})
			}
			if none {
				add(applies.Used, "a Match block sets it to none")
			} else {
				add(applies.NotUsed, "no Match block sets it to none")
			}
		default:
			list, ok := get(key)
			if !ok || len(list) == 0 {
				return model.NotRead("The setting of sshd could not be read.")
			}
			for _, s := range list {
				value := strings.ToLower(strings.TrimSpace(s.Value))
				if s.Redacted || value == "" {
					return model.NotRead("The setting of sshd could not be read.")
				}
				text := value
				if s.Context == matchContext {
					text += " for some logins"
				}
				add(value, text)
			}
		}
	}
	if runs == 0 {
		return model.ReadValue(applies.NoServer, "no sshd runs")
	}
	return model.Reading{Values: out, Shown: strings.Join(shown, ", ")}
}

// sonames are the names by which a program asks for the library of a package.
var sonames = map[string]string{
	"libxml2": "libxml2.so", "libx11-6": "libX11.so", "libexpat1": "libexpat", "libcurl4t64": "libcurl.so", "libcurl3t64-gnutls": "libcurl-gnutls.so", "libtirpc3t64": "libtirpc.so",
	"libgnutls30t64": "libgnutls.so", "libssl3t64": "libssl.so",
}

// ownPlaces are where programs stand that no package brought.
var ownPlaces = []string{"/usr/local", "/opt", "/srv", "/home", "/root"}

// outside searches the programs outside of packages for the names of libraries. The answer
// has the names that were found and never a file. whole is false when a folder could not be
// read or the time was over.
func (r *reader) outside(names []string) (found map[string]bool, whole bool) {
	argv := append(append([]string{"find", "-H"}, ownPlaces...), "-xdev", "-type", "f", "(", "-perm", "-0100", "-o", "-name", "*.so*", ")", "-size", "+1k", "-exec", "grep", "-hoF", "-m", "1")
	for _, n := range names {
		argv = append(argv, "-e", n)
	}
	res, err := r.c.run(r.ctx, append(argv, "--", "{}", "+")...)
	if err != nil || strings.Contains(string(res.Stderr), "ermission denied") {
		return nil, false
	}
	found = map[string]bool{}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		found[strings.TrimSpace(line)] = true
	}
	return found, true
}

// libraries finds out who uses a library: the packages that need it, the programs outside of
// packages, and what runs with it.
func (r *reader) libraries() {
	var names []string
	for _, a := range r.by[applies.FactLibraryUsers] {
		if _, there := r.facts.Pkg[a.Name]; there && sonames[a.Name] != "" && !slices.Contains(names, sonames[a.Name]) {
			names = append(names, sonames[a.Name])
		}
	}
	found, whole := map[string]bool{}, true
	if len(names) > 0 {
		found, whole = r.outside(names)
	}
	for _, a := range r.by[applies.FactLibraryUsers] {
		if r.facts.Pkg == nil {
			r.set(a, model.NotRead("The list of packages could not be read."))
			continue
		}
		if _, there := r.facts.Pkg[a.Name]; !there {
			r.set(a, model.ReadValue(model.ReadNone, a.Name+" is not installed"))
			continue
		}
		known := func(name string) bool {
			return slices.ContainsFunc(a.Except, func(p string) bool { ok, _ := path.Match(p, name); return ok })
		}
		var users []string
		blind := false
		for name := range r.facts.Pkg {
			needs, read := r.facts.Depends[name]
			if blind = blind || !read; slices.Contains(needs, a.Name) && !known(name) {
				users = append(users, name)
			}
		}
		if found[sonames[a.Name]] {
			users = append(users, "a program outside of the packages")
		}
		blind = blind || !whole || sonames[a.Name] == ""
		if r.running != nil {
			for _, u := range r.running.Packages {
				if u.Package != a.Name {
					continue
				}
				for _, program := range r.running.Programs {
					if slices.Contains(u.Programs, program.Name) && program.Package == "" {
						users = append(users, program.Name)
					}
				}
			}
		}
		slices.Sort(users)
		switch users = slices.Compact(users); {
		case len(users) > 0:
			text := strings.Join(users[:min(len(users), 3)], ", ")
			if n := len(users) - 3; n > 0 {
				text += fmt.Sprintf(" and %d more", n)
			}
			r.set(a, model.ReadValue(model.ReadSome, text))
		case blind || r.running == nil || !r.running.Complete:
			r.set(a, model.NotRead("Who uses "+a.Name+" could not be read in full."))
		default:
			r.set(a, model.ReadValue(model.ReadNone, "no other program"))
		}
	}
}
