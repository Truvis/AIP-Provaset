package kernelparts

import (
	"slices"
	"strings"
)

// Asks is what makes the kernel load parts by itself. A program opens a socket of a kind that
// the kernel does not know yet, the kernel runs modprobe with a name such as "net-pf-38", and
// modules.alias says which part has that name. Most of these requests need no rights at all.
type Asks struct {
	// Names are the names under which the kernel asks for parts, as modules.alias and the
	// configuration of modprobe give them. Those of devices on a bus are not among them.
	Names []Ask
	// Needs are the parts that are loaded together with a part.
	Needs map[string][]string
	// Hard are those of them without which the part cannot be loaded at all (modules.dep). The
	// others are wishes (modules.softdep).
	Hard map[string][]string
	// Ignored reports a part that modprobe leaves out when it was asked for by one of its names
	// ("blacklist").
	Ignored func(part string) bool
	// Nodes are the files of devices that every account may open, without "/dev/".
	Nodes map[string]bool
	// Disciplines is false when only root has line disciplines loaded (dev.tty.ldisc_autoload).
	Disciplines bool
	// Namespaces is false when an ordinary account cannot make a user namespace. In one of its
	// own it has the rights that mounting, netfilter and links ask for.
	Namespaces bool

	open map[string]bool // what an account can have loaded, once it was asked for
}

// Ask is one name and the part behind it.
type Ask struct{ Name, Part string }

type sure byte

const (
	no sure = iota
	maybe
	yes
)

// Every account has these asked for: a socket of a family or protocol, and a program of
// another form. partsByAll are asked for by their own names, by a socket of AF_ALG.
var (
	askedByAll = []string{"net-pf-", "can-proto-", "bt-proto-", "binfmt-"}
	partsByAll = []string{"algif_"}
)

// askedInNamespace are asked for with rights that an account has in a user namespace of its own:
// file systems, netfilter, kinds of links, the rules of traffic, IPsec.
var askedInNamespace = []string{"fs-", "nft-", "nfnetlink-", "nf-", "nf_", "nfct-", "ip_set", "ip_conntrack", "ip_nat", "ipt_", "ip6t_", "arpt_", "ebt_", "xt_", "rtnl-", "net-sch-", "net-cls-", "net-act-", "ematch-",
	"xfrm-", "net-l2tp-", "vport-", "team-", "can-gw", "crypto-"}

// partsInNamespace are parts that the kernel asks for by their own name there.
var partsInNamespace = []string{"sch_", "cls_", "act_", "em_", "xt_", "ipt_", "ip6t_", "arpt_", "ebt_", "iptable_", "ip6table_", "arptable_", "ebtable_", "nft_", "nf_", "ip_vs", "ip_set", "nls_"}

// ByName reports whether the kernel asks for a part by its own name for an ordinary account,
// in a user namespace or without one. A "blacklist" line does not stop that.
func (k *Machine) ByName(part string) bool {
	return begins(part, partsByAll) || begins(part, partsInNamespace) || slices.Contains(plainRequests, part)
}

// plainRequests are the other parts that the kernel asks for without a word in front of the
// name, where the one who makes it ask need not be root of the machine: found by reading every
// call of request_module in Linux 6.12.122. An ioctl on any socket asks for the first two, and 6lowpan for
// those of the last line as soon as it is loaded.
var plainRequests = []string{"bridge", "8021q", "br_netfilter", "pppoatm", "br2684", "mpoa", "clip", "lec", "nfnetlink_log", "ts_kmp", "ts_bm", "ts_fsm",
	"nhc_dest", "nhc_fragment", "nhc_hop", "nhc_ipv6", "nhc_mobility", "nhc_routing", "nhc_udp"}

func begins(name string, with []string) bool {
	return slices.ContainsFunc(with, func(p string) bool { return strings.HasPrefix(name, p) })
}

// Stopped reports whether modprobe is told not to load a part, or another one that it cannot
// do without. modprobe loads those first, by the same lines, and gives up when one fails:
// "install l2tp_core /bin/false" keeps l2tp_ip away too.
func (k *Machine) Stopped(part string) bool {
	if k.Blocked == nil {
		return false
	}
	if k.Blocked(part) {
		return true
	}
	return k.Asks != nil && slices.ContainsFunc(k.Asks.Hard[part], func(n string) bool { return !k.Loaded[n] && !k.BuiltIn[n] && k.Blocked(n) })
}

// DiagName reports whether a name loads the part that tells about the sockets of a family.
func DiagName(name string) bool { return strings.HasPrefix(name, "net-pf-16-proto-4-type-") }

// Diag reports whether the kernel loads such a part. It does so for a family that is there
// already (sock_load_diag_module in net/core/sock_diag.c), so what the part needs has to be
// there, and the part never brings its family along.
func (k *Machine) Diag(part string, there func(part string) bool) bool {
	return !slices.ContainsFunc(k.Asks.Needs[part], func(n string) bool { return !strings.HasSuffix(n, "_diag") && !there(n) })
}

// canLoad reports whether an ordinary account can have a part loaded.
func (k *Machine) canLoad(part string) sure {
	a := k.Asks
	if a == nil {
		return maybe
	}
	if a.open == nil {
		a.open = map[string]bool{}
		for part := range k.OnDisk {
			if begins(part, partsByAll) || slices.Contains(plainRequests, part) || a.Namespaces && begins(part, partsInNamespace) {
				k.opens(part)
			}
		}
		for _, x := range a.Names {
			if !DiagName(x.Name) && a.asked(x.Name) && (a.Ignored == nil || !a.Ignored(x.Part)) {
				k.opens(x.Part)
			}
		}
		for _, x := range a.Names {
			if DiagName(x.Name) && (a.Ignored == nil || !a.Ignored(x.Part)) && k.Diag(x.Part, k.there) {
				k.opens(x.Part)
			}
		}
		// A socket of RDS asks for the ways to send, and some distributions load RDS for nobody.
		if k.there("rds") {
			for part := range k.OnDisk {
				if strings.HasPrefix(part, "rds_") {
					k.opens(part)
				}
			}
		}
		// The algorithms are reached through a socket of AF_ALG, or with the rights above.
		if k.there("af_alg") {
			for _, x := range a.Names {
				if strings.HasPrefix(x.Name, "crypto-") && (a.Ignored == nil || !a.Ignored(x.Part)) {
					k.opens(x.Part)
				}
			}
		}
	}
	if a.open[part] {
		return yes
	}
	return no
}

// opens notes a part and those that are loaded with it.
func (k *Machine) opens(part string) {
	if k.Asks.open[part] || k.Stopped(part) {
		return
	}
	k.Asks.open[part] = true
	for _, other := range k.Asks.Needs[part] {
		k.opens(other)
	}
}

// there reports whether an account gets at a part: it is in the kernel, loaded, or can be.
func (k *Machine) there(part string) bool {
	return k.Loaded[part] || k.BuiltIn[part] || part == "af_alg" && k.Settings["CRYPTO_USER_API"] == 'y' || k.Asks.open[part]
}

func (a *Asks) asked(name string) bool {
	if node, ok := strings.CutPrefix(name, "devname:"); ok {
		return a.Nodes[node]
	}
	if strings.HasPrefix(name, "tty-ldisc-") {
		return a.Disciplines
	}
	return begins(name, askedByAll) || a.Namespaces && begins(name, askedInNamespace)
}
