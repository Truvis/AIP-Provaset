package ask

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"provaset/internal/realtest"
)

// The questions to the kernel. Each one is a command that is a constant of this file, with a
// word of the closed list in it. Nothing is copied to the machine.
//
// perl and python3 run a program of ours that makes one system call, closes what it got and
// prints "taken" or "refused" with the number of the error. perl is a part of every Debian
// and Ubuntu (perl-base is essential there), python3 of every Red Hat system.

// perlAsk makes the call in perl. 321, 298: bpf and perf_event_open on x86-64, 280 and 241
// on ARM 64. io_uring_setup is 425 on both. A program of 32 bits on such a processor, as on
// many a Raspberry Pi, has other numbers: 298 is then another call altogether. So a pointer
// has to have 8 bytes, or nothing is called.
//
//   - bpf: BPF_PROG_LOAD, a socket filter of two instructions, r0 = 0 and exit, and 48 bytes
//     of values, which every kernel with the call knows.
//   - perf: a clock of the own process, switched off, without the hypervisor, and without the
//     kernel or with it (97 and 65).
//   - io_uring: one place, no option.
const perlAsk = `use POSIX ();my $q=shift;my $n={"x86_64",[321,298],"aarch64",[280,241]}->{(POSIX::uname())[4]};` +
	`if(!$n||length(pack("p",""))<8){print "processor\n";exit}my $r;$!=0;` +
	`if($q eq "bpf-program"){my $i=pack("CCsl",0xb7,0,0,0).pack("CCsl",0x95,0,0,0);my $l="GPL\0";my $b=pack("LLPP",1,2,$i,$l);$b.="\0"x(48-length $b);$r=syscall($n->[0],5,$b,48)}` +
	`elsif($q=~/^perf-/){my $a=pack("LLQQQQQLLQ",1,64,1,0,0,0,$q eq "perf-with-kernel"?65:97,0,0,0);$r=syscall($n->[1],$a,0,-1,-1,0)}` +
	`elsif($q eq "io-uring"){my $p="\0"x120;$r=syscall(425,1,$p)}` +
	`else{my %f=("sctp",[2,1,132],"tipc",[30,4,0],"alg",[38,5,0],"mptcp",[2,1,262]);$r=socket(my $s,$f{$q}[0],$f{$q}[1],$f{$q}[2])?0:-1}` +
	`print $r<0?"refused ".($!+0)."\n":"taken\n"`

// pythonAsk is the same in Python, on one line, because no argument of a command may have a
// line end. 41 and 198 are socket(). The file numbers are closed by the end of the program.
const pythonAsk = `import ctypes as C,os,struct as S,sys;q=sys.argv[1];n={"x86_64":(321,298,41),"aarch64":(280,241,198)}.get(os.uname().machine) if S.calcsize("P")==8 else 0;` +
	`c=C.CDLL(None,use_errno=True).syscall;B=C.create_string_buffer;i=B(S.pack("=BBhiBBhi",0xb7,0,0,0,0x95,0,0,0));l=B(b"GPL");` +
	`f={"sctp":(2,1,132),"tipc":(30,4,0),"alg":(38,5,0),"mptcp":(2,1,262)};` +
	`r=0 if not n else c(n[0],5,B(S.pack("=IIQQ",1,2,C.addressof(i),C.addressof(l)).ljust(48,bytes(1)),48),48) if q=="bpf-program" ` +
	`else c(n[1],B(S.pack("=IIQQQQQIIQ",1,64,1,0,0,0,65 if q=="perf-with-kernel" else 97,0,0,0),64),0,-1,-1,0) if q[:5]=="perf-" ` +
	`else c(425,1,B(120)) if q=="io-uring" else c(n[2],*f[q]);` +
	`print("processor" if not n else "refused %d"%C.get_errno() if r<0 else "taken")`

// errnos are the errors that the kernel answers with, and whether one is a no to the
// question. The others, such as no memory, say nothing about the door.
var errnos = map[int]struct {
	name string
	no   bool
}{
	1: {"EPERM", true}, 13: {"EACCES", true}, 28: {"ENOSPC", false}, 38: {"ENOSYS", true}, 87: {"EUSERS", false}, 92: {"ENOPROTOOPT", true},
	93: {"EPROTONOSUPPORT", true}, 94: {"ESOCKTNOSUPPORT", true}, 97: {"EAFNOSUPPORT", true},
	11: {"EAGAIN", false}, 12: {"ENOMEM", false}, 22: {"EINVAL", false}, 24: {"EMFILE", false}, 7: {"E2BIG", false}, 14: {"EFAULT", false},
}

// identity is who asks.
type identity struct {
	why      string // why this account asks nothing, "" when it may
	filtered bool   // behind a filter of system calls, as in a container
}

// who reads once whether the login is an ordinary account. Root, and everybody with a
// capability, is none: what they may do says nothing about the others.
func (r *Runner) who(ctx context.Context) identity {
	if r.self != nil {
		return *r.self
	}
	out, err := r.run(ctx, "cat", "/proc/self/status")
	id := identity{}
	switch {
	case err != nil:
		return identity{why: "nobody knows which rights the account of the scan has: " + err.Error()} // asked again next time
	case out.ExitCode != 0:
		id.why = "nobody knows which rights the account of the scan has"
	default:
		f := map[string]string{}
		for line := range strings.SplitSeq(string(out.Stdout), "\n") {
			if name, v, ok := strings.Cut(line, ":"); ok {
				f[name] = strings.TrimSpace(v)
			}
		}
		uids, caps := strings.Fields(f["Uid"]), f["CapEff"]
		switch {
		case len(uids) != 4 || !capRE.MatchString(caps):
			id.why = "nobody knows which rights the account of the scan has"
		case uids[0] == "0" || uids[1] == "0" || uids[2] == "0":
			id.why = "the scan logs in as root, and what root may do says nothing about ordinary accounts"
		case strings.Trim(caps, "0") != "":
			id.why = "the account of the scan has rights of root, so its answer says nothing about ordinary accounts"
		}
		id.filtered = f["Seccomp"] == "2"
	}
	r.self = &id
	return id
}

var capRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

// Account says in words who asks the kernel.
func (r *Runner) Account() string {
	if r.self != nil && r.self.filtered {
		return "the account of the scan, without rights of root, behind a filter of system calls as in a container"
	}
	return "the account of the scan, without rights of root"
}

func (r *Runner) run(ctx context.Context, argv ...string) (*Output, error) {
	if r.commands >= MaxCommands {
		return nil, fmt.Errorf("the scan has already run %d commands for real tests", MaxCommands)
	}
	r.commands++
	out, err := r.Machine.Run(ctx, argv, StepTime)
	if err == nil {
		r.received += int64(len(out.Stdout) + len(out.Stderr))
		if len(out.Stdout)+len(out.Stderr) > MaxRead {
			return nil, errTooMuch
		}
	}
	for _, a := range argv {
		r.sent += int64(len(a) + 1)
	}
	return out, err
}

func (r *Runner) kernel(ctx context.Context, s realtest.Step) realtest.Answer {
	if r.Machine.Run == nil {
		return held("the scan runs no commands on this machine")
	}
	if id := r.who(ctx); id.why != "" {
		return held(id.why)
	}
	if why := r.watched(ctx); why != "" {
		return held(why)
	}
	switch s.Question {
	case realtest.QuestionUserNS, realtest.QuestionUserNet:
		return r.namespace(ctx, s.Question)
	case realtest.QuestionSocket:
		if why := r.wouldLoad(ctx, s.Family); why != "" {
			return held(why)
		}
		return r.call(ctx, s.Family)
	case realtest.QuestionBPF, realtest.QuestionPerf, realtest.QuestionPerfK, realtest.QuestionIOUring:
		return r.call(ctx, s.Question)
	}
	return held("this engine has no such question")
}

// guards are the places of programs that watch a machine for attacks. For them an ordinary
// account that starts "unshare", or that loads a BPF program from a line of Perl, looks like
// the first step of one: "Namespace Manipulation Using Unshare" is a public rule of Elastic,
// for example. A scan that sets off an alarm is no harmless one, so nothing is asked there.
var guards = []struct{ path, name string }{
	{"/opt/CrowdStrike", "CrowdStrike"}, {"/opt/sentinelone", "SentinelOne"}, {"/opt/Elastic/Endpoint", "Elastic Endpoint"},
	{"/opt/microsoft/mdatp", "Microsoft Defender"}, {"/opt/carbonblack", "Carbon Black"}, {"/var/opt/carbonblack", "Carbon Black"},
	{"/opt/traps", "Cortex XDR"}, {"/opt/sophos-spl", "Sophos"}, {"/opt/ds_agent", "Trend Micro"}, {"/opt/TrendMicro", "Trend Micro"},
	{"/opt/McAfee", "Trellix"}, {"/opt/fireeye", "Trellix"}, {"/opt/cisco/amp", "Cisco Secure Endpoint"}, {"/opt/eset", "ESET"},
	{"/opt/kaspersky", "Kaspersky"}, {"/opt/bitdefender-security-tools", "Bitdefender"}, {"/opt/cybereason", "Cybereason"},
	{"/opt/FortiEDRCollector", "FortiEDR"}, {"/opt/Symantec", "Symantec"}, {"/etc/falco", "Falco"},
}

// watched says whether a program that looks for attacks is on the machine. It is asked once.
func (r *Runner) watched(ctx context.Context) string {
	if r.guard != nil {
		return *r.guard
	}
	argv := []string{"ls", "-d", "--"}
	for _, g := range guards {
		argv = append(argv, g.path)
	}
	out, err := r.run(ctx, argv...)
	if err != nil { // asked again next time
		return "nobody knows whether a program on the machine would report the question as an attack: " + reason(err)
	}
	why := ""
	for line := range strings.SplitSeq(string(out.Stdout), "\n") {
		for _, g := range guards {
			if why == "" && strings.TrimSpace(line) == g.path {
				why = g.name + " watches this machine, and could report the question as an attack"
			}
		}
	}
	r.guard = &why
	return why
}

// appArmorUserns is the switch of Ubuntu. Where it is on, each new namespace of an ordinary
// account writes a line with "DENIED" into the log of the kernel.
const appArmorUserns = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

// namespace asks for a user namespace with the own number mapped to root, and for a network
// of its own as well. Both end with the command "true" in them.
func (r *Runner) namespace(ctx context.Context, question string) realtest.Answer {
	out, err := r.run(ctx, "cat", appArmorUserns)
	switch {
	case err != nil:
		return held("nobody knows whether the question would leave a mark: " + reason(err))
	case out.ExitCode == 0 && strings.TrimSpace(string(out.Stdout)) != "0":
		return held("AppArmor limits such namespaces here, and each try would leave a line with DENIED in the log of the kernel")
	case out.ExitCode != 0 && !strings.Contains(string(out.Stderr), "No such file"):
		return held("nobody knows whether the question would leave a mark")
	}
	argv := []string{"unshare", "-U", "-r", "true"}
	if question == realtest.QuestionUserNet {
		argv = []string{"unshare", "-U", "-r", "-n", "true"}
	}
	out, err = r.run(ctx, argv...)
	if err != nil {
		if errors.Is(err, ErrNoCommand) {
			return held("the machine does not have the command unshare")
		}
		return failedRun(err)
	}
	if out.ExitCode == 0 {
		return answered(map[string][]string{"answer": {realtest.AnswerTaken}})
	}
	text := string(out.Stderr)
	for _, e := range []struct{ text, name string }{
		{"Operation not permitted", "EPERM"}, {"Permission denied", "EACCES"}, {"No space left on device", "ENOSPC"}, // a limit of 0
		{"Too many users", "EUSERS"}, {"Function not implemented", "ENOSYS"}, {"Invalid argument", "EINVAL"}, // a kernel without them
	} {
		if strings.Contains(text, e.text) {
			return answered(map[string][]string{"answer": {realtest.AnswerRefused}, "errno": {e.name}})
		}
	}
	return unclear("the command unshare failed in a way that says nothing")
}

// modules are the names under which the kernel loads the part for a family, from a socket of
// an ordinary account. It asks for all of them, one after the other, until one is there
// (inet_create in net/ipv4/af_inet.c), and the part sctp has the second name only. One that is
// a fixed part of the kernel has none.
var modules = map[string][]string{"sctp": {"net-pf-2-proto-132-type-1", "net-pf-2-proto-132"}, "tipc": {"net-pf-30"}, "alg": {"net-pf-38"}, "mptcp": nil}

// wouldLoad says why a family is not asked for: the kernel would load a part for it, and the
// part would stay. "modprobe -n -v" goes the way that the kernel goes and does nothing.
func (r *Runner) wouldLoad(ctx context.Context, family string) string {
	names, known := modules[family]
	if !known {
		return "this engine has no such family"
	}
	for _, name := range names {
		out, err := r.run(ctx, "modprobe", "-n", "-v", name)
		if err != nil {
			return "nobody knows whether the kernel would load a part for it, which would stay: " + reason(err)
		}
		text := strings.TrimSpace(string(out.Stdout))
		switch {
		case out.ExitCode == 0 && text == "": // built in, or loaded already
		case out.ExitCode == 0 && blocked(text):
		case out.ExitCode == 0:
			return "the kernel would load the part " + family + " for it and keep it"
		case strings.Contains(string(out.Stderr), "not found in directory"): // this kernel has none
		default:
			return "nobody knows whether the kernel would load a part for it, which would stay"
		}
	}
	return ""
}

// blocked reports whether every line that modprobe would follow is one that does nothing.
func blocked(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		switch strings.TrimSpace(line) {
		case "", "install /bin/true", "install /bin/false", "install /usr/bin/true", "install /usr/bin/false", "install true", "install false":
		default:
			return false
		}
	}
	return true
}

// call makes one system call through the first language that the machine has.
func (r *Runner) call(ctx context.Context, word string) realtest.Answer {
	for _, argv := range [][]string{{"perl", "-e", perlAsk, word}, {"python3", "-I", "-S", "-c", pythonAsk, word}, {"/usr/libexec/platform-python", "-I", "-S", "-c", pythonAsk, word}} {
		out, err := r.run(ctx, argv...)
		if errors.Is(err, ErrNoCommand) {
			continue
		}
		if err != nil {
			return failedRun(err)
		}
		text := strings.TrimSpace(string(out.Stdout))
		if out.ExitCode != 0 || text == "" {
			continue // a Python without ctypes, for example
		}
		if text == "processor" {
			return held("the numbers of the system calls of this processor are not known")
		}
		if text == realtest.AnswerTaken {
			return answered(map[string][]string{"answer": {realtest.AnswerTaken}})
		}
		n, err := strconv.Atoi(strings.TrimPrefix(text, "refused "))
		if err != nil {
			return unclear("the answer of the machine was not understood")
		}
		e, known := errnos[n]
		if !known || !e.no {
			return unclear("the kernel answered with error %d %s, which says nothing about the door", n, e.name)
		}
		return answered(map[string][]string{"answer": {realtest.AnswerRefused}, "errno": {e.name}})
	}
	return held("the machine has neither perl nor python3, and nothing is installed for a test")
}

func failedRun(err error) realtest.Answer {
	if errors.Is(err, context.DeadlineExceeded) {
		return realtest.Answer{Outcome: realtest.Silent, Why: "the command did not end in time"}
	}
	return unclear("the command could not be run: %s", reason(err))
}

func reason(err error) string {
	if errors.Is(err, ErrNoCommand) {
		return "the command is missing"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	return "the command failed"
}
