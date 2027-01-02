package collect

import (
	"cmp"
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// What starts programs on a target although none of them runs now: jobs of cron and at, inetd,
// D-Bus, a login, and the kernel itself. And which programs are named by something that starts
// on its own, such as a script that cron runs.
//
// The files that say so belong to people and can hold passwords. So the target itself takes
// them apart, and only three things leave it: the first word of a command, the path of a
// script, and a name out of a list of names that this side has sent. They stay in the scanner.

// startersProgram prints what the files say that start programs:
//
//	J file word   cron runs a command, and this is its first word
//	R file        cron runs this file
//	A file        a job of at
//	I port file   inetd starts a file for a connection
//	D file key value   a service of D-Bus
const startersProgram = `function cmd(i,  c,w,b){c=1;for(;i<=NF;i++){w=$i;gsub(/["'()` + "`" + `}{]/,"",w);if(w==""||w~/^[|&;!]+$/){c=1;continue}` +
	`if(c&&w!~/^[A-Za-z_][A-Za-z0-9_]*=/&&w!~/^[-0-9[]/){b=w;sub(/;$/,"",b);if(b~/^[A-Za-z0-9_.\/+-]+$/)print "J",FILENAME,b;sub(/.*\//,"",b);` +
	`c=b~/^(sudo|nice|ionice|env|exec|timeout|chronic|flock|setsid|nohup|time|sh|bash|dash|busybox|if|then|else|do|while|until|command|systemd-run|systemd-cat|su|runuser|chrt|taskset|stdbuf|xargs)$/}` +
	`if(w~/[;|&]$/)c=1}}` +
	`FILENAME~/\/cron\.(hourly|daily|weekly|monthly|yearly)\//{if(FNR==1)print "R",FILENAME;next}` +
	`FILENAME~/\/(atjobs|at|atspool)\//{if(FNR==1)print "A",FILENAME;next}` +
	`/^[ \t]*(#|$)/{next}` +
	`FILENAME~/dbus-1\//{if(/^[ \t]*(Exec|SystemdService)[ \t]*=/){sub(/^[ \t]*/,"");sub(/[ \t]*=[ \t]*/," ");print "D",FILENAME,$1,$2}next}` +
	`FILENAME~/\/inetd\.(conf|d\/)/{for(i=6;i<=7;i++)if($i~/^\//)print "I",$1"/"$3,$i;next}` +
	`FILENAME~/\/xinetd\./{if($1=="service")s=$2;if($1=="server")print "I",s"/",$3;if($1=="disable"&&$3=="yes")print "I-",s"/";next}` +
	`/^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/{next}` +
	`FILENAME~/anacrontab$/{cmd(4);next}` +
	`{n=$1~/^@/?2:6;if(FILENAME!~/\/spool\/|\/crontabs\//)n++;cmd(n)}`

// starterFiles are the places of these files. Links are followed: an administrator puts the
// link to a script into /etc/cron.daily.
var starterFiles = []string{"/etc/crontab", "/etc/anacrontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.yearly", "/etc/crontabs", "/var/spool/cron", "/var/spool/at",
	"/etc/inetd.conf", "/etc/inetd.d", "/etc/xinetd.conf", "/etc/xinetd.d",
	"/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/etc/dbus-1/system-services", "/run/dbus-1/system-services"}

// namesProgram prints which of the names that it was given stand in files, and with p=1 also
// the paths of other files that they name. Comments are left out, but for the first line of
// a script.
const namesProgram = `BEGIN{n=split(a" "b" "c" "d" "e" "f,w," ");for(i=1;i<=n;i++)want[w[i]]=1}` +
	// A program of machine code names nothing. Some files of /etc have words without starting
	// anything, and what is only available there is not enabled. A file that a script names is
	// followed when it is one itself: others are lists and data.
	`FNR==1{off=substr($0,2,3)=="ELF"||FILENAME~/^\/etc\/(bash_completion\.d|services|protocols|rpc|ethertypes|mime\.types|magic|apparmor|apparmor\.d|ca-certificates|fonts|selinux|terminfo|shells|motd|issue|issue\.net|passwd|group|subuid|subgid|hosts|skel|dictionaries-common|debconf\.conf|xattr\.conf|iproute2|ld\.so\.cache|locale\.gen|locale\.alias)($|[\/.-])|-available\//` +
	`||p&&!/^#!/&&FILENAME!~/\.(sh|bash|inc|pl|pm|py|rb|php|lua|tcl)$/&&FILENAME~/^\/(usr\/(bin|sbin|lib|lib64|libexec|share)|bin|sbin|lib|lib64|var)\//;policy=FILENAME~/polkit-1\/actions/}off||policy&&!/exec\.path/{next}` +
	`{if(!(FNR==1&&/^#!/)){sub(/^[ \t]*[#;].*/,"");sub(/[ \t]#.*/,"")}if($0=="")next;` +
	`n=split($0,t,/[^A-Za-z0-9_.+\/-]+/);for(i=1;i<=n;i++){x=t[i];if(x=="")continue;` +
	`if(p&&x~/^\/[A-Za-z0-9_.+-]+\/[A-Za-z0-9_.\/+-]*[A-Za-z0-9]$/&&!((FILENAME,x) in s)){s[FILENAME,x]=1;print "P " FILENAME "\t" x}` +
	`m=split(x,u,"/");for(j=1;j<=m;j++){y=u[j];sub(/^[-.+]+/,"",y);sub(/[.]+$/,"",y);if(y in want&&!((FILENAME,y) in s)){s[FILENAME,y]=1;print "N " FILENAME "\t" y}}}}`

// Limits of the search for names.
const (
	// maxScriptBlocks is the size of a file that is looked through, in blocks of 512 bytes.
	maxScriptBlocks = 600
	// maxFollowed is how many scripts are followed in one round, and maxRounds how often: a job
	// runs a script, which runs another one.
	maxFollowed  = 3000
	maxRounds    = 6
	maxNameBytes = 20_000 // bytes of names in one command
)

// neverRead are files below /etc with secrets, directories that have nothing else, and links
// to every program that has a choice.
var neverRead = []string{"shadow*", "gshadow*", "*.key", "*.pem", "ssh_host_*", "ssl", "pki", "alternatives"}

// namingElsewhere are places outside of /etc with files that the machine reads to start
// something.
var namingElsewhere = []string{"/usr/lib/udev/rules.d", "/lib/udev/rules.d", "/run/udev/rules.d", "/usr/lib/systemd/user", "/usr/lib/systemd/system-generators", "/usr/lib/systemd/system-sleep", "/usr/lib/systemd/system-shutdown",
	"/usr/lib/networkd-dispatcher", "/usr/lib/NetworkManager/dispatcher.d", "/usr/share/polkit-1/actions", "/usr/share/dbus-1/system-services", "/usr/lib/pm-utils", "/usr/lib/pam.d", "/usr/lib/binfmt.d"}

// webScriptPlaces have the scripts that a web server runs.
var webScriptPlaces = []string{"/var/www", "/srv/www", "/srv/http", "/usr/lib/cgi-bin", "/usr/share/nginx/html"}

// binDirs are the directories in which a program is found by its name alone, in this order.
var binDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/games", "/usr/local/games"}

// begin says how a program starts that does not run now.
type begin struct {
	how   model.UseHow
	by    string
	ports []model.OpenPort
}

// begins notes that something starts a program. word is its path, or its name alone.
func (r *runLook) begins(word string, b begin) {
	files := []string{word}
	if !strings.HasPrefix(word, "/") {
		files = r.bins[path.Base(word)]
	}
	for _, f := range files {
		f = r.merged(f)
		if r.begun == nil {
			r.begun = map[string]begin{}
		}
		old, known := r.begun[f]
		if !known || useOrder(b.how) < useOrder(old.how) {
			b.ports = append(b.ports, old.ports...)
			r.begun[f] = b
		} else {
			old.ports = append(old.ports, b.ports...)
			r.begun[f] = old
		}
		r.need(f)
	}
}

// useOrder sorts the ways in which a package is used, the most urgent first.
func useOrder(h model.UseHow) int {
	return slices.Index([]model.UseHow{model.HowRuns, model.HowOnDemand, model.HowStarts, model.HowScheduled, model.HowAtLogin, model.HowAnyAccount}, h)
}

// programNames lists the programs of the directories that a name is looked up in.
func (r *runLook) programNames() {
	r.bins = map[string][]string{}
	argv := append([]string{"find", "-H"}, binDirs...)
	res, err := r.c.run(r.ctx, append(argv, "-maxdepth", "1", "(", "-type", "f", "-o", "-type", "l", ")", "-print")...)
	if err != nil || len(res.Stdout) == 0 {
		r.jobsHidden = true
		return
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if name := path.Base(line); strings.HasPrefix(line, "/") && programNameRE.MatchString(name) {
			r.bins[name] = append(r.bins[name], line)
		}
	}
	r.usrMerged = true
	for _, name := range []string{"sh", "ls", "cat"} {
		r.usrMerged = r.usrMerged && slices.Contains(r.bins[name], "/bin/"+name) && slices.Contains(r.bins[name], "/usr/bin/"+name)
	}
	for name, files := range r.bins { // each file once
		r.bins[name] = slices.DeleteFunc(files, func(f string) bool { return r.merged(f) != f })
	}
}

var programNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,99}$`)

// complaints says what find and the program behind it could not do. That a place is not there
// is no complaint: nothing starts from it.
func complaints(res *CommandResult) (denied, other bool) {
	for line := range strings.SplitSeq(string(res.Stderr), "\n") {
		switch {
		case line == "" || strings.HasSuffix(line, "No such file or directory") || strings.Contains(line, "ile system loop") || strings.Contains(line, "warning:"):
		case strings.HasSuffix(line, "ermission denied"):
			denied = true
		default:
			other = true
		}
	}
	return denied, other
}

// starters reads the jobs, inetd and D-Bus, and what the kernel and a login start.
func (r *runLook) starters() {
	argv := append([]string{"find", "-L"}, starterFiles...)
	res, err := r.c.run(r.ctx, append(argv, "-type", "f", "-exec", "awk", startersProgram, "{}", "+")...)
	secret, failed := false, err != nil
	if err == nil {
		secret, failed = complaints(res)
	}
	if failed {
		r.jobsHidden = true
		r.unknown("the jobs of this machine cannot be read, so it is not known what they start")
		return
	}
	if secret {
		r.jobsHidden = true
		r.unknown("this account may not read all jobs of cron and at, so it is not known what they start")
	}
	var ports map[string]int
	off := map[string]bool{} // services of xinetd
	lines := strings.Split(string(res.Stdout), "\n")
	for _, line := range lines {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "I-" {
			off[f[1]] = true
		}
	}
	cron, inetd, bus := r.runsOne(cronRE), r.runsOne(inetdRE), r.runsOne(busRE)
	r.noCron = cron == "" && r.hidden == 0 && !r.blind
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch {
		case f[0] == "J" && len(f) == 3 && cron != "":
			r.begins(f[2], begin{how: model.HowScheduled, by: "cron"})
			r.scripts = append(r.scripts, f[1])
		case f[0] == "R" && cron != "":
			r.begins(f[1], begin{how: model.HowScheduled, by: "cron"})
			r.scripts = append(r.scripts, f[1])
		case f[0] == "A":
			r.scripts = append(r.scripts, f[1])
		case f[0] == "I" && len(f) == 3 && inetd != "" && !off[f[1]]:
			if ports == nil {
				ports = r.servicePorts()
			}
			b := begin{how: model.HowOnDemand, by: inetd}
			service, proto, _ := strings.Cut(f[1], "/")
			proto = cmp.Or(strings.TrimRight(proto, "46"), "tcp")
			n, err := strconv.Atoi(service)
			if err != nil {
				n = ports[service+"/"+proto]
			}
			if n > 0 {
				b.ports = []model.OpenPort{{Proto: proto, Port: n}} // the address is that of inetd
			}
			r.begins(f[2], b)
		case f[0] == "D" && len(f) == 4 && bus != "":
			if f[2] == "SystemdService" {
				r.more = append(r.more, askUnit{name: f[3], begin: begin{how: model.HowAnyAccount, by: "D-Bus"}})
			} else if !strings.HasSuffix(f[3], "/false") && !strings.HasSuffix(f[3], "/true") {
				r.begins(f[3], begin{how: model.HowAnyAccount, by: "D-Bus"})
			}
		}
	}
	r.helpers()
}

var (
	cronRE  = regexp.MustCompile(`^(?:cron|crond|fcron|anacron|bcron.*|dcron|cronie|busybox)$`)
	inetdRE = regexp.MustCompile(`^(?:inetd|xinetd|inetutils-inetd|openbsd-inetd|rlinetd|busybox)$`)
	busRE   = regexp.MustCompile(`^(?:dbus-daemon|dbus-broker|dbus-broker-launch|dbus-broker-lau)$`)
	webRE   = regexp.MustCompile(`^(?:apache2|httpd|nginx|lighttpd|caddy|h2o|litespeed|lshttpd|openlitespeed|hiawatha|thttpd|uwsgi.*|fcgiwrap|spawn-fcgi|php-fpm.*|php-cgi.*|angie|openresty|cherokee.*|mini_httpd|boa)$`)
)

// runsOne returns the name of a program that runs, or that systemd starts. A process whose
// program this account may not see has its name all the same.
func (r *runLook) runsOne(re *regexp.Regexp) string {
	for _, p := range r.byPID {
		if p.inside {
			continue
		}
		for _, name := range []string{p.comm, p.part, path.Base(p.exe)} {
			if name != "busybox" && re.MatchString(name) {
				return printable(name, 64)
			}
		}
		if p.comm == "busybox" && p.part == "" && re.MatchString(p.comm) { // it can be this one
			return p.comm
		}
	}
	for _, s := range r.service {
		if name := path.Base(s.exe); s.exe != "" && s.started() && re.MatchString(name) {
			return printable(name, 64)
		}
	}
	return ""
}

// servicePorts reads /etc/services: "telnet/tcp" is 23.
func (r *runLook) servicePorts() map[string]int {
	const file = "/etc/services"
	out := map[string]int{}
	for line := range strings.SplitSeq(string(r.c.readProcs(r.ctx, []string{file}, 1<<20)[file]), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		number, proto, _ := strings.Cut(f[1], "/")
		n, err := strconv.Atoi(number)
		if err != nil {
			continue
		}
		for i, name := range f {
			if _, twice := out[name+"/"+proto]; i != 1 && !twice {
				out[name+"/"+proto] = n
			}
		}
	}
	return out
}

const (
	corePatternFile = "/proc/sys/kernel/core_pattern"
	modprobeFile    = "/proc/sys/kernel/modprobe"
	accountsFile    = "/etc/passwd"
)

// helpers are programs that the kernel starts as root when a process asks for it or dies, and
// the shells of the accounts.
func (r *runLook) helpers() {
	files := r.c.readProcs(r.ctx, []string{corePatternFile, modprobeFile, accountsFile}, 4<<20)
	if program, ok := strings.CutPrefix(strings.TrimSpace(string(files[corePatternFile])), "|"); ok {
		if f := strings.Fields(program); len(f) > 0 {
			r.begins(f[0], begin{how: model.HowAnyAccount, by: "a program that crashes"})
		}
	}
	if f := strings.TrimSpace(string(files[modprobeFile])); strings.HasPrefix(f, "/") && programNameRE.MatchString(path.Base(f)) {
		r.begins(f, begin{how: model.HowAnyAccount, by: "the kernel"})
	}
	if paths := r.bins["request-key"]; len(paths) > 0 {
		r.begins(paths[0], begin{how: model.HowAnyAccount, by: "the kernel"})
	}
	for line := range strings.SplitSeq(string(files[accountsFile]), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		if r.accountsSeen == nil {
			r.accountsSeen = map[string]bool{}
		}
		r.accountsSeen[f[0]] = true
		if home := path.Clean(f[5]); uid == 0 && home != "/" || uid >= 1000 && uid != 65534 && strings.Count(home, "/") > 1 {
			r.homes = append(r.homes, home)
		}
		if shell := strings.TrimSpace(f[6]); strings.HasPrefix(shell, "/") && (uid == 0 || uid >= 1000) && !strings.HasSuffix(shell, "/nologin") && !strings.HasSuffix(shell, "/false") {
			r.begins(shell, begin{how: model.HowAtLogin, by: "a login"})
		}
	}
}

// --- names -------------------------------------------------------------------------------------

// names finds out which programs are named by something that starts on its own: by the jobs, by
// the services, and by what lies in /etc. A script that is named is looked through too.
func (r *runLook) names() {
	r.named, r.paths = map[string]string{}, map[string]string{}
	if len(r.bins) == 0 {
		return
	}
	words := sortedKeys(r.bins)
	for _, name := range r.wantedNames {
		if _, known := r.bins[name]; !known && programNameRE.MatchString(name) {
			words = append(words, name) // a program outside of the usual directories, or a module of PAM
		}
	}
	etc := []string{"find", "-L", "/etc", "("}
	for i, name := range neverRead {
		if i > 0 {
			etc = append(etc, "-o")
		}
		etc = append(etc, "-name", name)
	}
	if r.service != nil {
		etc = append(etc, "-o", "-name", "init.d", "-o", "-name", "rc[0-9S].d", "-o", "-path", "/etc/systemd/system") // systemd has said which of them it starts
	} else if r.hidden == 0 && !r.blind {
		etc = append(etc, "-o", "-path", "/etc/systemd") // it does not run, and its files start nothing
	}
	if r.noCron {
		etc = append(etc, "-o", "-name", "cron*", "-o", "-name", "anacrontab")
	}
	etc = append(etc, ")", "-prune", "-o")
	followed := map[string]bool{}
	next := r.scripts
	look := func(from []string, scripts bool) {
		for _, line := range r.search(from, words) {
			kind, rest, _ := strings.Cut(line, " ")
			file, what, ok := strings.Cut(rest, "\t")
			if !ok {
				continue
			}
			switch kind {
			case "N":
				if r.ownConfig(file, what) {
					continue
				}
				if r.named[what] == "" {
					r.named[what] = printable(path.Base(file), 64)
				}
				next = append(next, r.bins[what]...)
			case "P":
				what = r.merged(what)
				if r.sameSource(r.config[file], r.wantedFiles[what]) && !startsPrograms(file) {
					continue
				}
				if r.paths[what] == "" {
					r.paths[what] = printable(path.Base(file), 64)
				}
				if scripts {
					next = append(next, what)
				}
			}
		}
	}
	look(etc, false)
	look(append(append([]string{"find", "-L"}, namingElsewhere...), "("), false)
	if r.web != "" {
		look(append(append([]string{"find", "-L"}, webScriptPlaces...), "(", "-name", "*.php", "-o", "-name", "*.cgi", "-o", "-name", "*.pl", "-o", "-name", "*.py", "-o", "-name", "*.rb", "-o", "-name", "*.sh", ")", "("), false)
	}
	if r.web != "" {
		r.webLinks()
	}
	for _, s := range r.service {
		if s.started() {
			for word := range strings.FieldsFuncSeq(s.words, func(c rune) bool { return strings.ContainsRune(" \t;\"'()|&=", c) }) {
				if word = r.merged(word); strings.HasPrefix(word, "/") {
					r.paths[word] = cmp.Or(r.paths[word], "a service")
					next = append(next, word)
				} else if name := path.Base(word); len(r.bins[name]) > 0 {
					r.named[name] = cmp.Or(r.named[name], "a service")
					next = append(next, r.bins[name]...)
				}
			}
		}
	}
	for file := range r.begun {
		next = append(next, file)
	}
	for round := 0; ; round++ {
		var now []string
		for _, f := range next {
			if f = r.merged(path.Clean(f)); !followed[f] && validTarget(f) {
				followed[f] = true
				now = append(now, f)
			}
		}
		next = nil
		if len(now) == 0 {
			break
		}
		if round == maxRounds || len(now) > maxFollowed {
			r.jobsHidden = true
			r.unknown("the scripts that start on their own start too many others, and not all of them were followed")
			break
		}
		for len(now) > 0 {
			n := min(len(now), maxArgs-27) // the rest of the command line, with the names in five words
			look(append(append([]string{"find", "-L"}, now[:n]...), "-maxdepth", "0", "("), true)
			now = now[n:]
		}
	}
	for name := range r.named {
		for _, f := range r.bins[name] {
			r.need(f)
		}
	}
	r.followed = followed
}

var linkToRE = regexp.MustCompile(`^'/[^']*' -> '(/[^']*)'$`)

// webLinks finds what links in the places of a web server lead to.
func (r *runLook) webLinks() {
	res, err := r.c.run(r.ctx, append(append([]string{"find", "-H"}, webScriptPlaces...), "-maxdepth", "4", "-type", "l", "-exec", "stat", "-c", "%N", "--", "{}", "+")...)
	if err != nil {
		r.webHidden = true
		return
	}
	for line := range strings.SplitSeq(string(res.Stdout), "\n") {
		if m := linkToRE.FindStringSubmatch(line); m != nil {
			r.paths[path.Clean(m[1])] = "a link"
		}
	}
}

// startedFiles are the files that something names which starts on its own.
func (r *runLook) startedFiles() []string {
	out := sortedKeys(r.followed)
	for _, file := range sortedKeys(r.begun) {
		out = append(out, file)
	}
	return uniqueStrings(out...)
}

// validTarget leaves out what is no script.
func validTarget(f string) bool {
	if !strings.HasPrefix(f, "/") || strings.HasPrefix(f, "/dev/") || strings.HasPrefix(f, "/proc/") || strings.HasPrefix(f, "/sys/") || strings.HasPrefix(f, "/run/") || strings.HasPrefix(f, "/var/log/") || strings.HasPrefix(f, "/tmp/") {
		return false
	}
	return printable(f, 1024) == f && !strings.ContainsAny(f, "*?[") && !model.DeniedPath(f)
}

// search runs namesProgram over the files that find was told to find.
func (r *runLook) search(from, words []string) []string {
	var out []string
	paths := true
	for len(words) > 0 {
		argv := slices.Clone(from)
		if argv[len(argv)-1] != "(" {
			argv = append(argv, "(")
		}
		argv = append(argv, "-type", "f", "-size", "-"+strconv.Itoa(maxScriptBlocks), ")", "-exec", "awk")
		used := 0
		for _, v := range []string{"a", "b", "c", "d", "e"} {
			n, size := 0, 0
			for n < len(words) && size+len(words[n])+1 < maxArgLen-8 && used+size+len(words[n]) < maxNameBytes {
				size += len(words[n]) + 1
				n++
			}
			if n > 0 {
				argv = append(argv, "-v", v+"="+strings.Join(words[:n], " "))
				words, used = words[n:], used+size
			}
		}
		if paths {
			argv = append(argv, "-v", "p=1")
		}
		res, err := r.slow(append(argv, namesProgram, "{}", "+")...)
		secret, failed := false, err != nil
		if err == nil {
			secret, failed = complaints(res)
		}
		if failed {
			r.jobsHidden = true
			r.unknown("what the scripts of this machine start could not be looked up")
			return out
		}
		if secret && !r.jobsHidden {
			r.jobsHidden = true
			r.unknown("this account may not read all files in which the machine names what it starts")
		}
		paths = false
		out = append(out, strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")...)
	}
	return out
}

// startPlaces are parts of a path below which a file is run or starts something, also when the
// package of the program has brought it.
var startPlaces = []string{"/cron", "/init.d/", "/rc", "/profile", "/update-motd.d/", "/network", "/NetworkManager/", "/ppp/", "/dhcp", "/udev/", "/systemd/", "/pam", "/sudo", "/kernel/", "/xdg/autostart/",
	"/X11/", "/inetd", "/xinetd", "/supervisor", "/monit", "/runit", "/sv/", "/local.d/", "/security/", "/ssh/", "/polkit-1/", "/dbus-1/", "/binfmt.d/"}

// ownConfig reports whether a file is the configuration of the program that it names, or of
// another package from the same source: that /etc/vim/vimrc has the word vim starts nothing.
func (r *runLook) ownConfig(file, name string) bool {
	return !startsPrograms(file) && r.sameSource(r.config[file], r.ownerOfWanted[name])
}

func startsPrograms(file string) bool {
	return slices.ContainsFunc(startPlaces, func(p string) bool { return strings.Contains(file, p) })
}

func (r *runLook) sameSource(some []string, pkg string) bool {
	return pkg != "" && slices.ContainsFunc(some, func(other string) bool {
		return r.c.facts.Pkg[other].EffectiveSource(other) == r.c.facts.Pkg[pkg].EffectiveSource(pkg)
	})
}

// --- more units -----------------------------------------------------------------------------------

// askUnit is a service that systemd did not list, because nobody has asked for it yet.
type askUnit struct {
	name string
	begin
}

var askedUnitRE = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]{1,200}\.service$`)

// moreUnits asks systemd for the services behind D-Bus, and for the templates of sockets that
// start a process for each connection.
func (r *runLook) moreUnits() {
	var names []string
	for _, a := range r.more {
		if askedUnitRE.MatchString(a.name) && r.service[a.name] == nil && !slices.Contains(names, a.name) {
			names = append(names, a.name)
		}
	}
	if r.service == nil {
		return // D-Bus starts the programs itself, and has said which
	}
	for len(names) > 0 {
		n := min(len(names), bulkSize)
		text, ok := r.showUnits(names[:n])
		if !ok {
			r.blind = true
			r.unknown("systemd does not tell what it starts when somebody asks for it")
			return
		}
		r.readUnits(text, names[:n])
		names = names[n:]
	}
	for _, a := range r.more {
		s := r.service[a.name]
		if s == nil {
			continue
		}
		if a.by == "systemd" && (s.how == "" || useOrder(a.how) < useOrder(s.how)) {
			s.how, s.ports = a.how, append(s.ports, a.ports...)
			for _, program := range s.programs {
				r.need(program)
			}
			continue
		}
		for _, exe := range s.programs {
			r.begins(exe, a.begin)
		}
	}
}

// limitsOf is what the target says about this account: whether /proc hides processes, and
// whether the account may look into all of them.
func (r *runLook) limitsOf(files map[string][]byte) (hides, mayLook bool) {
	for line := range strings.SplitSeq(string(files[ownMountsFile]), "\n") {
		f := strings.Fields(line)
		if len(f) > 6 && f[4] == "/proc" {
			hides = false
			for option := range strings.SplitSeq(f[len(f)-1]+","+f[5], ",") {
				if v, ok := strings.CutPrefix(option, "hidepid="); ok && v != "0" && v != "off" {
					hides = true
				}
			}
		}
	}
	for line := range strings.SplitSeq(string(files[ownStatusFile]), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			bits, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			mayLook = err == nil && bits&(1<<19) != 0 // CAP_SYS_PTRACE
		}
	}
	return hides, mayLook
}

const (
	ownMountsFile = "/proc/self/mountinfo"
	ownStatusFile = "/proc/self/status"
	uptimeFile    = "/proc/uptime"
)

// still returns which of these processes are there at a second look.
func (r *runLook) still(ctx context.Context, pids []int) (out []int) {
	for len(pids) > 0 {
		n := min(len(pids), bulkSize)
		argv := []string{"find", "-H"}
		for _, pid := range pids[:n] {
			argv = append(argv, "/proc/"+strconv.Itoa(pid))
		}
		res, err := r.c.run(ctx, append(argv, "-maxdepth", "0", "-print")...)
		if err != nil {
			return append(out, pids...) // nobody knows
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			if pid := pidOf(line + "/"); pid > 0 {
				out = append(out, pid)
			}
		}
		pids = pids[n:]
	}
	return out
}
