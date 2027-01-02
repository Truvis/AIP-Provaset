package collect

import (
	"context"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/applies"
	"provaset/internal/model"
)

// The settings of servers that only the conditions of flaws ask for (applies.Servers). Each has a
// reader of its own: rsyslog.go, dnsmasq.go, avahi.go, mariadb.go. This file finds the places that
// run or start the server, asks the reader for each of them, and puts the answers together.
//
// What is asked is no line of a file but what follows from all of them, so nothing of a file is in
// an answer: it is one of the words that package applies lists, or a reason why there is none.
//
// Two rules keep a wrong "not used" out:
//
//   - The files count only when the program that runs has read them as they are now.
//   - What the running process shows, its sockets and the libraries that it has loaded, can only
//     add to the files. It never takes away what a file says.

// told is the answer of a reader to one question: a value from the list, or why there is none.
type told struct{ value, why string }

func unread(why string) told { return told{why: why} }

// askReader reads the files of one instance. An error says why all of them are not known.
type askReader struct {
	read func(d *discovery, sp *startPoint) (func(key string) told, error)
	// seen turns what the running process shows into a value, "" when it shows nothing.
	seen func(key string, v *processView) string
	// inside are questions that the files cannot answer with "not used", because the server
	// keeps a part of its settings in its own data.
	inside func(key string) bool
}

var askReaders map[string]askReader

// askedServers are the entries of the catalogue for programs that no check can ask for.
var askedServers = map[string]*server{
	applies.ServerRsyslog: {
		exe:   names("rsyslogd"),
		short: "46ACDdf:F:hi:M:nN:o:qQS:T:u:vwxR?", show: wordSet("f"), idle: wordSet("N", "v", "h", "?", "F"),
		vars: []string{"RSYSLOG_MODDIR"}, words: []string{"rsyslogd"},
	},
	applies.ServerDnsmasq: {
		exe:   names("dnsmasq"),
		short: "951yZDNLERKzowefnbvhdkqr:m:p:c:l:s:i:t:u:g:a:x:S:C:A:T:H:Q:I:B:F:G:O:M:X:V:U:j:P:J:W:Y:2:4:6:7:8:0:3:",
		long:  dnsmasqLong, show: wordSet("C", "conf-file", "7", "conf-dir"), idle: wordSet("v", "w", "test", "version", "help"),
		words: []string{"dnsmasq"},
	},
	applies.ServerAvahi: {
		exe: names("avahi-daemon"), title: regexp.MustCompile(`^avahi-daemon: [a-z ]+(?: \[[^]]*\])?$`),
		child: regexp.MustCompile(`^avahi-daemon: chroot helper`),
		short: "hDkVf:rcs", show: wordSet("f", "file"), idle: wordSet("h", "k", "V", "r", "c", "help", "kill", "version", "reload", "check"),
		long: map[string]bool{"help": false, "daemonize": false, "kill": false, "version": false, "file": true, "reload": false, "check": false, "syslog": false,
			"no-rlimits": false, "no-drop-root": false, "no-chroot": false, "no-proc-title": false, "debug": false},
		words: []string{"avahi-daemon"},
	},
	applies.ServerMariaDB: {
		exe:   names(`mariadbd`, `mysqld(-debug)?`),
		words: []string{"mariadbd", "mysqld"}, args: parseMariaArgs,
		starters: map[string]starter{
			"mysqld_safe": unclearStarter("it starts MariaDB"), "mariadbd-safe": unclearStarter("it starts MariaDB"), "mysqld_multi": unclearStarter("it starts MariaDB"),
			"mariadbd-multi": unclearStarter("it starts MariaDB"),
		},
		vars: []string{"HOME", "MYSQL_HOME", "MARIADB_HOME", "MYSQL_GROUP_SUFFIX", "MARIADB_GROUP_SUFFIX"},
	},
}

func init() {
	for name, s := range askedServers {
		s.Program = model.Program{Name: name}
		servers[name] = s
	}
	askReaders = map[string]askReader{
		applies.ServerRsyslog: {read: (*discovery).readRsyslog, seen: rsyslogSeen},
		applies.ServerDnsmasq: {read: (*discovery).readDnsmasq, seen: dnsmasqSeen},
		applies.ServerAvahi:   {read: (*discovery).readAvahi},
		applies.ServerMariaDB: {read: (*discovery).readMariaDB, seen: mariaSeen, inside: mariaInside},
	}
}

// askServer answers questions to every instance of one server.
func (c *collector) askServer(ctx context.Context, name string, keys []string) map[string]model.Reading {
	out := map[string]model.Reading{}
	all := func(r model.Reading) map[string]model.Reading {
		for _, key := range keys {
			out[key] = r
		}
		return out
	}
	s := askedServers[name]
	d := c.discover(ctx)
	list, gaps := d.instancesOf(s)
	if err := ctx.Err(); err != nil {
		return all(model.NotRead("The time for the settings of " + name + " was over."))
	}
	if len(list) > maxInstances {
		return all(model.NotRead("There are too many places that start " + name + "."))
	}
	type answer struct {
		values []string
		why    string // what could not be read, "" when everything was
		more   string // the same behind the values
	}
	got := map[string]*answer{}
	for _, key := range keys {
		got[key] = &answer{}
		if len(gaps) > 0 {
			got[key].why, got[key].more = "Another "+name+" may be there: "+gaps[0], ", and whether there is another "+name+" is not known"
		}
	}
	there := false
	for _, sp := range list {
		if d.idle(sp) || d.shownByProcess(sp, list) {
			continue
		}
		there = true
		sp.handed = slices.ContainsFunc(list, func(o *startPoint) bool { return o.unit == sp.unit && o.unit != "" && d.opensSockets(o) })
		answers := d.askInstance(s, sp, keys)
		for _, key := range keys {
			a, g := answers[key], got[key]
			switch {
			case a.value == "":
				g.why, g.more = name+": "+a.why, ", and another "+name+" could not be read"
			case !slices.Contains(g.values, a.value):
				g.values = append(g.values, a.value)
			}
		}
	}
	for _, key := range keys {
		g := got[key]
		switch {
		case len(g.values) == 0 && g.why != "":
			out[key] = model.NotRead(g.why)
			continue
		case !there:
			out[key] = model.ReadValue(applies.NoServer, "no "+name+" runs")
			continue
		}
		shown := strings.Join(g.values, ", and ")
		if g.why != "" {
			g.values, shown = append(g.values, applies.AnotherServer), shown+g.more
		}
		out[key] = model.Reading{Values: g.values, Shown: shown}
	}
	return out
}

// idle reports whether a start point neither runs nor starts on its own. What is not known is
// not idle.
func (d *discovery) idle(sp *startPoint) bool {
	return sp.enabled != nil && !*sp.enabled && !d.isAsked(sp) && sp.running != nil && !*sp.running
}

// shownByProcess reports whether another entry has the process of the unit that this one starts. A
// service and its socket are two entries for one start. And when this engine cannot follow what the
// unit does, the process shows it: the unit of MariaDB asks another program for an option.
func (d *discovery) shownByProcess(sp *startPoint, list []*startPoint) bool {
	if len(sp.procs) > 0 || sp.unit == "" {
		return false
	}
	// A unit with several commands can start two servers, and one of them may have ended.
	one := d.sd != nil && d.sd.units[sp.unit] != nil && len(d.sd.units[sp.unit].values("Service", "ExecStart")) == 1
	return slices.ContainsFunc(list, func(o *startPoint) bool {
		return len(o.procs) > 0 && o.unit == sp.unit && o.argsWhy == "" && (sp.argsWhy == "" && slices.Equal(sp.args, o.args) || sp.argsWhy != "" && one)
	})
}

// opensSockets reports whether a start point is a socket unit that is in use, or may be.
func (d *discovery) opensSockets(sp *startPoint) bool {
	if sp.kind != model.StartSocket {
		return false
	}
	for _, p := range d.places { // what was known before a process was tied to it
		if p.kind == sp.kind && p.name == sp.name {
			return p.enabled == nil || *p.enabled || p.running == nil || *p.running
		}
	}
	return true
}

// askInstance puts together what the files say and what the process shows.
func (d *discovery) askInstance(s *server, sp *startPoint, keys []string) map[string]told {
	reader := askReaders[s.Name]
	files, why := d.askFiles(reader, sp)
	view := d.view(sp)
	if view != nil {
		view.files = files
	}
	out := map[string]told{}
	for _, key := range keys {
		a := unread(why)
		if why == "" {
			a = files(key)
		}
		if view != nil && reader.seen != nil {
			if v := reader.seen(key, view); v != "" && a.value != applies.Used && a.value != applies.Network {
				a = told{value: v}
			}
		}
		if reader.inside != nil && reader.inside(key) && a.value == applies.NotUsed && (view == nil || view.libraries == nil) {
			a = unread("the files do not say all, and its process could not be read")
		}
		out[key] = a
	}
	return out
}

// askFiles runs the reader, and then asks whether the running program has read the same files.
func (d *discovery) askFiles(reader askReader, sp *startPoint) (func(string) told, string) {
	for _, why := range []string{sp.argsWhy, sp.envWhy, sp.confWhy} {
		if why != "" {
			return nil, why
		}
	}
	d.c.spent = spending{}
	outer := d.c.traced
	d.c.traced = map[string]bool{}
	files, err := reader.read(d, sp)
	traced := sortedKeys(d.c.traced)
	d.c.traced = outer
	if err != nil {
		return nil, confReason(err)
	}
	if len(sp.procs) == 0 {
		return files, ""
	}
	if why := d.sameViewOf(sp.procs, traced, d.targetsOf(traced)); why != "" {
		return nil, why
	}
	if why := d.changedSince(sp, traced); why != "" {
		return nil, why
	}
	return files, ""
}

// targetsOf asks with one command where some paths lead to, nil when the target does not take that.
func (d *discovery) targetsOf(paths []string) map[string]string {
	bulk, ok := d.c.t.(interface {
		resolveMany(ctx context.Context, paths []string) map[string]string
	})
	if !ok {
		return nil
	}
	return bulk.resolveMany(d.ctx, slices.DeleteFunc(slices.Clone(paths), func(p string) bool { // one that is not there costs more commands
		known, asked := d.c.memo.stats[p]
		return asked && isNotExist(known.err)
	}))
}

// changedSince returns why the files may not be those that a running server has read, "" when they
// are. Only a new start counts: none of these servers reads its settings again when systemd reloads
// it. dnsmasq and Avahi read lists of names and services then, and rsyslog opens its logs anew.
func (d *discovery) changedSince(sp *startPoint, traced []string) string {
	since := int64(0)
	for _, p := range sp.procs {
		if p.start == 0 {
			return "when the program was started is not known"
		}
		if since == 0 || p.start < since {
			since = p.start
		}
	}
	late := func(file string) string {
		return printable(file, 120) + " was changed after the start, and it is read only then"
	}
	var files []string
	for _, f := range traced {
		if !strings.HasPrefix(f, "/proc/") && !strings.ContainsRune(f, '\n') {
			files = append(files, f)
		}
	}
	ids := d.c.identify(d.ctx, files)
	for _, file := range files {
		id, there := ids[file]
		if known, asked := d.c.memo.stats[file]; !there && asked && known.err == nil {
			return "when " + printable(file, 120) + " was changed could not be read"
		}
		if there && id.changed() > since+changedSlack {
			return late(file)
		}
	}
	// A link that leads to another file now has a time of its own.
	r, ok := d.c.t.(linkReader)
	if !ok {
		return "whether a link leads to another file now could not be read"
	}
	links, ok := r.linkTimes(d.ctx, files)
	if !ok {
		return "whether a link leads to another file now could not be read"
	}
	for _, file := range files {
		if links[file] > since+changedSlack {
			return late(file)
		}
	}
	return ""
}

// linkReader is implemented by live transports. linkTimes tells when each path was changed last,
// and of a link its own time and not that of the file it leads to. ok is false when nobody could
// tell.
type linkReader interface {
	linkTimes(ctx context.Context, paths []string) (times map[string]int64, ok bool)
}

func (r remoteFS) linkTimes(ctx context.Context, paths []string) (map[string]int64, bool) {
	out := map[string]int64{}
	for len(paths) > 0 {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		argv := []string{"stat", "-c", "%Z %n", "--"}
		for _, p := range batch {
			if checkTargetPath(p) != nil || validateArgv([]string{"stat", p}) != nil {
				return nil, false
			}
			argv = append(argv, p)
		}
		res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
		if err != nil || len(res.Stdout) == 0 { // some are not there, and never all of them
			return nil, false
		}
		for line := range strings.SplitSeq(string(res.Stdout), "\n") {
			at, file, _ := strings.Cut(line, " ")
			if n, err := strconv.ParseInt(at, 10, 64); err == nil {
				out[file] = n
			}
		}
	}
	return out, true
}

func (l *localTransport) linkTimes(_ context.Context, paths []string) (map[string]int64, bool) {
	out := map[string]int64{}
	for _, p := range paths {
		if fi, err := os.Lstat(p); err == nil && checkTargetPath(p) == nil {
			out[p] = identityOf(fi).ctime
		}
	}
	return out, true
}

// notThere notes that a file which the settings name is not there. It may have been there when the
// server started, and then the directory that it was in has changed since.
func (c *collector) notThere(ctx context.Context, p string) {
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		p = p[:i] + "x"
	}
	for range 50 {
		if p = path.Dir(p); p == "/" {
			return
		}
		if there, _, err := c.exists(ctx, p); err != nil || there {
			return
		}
	}
}

// processView is what the running processes of an instance show.
type processView struct {
	// libraries are the names of the libraries that the program has loaded, nil when this account
	// may not see them.
	libraries map[string]bool
	// listeners are its sockets, nil when this account may not see them.
	listeners []model.Listener
	// files is what the files say, nil when they do not count.
	files func(key string) told
}

// has reports whether a library is loaded, by the name of its file.
func (v *processView) has(names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return v.libraries[n] })
}

const maxLibraryBytes = 4 << 20

// view looks at the running processes of an instance. It is nil when none runs.
func (d *discovery) view(sp *startPoint) *processView {
	if len(sp.procs) == 0 || !d.c.live {
		return nil
	}
	v := &processView{libraries: map[string]bool{}}
	for _, p := range sp.procs {
		file := "/proc/" + strconv.Itoa(p.pid) + "/maps"
		data := d.c.readProcs(d.ctx, []string{file}, maxLibraryBytes)[file]
		if len(data) == 0 || len(data) >= maxLibraryBytes || !strings.Contains(string(data), " /") {
			v.libraries = nil
			break
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if i := strings.IndexByte(line, '/'); i > 0 {
				v.libraries[path.Base(strings.TrimSuffix(line[i:], " (deleted)"))] = true
			}
		}
	}
	if list, why := d.listen(sp); why == "" {
		v.listeners = list
	}
	return v
}

// reach says where some addresses are reached from. An empty list is nowhere.
func reach(addresses []string) string {
	if len(addresses) == 0 {
		return applies.NotListening
	}
	if slices.ContainsFunc(addresses, func(a string) bool { return !ofThisMachine(a) }) {
		return applies.Network
	}
	return applies.ThisMachine
}

// ofThisMachine reports whether an address is one of the loopback interface. A name counts only
// when every system has it: what another one stands for is written somewhere else.
func ofThisMachine(a string) bool {
	return strings.HasPrefix(a, "127.") && ipv4RE.MatchString(a) || a == "::1" || a == "[::1]" || strings.EqualFold(a, "localhost")
}

var ipv4RE = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)

// usedIf is the answer to a question with yes or no.
func usedIf(yes bool) told {
	if yes {
		return told{value: applies.Used}
	}
	return told{value: applies.NotUsed}
}
