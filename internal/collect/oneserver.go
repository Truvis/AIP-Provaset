package collect

import (
	"context"
	"path"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// A fact about one configuration file (sshd, nginx, httpd, ini, directives,
// yamlconf) and a fact about one version (product) describe one server. The
// functions of this file look at the processes and say when that is not the
// whole truth: a second server runs with another file, the running one is
// another build, or it cannot be told. The fact is unknown then, and the fact
// instances has the answer for each of them.
//
// They look at what runs. A second service that is only set up to start does
// not make these facts unknown. "No instance can start with this setting" can
// only be said with the fact instances.

// runningOnes returns the instances of a program that run, and why one may be
// missing. ok is false when the target shows no processes at all.
func (c *collector) runningOnes(ctx context.Context, s *server) (list []*startPoint, why string, ok bool) {
	if !c.live {
		return nil, "", false
	}
	defer func(spent spending) { c.spent = spent }(c.spent)
	d := c.discoverProcesses(ctx)
	switch {
	case d.table != nil:
	case isNotExist(d.tableErr):
		return nil, "", false
	default:
		return nil, d.tableWhy, true
	}
	files := d.programFiles(s)
	mine, wrappers, why := d.processesOf(s, files)
	parents := map[int]bool{}
	for _, name := range s.madeBy {
		of, _, _ := d.processesOf(servers[name], d.programFiles(servers[name]))
		for _, p := range of {
			parents[p.pid] = true
		}
	}
	// What another program of the catalogue started has its configuration, and
	// is looked at there.
	mine = slices.DeleteFunc(slices.Clone(mine), func(p *procEntry) bool { return d.under(p, parents) })
	d.join(s, &list, mine, nil)
	clear := true
	for _, sp := range list {
		d.complete(s, sp, files)
		clear = clear && sp.argsWhy == "" && sp.envWhy == "" && sp.confWhy == ""
	}
	if !clear {
		// A process can hide how it was started. Its unit says it.
		d = c.discover(ctx)
		all, _ := d.instancesOf(s)
		list = slices.DeleteFunc(all, func(sp *startPoint) bool { return len(sp.procs) == 0 || sp.made })
	} else {
		list = append(list, wrappers...)
	}
	return list, why, true
}

// otherServer returns why a configuration file does not speak for every
// running process of some programs, "" when it does. read are the files that
// were read for the fact: a server that has started before one of them was
// changed works with what was there before. nil leaves that out.
func (c *collector) otherServer(ctx context.Context, programs []string, file string, read []string) string {
	for _, name := range programs {
		s := servers[name]
		list, why, ok := c.runningOnes(ctx, s)
		if !ok {
			return ""
		}
		if why != "" {
			return why
		}
		for _, sp := range list {
			who := "a running " + name + " (" + printable(sp.name, 60) + ")"
			for _, why := range []string{sp.argsWhy, sp.envWhy, sp.confWhy} {
				if why != "" {
					return who + ": " + why
				}
			}
			switch {
			case len(sp.config) == 0:
				return who + " has no configuration file"
			case !c.sameFile(ctx, sp.config[0], file):
				return who + " has a configuration file of its own, " + printable(sp.config[0], 120)
			}
			if len(read) > 0 {
				if why := c.found.changed(sp, read); why != "" {
					return who + ": " + why
				}
			}
		}
	}
	return ""
}

// otherBuild returns why the version of one program file is not the version of
// every build of the program on the target, "" when it is. asked is the file,
// or the name of a command. known holds further program files whose version was
// asked for as well: they are no reason. idle is true when the reason is a
// program file that lies there, and nothing says that it runs.
func (c *collector) otherBuild(ctx context.Context, name, asked string, known map[string]bool) (why string, idle bool) {
	defer func(spent spending) { c.spent = spent }(c.spent)
	s := servers[name]
	d := c.discoverProcesses(ctx)
	own := d.program(asked)
	if own == "" {
		return "", false
	}
	files := d.programFiles(s)
	ids := d.c.identify(ctx, []string{own})
	same := &programFiles{}
	if id, ok := ids[own]; ok {
		same.ids, same.of = []fileID{id}, []string{own}
	}
	for _, file := range sortedKeys(files.paths) {
		real := d.program(file)
		if real == "" || real == own || known[real] || path.Base(file) != path.Base(own) && path.Base(real) != path.Base(own) {
			continue // a debug build of the same package has another name
		}
		if id, ok := d.c.identify(ctx, []string{real})[real]; !ok || !d.has(same, real, id) {
			return "there is more than one build of " + name + ", " + printable(own, 100) + " and " + printable(real, 100), true
		}
	}
	if d.table == nil {
		if c.live && !isNotExist(d.tableErr) {
			return d.tableWhy, false
		}
		return "", false
	}
	mine, _, why := d.processesOf(s, files)
	if why != "" {
		return why, false
	}
	for _, p := range mine {
		if p.deleted {
			return "the running " + name + " is an older build: its program file was replaced after it started", false
		}
		file := p.exe
		if file == "" { // this account is not told
			word := p.argv0()
			if m := titleOf(s, p); m != "" {
				word = firstField(m)
			}
			if file = d.program(word); file == "" {
				return "this account is not told which build of " + name + " runs", false
			}
		}
		if file == own || known[file] {
			continue
		}
		at := file
		id := p.id
		if id.ino != 0 {
			at = "/proc/" + strconv.Itoa(p.pid) + "/exe"
		} else {
			id = d.c.identify(ctx, []string{file})[file]
		}
		if !d.has(same, at, id) {
			return "another build of " + name + " runs, " + printable(file, 100), false
		}
	}
	return "", false
}

// titleOf returns the command line in the title of a process, "" when it has
// none.
func titleOf(s *server, p *procEntry) string {
	if s.title == nil || s.titleConfig {
		return ""
	}
	if m := s.title.FindStringSubmatch(p.title()); len(m) > 1 {
		return m[1]
	}
	return ""
}

// programPids returns the main processes of a program, by its program file and
// not by the name that a process has: one that was started through a link has
// the name of the link. ok is false when the target gives no such list.
func (c *collector) programPids(ctx context.Context, programs []string) (pids []string, why string, ok bool) {
	d := c.discoverProcesses(ctx)
	if d.table == nil {
		return nil, "", false
	}
	for _, name := range programs {
		mine, _, reason := d.processesOf(servers[name], d.programFiles(servers[name]))
		if reason != "" && why == "" {
			why = reason
		}
		for _, p := range mine {
			pids = append(pids, strconv.Itoa(p.pid))
		}
	}
	return uniqueStrings(pids...), why, true
}

// confServers are the programs that read a file of a format. When one of them
// runs with another file, nothing is known from the one that was asked for.
//
// miniserv is not here: the file of Webmin and the one of Usermin have the same
// format and the same program, and each is a server of its own.
var confServers = map[string][]string{
	model.IniSamba:          {"samba", "smbd", "nmbd", "winbindd"},
	model.DirectivesRedis:   {"redis-server"},
	model.DirectivesPostfix: {"postfix"},
	model.DirectivesSquid:   {"squid"},
	model.YAMLMongod:        {"mongod"},
}

// nginxOwnLines are the directives that a start script gives nginx with -g
// without a consequence for what is served.
var nginxOwnLines = wordSet("daemon", "master_process", "pid", "error_log", "user", "worker_processes", "lock_file")

// nginxRunning returns the configuration file of the nginx that runs, "" when
// none does. A reason means that no file speaks for what runs. ok is false when
// the target gives no list of processes.
func (c *collector) nginxRunning(ctx context.Context, defaultFile string) (file, why string, ok bool) {
	list, why, ok := c.runningOnes(ctx, servers["nginx"])
	if !ok || why != "" {
		return "", why, ok
	}
	for _, sp := range list {
		who := "a running nginx (" + printable(sp.name, 60) + ")"
		for _, why := range []string{sp.argsWhy, sp.envWhy, sp.confWhy} {
			if why != "" {
				return "", who + ": " + why, true
			}
		}
		for _, o := range sp.start.options {
			if o.name != "g" {
				continue
			}
			p := &nginxParser{c: c, confDir: path.Dir(sp.config[0])}
			if err := p.parseText(ctx, "the option -g", o.value, nil, 0); err != nil {
				return "", who + " has an option -g that this engine cannot read", true
			}
			for _, dir := range p.out {
				if !nginxOwnLines[dir.Name] {
					return "", who + " sets " + printable(dir.Name, 60) + " with its option -g", true
				}
			}
		}
		if file != "" && file != sp.config[0] {
			return "", "two running nginx processes use different configuration files, " + printable(file, 80) + " and " + printable(sp.config[0], 80), true
		}
		file = sp.config[0]
	}
	if file == "" || file == defaultFile || defaultFile == "" {
		return file, "", true
	}
	// Every account can start a process with this name and a file of its own.
	// Such a process does not put its file in the place of the default one.
	var starts []launch
	for _, sp := range list {
		for _, p := range sp.procs {
			starts = append(starts, launch{pids: []string{strconv.Itoa(p.pid)}})
		}
	}
	if !c.anchored(ctx, starts) {
		return "", "an nginx with the configuration file " + printable(file, 80) + " runs, and it was not started by the account that runs the services, so " +
			printable(defaultFile, 80) + " may count as well", true
	}
	return file, "", true
}

// sshdElsewhere compares the settings that were read for the fact sshd with
// the servers that run. A reason means that the fact is unknown. The settings
// that one of them has from its command line are taken out of conf: a keyword
// that is not there is unknown.
func (c *collector) sshdElsewhere(ctx context.Context, conf map[string]string) string {
	s := servers["sshd"]
	d := c.discoverProcesses(ctx)
	file, err := d.configOf(s, d.program("sshd"), "", serverStart{}, nil)
	if err != nil || len(file) == 0 {
		file = []string{sshdConfigFiles[0]}
	}
	list, _, ok := c.runningOnes(ctx, s)
	if !ok {
		return ""
	}
	if why := c.otherServer(ctx, []string{"sshd"}, file[0], nil); why != "" {
		return why
	}
	for _, sp := range list {
		given, err := sshdOptions(sp.start)
		if err != nil {
			return "a running sshd (" + printable(sp.name, 60) + "): " + confReason(err)
		}
		for key := range given {
			delete(conf, strings.ToLower(key))
		}
	}
	return ""
}
