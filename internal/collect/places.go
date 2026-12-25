package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// This file finds every place of a target that starts a program: the units of
// systemd, the services of OpenRC, scripts in /etc/init.d, the jobs of
// Upstart, inetd and xinetd, cron, and the scripts that run at boot. It does not
// ask which program that is. instances.go takes from the list what belongs to
// the program in question.

// place is one command that something on the target starts.
type place struct {
	kind, name string
	// enabled and running are nil when they are not known, with the reason.
	// running is set only for a place that waits for connections. For every
	// other one the process list tells.
	enabled    *bool
	enabledWhy string
	running    *bool
	runningWhy string
	waits      bool

	argv   []string // with the program first
	env    map[string]string
	envWhy string // why env may miss a variable
	dir    string // the working directory, "" when it is not known
	// why is set when the command line is not known in full. text is then
	// what is known of it: a script, or the words that are known.
	why  string
	text string
	// loose is true when nobody can follow the text. The name of a program
	// anywhere in it then is a doubt.
	loose bool

	files    []string // the files that say all this
	unit     string   // the systemd unit that a process of it belongs to
	ownFiles string   // why the program sees other files than everybody else
	ownTmp   bool     // it has a /tmp of its own
	raw      string   // as in sdCommand

	script *shRunner   // the run of a script that starts it, with the ways it
	ways   map[int]int // went there
}

// insteadOf reports whether a script starts one of two places or the other, and
// never both in one run.
func (p *place) insteadOf(o *place) bool {
	if p.script == nil || p.script != o.script {
		return false
	}
	for condition, way := range p.ways {
		if other, ok := o.ways[condition]; ok && other != way {
			return true
		}
	}
	return false
}

// manager is a program that starts the places of one kind.
type manager struct {
	installed bool
	runs      bool // now. Only for a live target
}

// discovery holds what is found on a target for all programs.
type discovery struct {
	c   *collector
	ctx context.Context

	table    *procTable
	tableWhy string
	tableErr error // why there is no table
	searched bool  // places is filled in

	sd     *systemd
	places []place
	// gaps are reasons why there may be more places than the list has.
	gaps []string
	// only are those that concern one program.
	only map[string][]string
	// dumps are the answers of sshd -T by its command line.
	dumps map[string]map[string][]string

	real     map[string]string // path of a program -> the file it leads to, "" when there is none
	heads    map[string]string // the first bytes of a program file
	scripts  int               // scripts that were read
	asked    map[string]bool   // services that a script starts by name
	asker    map[string]string // what else starts them, by name
	builds   map[string]*nginxBuild
	buildErr map[string]error
	inside   map[int]bool // processes of containers
	// commands are the names in each directory of commands, commandDirs the
	// directories, and listed maps every name of such a directory to its
	// place in the two.
	commands    []map[string]string
	commandDirs []string
	listed      map[string]int
	links       map[string]bool // the names that are links
	sized       map[int64]bool
	bySize      []string
	mounts      []mountEntry // as this engine sees them
	begins      map[string]string
	marked      map[string][]string // the programs of the catalogue whose mark a file has
	procFiles   map[string][]byte
}

// discoveryPaths are looked at with few commands before the search begins.
var discoveryPaths = append([]string{
	"/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/usr/bin/systemd", systemdRunning, openrcRunning, openrcRunlevels, openrcInitDir,
	"/sbin/openrc", "/usr/sbin/openrc", "/bin/openrc", "/usr/bin/openrc", "/sbin/openrc-run", "/usr/bin/openrc-run", "/etc/rc.conf", "/etc/rc.conf.d",
	"/etc/conf.d", "/etc/local.d", "/sbin/initctl", "/usr/sbin/initctl", upstartDir, "/etc/init.d/rc", "/etc/rc.d/rc", "/etc/init/rc.conf",
	"/lib/sysvinit/init", "/etc/inittab", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc", "/etc/cron.d", "/etc/crontab", "/etc/anacrontab",
	"/usr/sbin/cron", "/usr/sbin/crond", "/usr/sbin/fcron", "/usr/bin/cronie", "/etc/crontabs", "/var/spool/cron", "/var/spool/cron/crontabs",
	"/var/spool/cron/tabs", "/etc/inetd.conf", "/etc/inetd.d", "/usr/sbin/inetd", "/usr/sbin/inetutils-inetd", "/usr/libexec/inetd",
	"/usr/local/libexec/inetd", "/usr/sbin/openbsd-inetd", "/usr/sbin/xinetd", "/usr/local/sbin/xinetd", "/etc/xinetd.conf", "/etc/xinetd.d",
	"/usr/bin/supervisord", "/usr/local/bin/supervisord", "/usr/sbin/supervisord", "/usr/bin/runsvdir", "/sbin/runsvdir", "/usr/sbin/runsvdir",
	"/usr/local/bin/runsvdir", "/bin/s6-svscan", "/usr/bin/s6-svscan", "/command/s6-svscan", "/usr/bin/monit", "/usr/sbin/monit",
	"/usr/bin/circusd", "/usr/local/bin/circusd", "/etc/systemd/system.conf", "/etc/systemd/system.conf.d",
	"/usr/lib/systemd/system.conf.d", "/usr/local/lib/systemd/system.conf.d", "/run/systemd/system.conf.d", "/lib/systemd/system.conf.d",
	"/usr/sbin/atd", "/usr/bin/at", "/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs", "/var/lib/systemd/linger",
	"/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/etc/dbus-1/system-services", "/lib/dbus-1/system-services",
	"/etc/udev/rules.d", "/etc/network", "/etc/NetworkManager/dispatcher.d", "/etc/networkd-dispatcher", "/etc/ppp/ip-up.d",
	"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/usr/sbin/anacron",
	"/etc/rc.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rcS.d", "/etc/default/rcS",
	"/etc/service", "/var/service", "/service", "/etc/runit", "/etc/runit/runsvdir", "/etc/services.d", "/etc/s6-overlay", "/run/service",
	"/etc/supervisor", "/etc/supervisor/supervisord.conf", "/etc/supervisor/conf.d", "/etc/supervisord.conf", "/etc/supervisord.d", "/etc/supervisor.d",
	"/etc/monitrc", "/etc/monit", "/etc/monit.d", "/etc/circus",
}, append(slices.Clone(systemdPath), commandDirectories...)...)

func (d *discovery) gap(format string, args ...any) {
	why := fmt.Sprintf(format, args...)
	if len(d.gaps) < 8 && !slices.Contains(d.gaps, why) {
		d.gaps = append(d.gaps, why)
	}
}

// discoverProcesses reads the running processes once. Every program uses the
// result.
func (c *collector) discoverProcesses(ctx context.Context) *discovery {
	if c.found != nil {
		c.found.ctx = ctx
		return c.found
	}
	d := &discovery{c: c, ctx: ctx, only: map[string][]string{}, dumps: map[string]map[string][]string{}, real: map[string]string{}, heads: map[string]string{}, asked: map[string]bool{}, asker: map[string]string{},
		builds: map[string]*nginxBuild{}, buildErr: map[string]error{}, inside: map[int]bool{}, sized: map[int64]bool{}, begins: map[string]string{}, marked: map[string][]string{}, procFiles: map[string][]byte{}}
	c.found = d
	if c.live {
		table, err := c.processTable(ctx)
		if err != nil {
			d.tableWhy, d.tableErr = "the processes cannot be listed: "+why(err), err
		} else {
			d.table = table
			d.tableWhy = table.why
			for _, p := range table.byPID {
				p.withoutLoader()
			}
		}
	} else {
		d.tableWhy, d.tableErr = "offline rootfs: which programs run is not known", ErrOffline
	}
	return d
}

// discover looks at everything that starts programs, once for all of them.
func (c *collector) discover(ctx context.Context) *discovery {
	d := c.discoverProcesses(ctx)
	if d.searched {
		return d
	}
	d.searched = true
	c.look(ctx, discoveryPaths)
	for _, step := range []func() error{d.systemdPlaces, d.openrcPlaces, d.upstartPlaces, d.sysvPlaces, d.bootScripts, d.cronPlaces, d.inetdPlaces, d.laterPlaces} {
		if err := step(); err != nil {
			d.gap("%s", why(err))
		}
	}
	d.follow()
	return d
}

// yes and no are the two known answers for a place.
func yes() *bool { return model.Bool(true) }
func no() *bool  { return model.Bool(false) }

// byManager says whether a place starts on its own. set is what the files say,
// m the program that reads them.
func (d *discovery) byManager(set bool, m manager, name string) (*bool, string) {
	if !set || !d.c.live || m.runs {
		return model.Bool(set), ""
	}
	return nil, name + " does not run here, so nothing shows whether this is ever used"
}

// --- systemd -----------------------------------------------------------------

func (d *discovery) systemdPlaces() error {
	sd, err := d.c.loadSystemd(d.ctx)
	if err != nil {
		return fmt.Errorf("the units of systemd: %w", err)
	}
	if d.sd = sd; sd == nil {
		return nil
	}
	for _, why := range sd.gaps {
		d.gap("%s", why)
	}
	m := manager{installed: true, runs: sd.booted}
	services := map[string]bool{}
	for _, name := range sortedKeys(sd.units) {
		u := sd.units[name]
		if u.why != "" {
			d.gap("the unit %s cannot be read: %s", name, u.why)
			continue
		}
		template, instance := splitInstance(name)
		switch unitSuffix(name) {
		case ".service":
			if instance == "" && template != strings.Replace(name, "@", "", 1) && strings.Contains(name, "@") {
				continue // a template starts nothing without a name
			}
			enabled, why := d.byManager(sd.started[name], m, "systemd")
			if mem := sd.loaded[name]; mem != nil && mem.active == "active" && enabled != nil && !*enabled {
				// It runs now. The process list says so as well.
				why = ""
			}
			d.places = append(d.places, d.unitPlaces(u, place{kind: model.StartSystemd, name: name, enabled: enabled, enabledWhy: why, unit: name})...)
			services[name] = true
		case ".socket":
			d.places = append(d.places, d.socketPlaces(u, m)...)
		}
	}
	// A unit that systemd has in memory and whose file is gone still counts.
	for _, name := range sortedKeys(sd.loaded) {
		mem := sd.loaded[name]
		if sd.units[sd.main(name)] != nil || len(mem.commands) == 0 && mem.active != "active" {
			continue
		}
		for _, raw := range mem.commands {
			_, argv, _ := strings.Cut(raw, "|")
			d.places = append(d.places, place{kind: model.StartSystemd, name: name, enabledWhy: "systemd has this unit in memory only", unit: name,
				why: "systemd has this unit in memory, and there is no file for it", text: argv, argv: strings.Fields(argv), envWhy: "the unit has no file"})
		}
		if strings.HasSuffix(name, ".socket") {
			d.gap("the socket unit %s listens and has no file", name)
		}
	}
	return nil
}

// unitPlaces returns the commands of a service with what base says about its
// start.
func (d *discovery) unitPlaces(u *sdUnit, base place) []place {
	commands := d.sd.commands(u)
	differs := d.sd.compare(u, commands)
	if differs == "" && u.doubt != "" {
		for i := range commands {
			commands[i].why = u.doubt
		}
	}
	dir := strings.TrimPrefix(u.last("Service", "WorkingDirectory"), "-")
	if dir == "" {
		dir = "/"
	} else if text, ok := d.sd.specifiers(dir, u); ok && strings.HasPrefix(text, "/") {
		dir = text
	} else {
		dir = ""
	}
	var out []place
	for _, c := range commands {
		p := base
		p.argv, p.env, p.envWhy, p.why, p.raw, p.dir = c.argv, c.env, c.envWhy, c.why, c.raw, dir
		p.ownFiles = u.ownFiles()
		p.ownTmp = !slices.Contains([]string{"", "no", "false", "0", "off"}, strings.ToLower(u.last("Service", "PrivateTmp")))
		p.files = append(append([]string{u.fragment}, u.dropins...), c.files...)
		if differs != "" {
			p.why = differs
		}
		if p.why != "" {
			p.text = strings.Join(c.argv, " ")
		}
		out = append(out, p)
	}
	if differs != "" {
		// The commands that systemd has in memory are the ones that run.
		for _, raw := range d.sd.loaded[u.name].commands {
			_, argv, _ := strings.Cut(raw, "|")
			p := base
			p.why, p.text, p.argv, p.envWhy = differs, argv, strings.Fields(argv), differs
			p.files = append([]string{u.fragment}, u.dropins...)
			out = append(out, p)
		}
	}
	return out
}

// socketPlaces returns the commands that a socket unit starts.
func (d *discovery) socketPlaces(u *sdUnit, m manager) []place {
	base := place{kind: model.StartSocket, name: u.name, waits: true}
	base.enabled, base.enabledWhy = d.byManager(d.sd.started[u.name], m, "systemd")
	switch mem := d.sd.loaded[u.name]; {
	case !d.c.live:
		base.runningWhy = reasonOfflineRuntime
	case !m.runs:
		base.running = no()
	case d.sd.loaded == nil:
		base.runningWhy = "systemctl does not tell whether the socket is active"
	default:
		base.running = model.Bool(mem != nil && mem.active == "active")
	}
	name := strings.TrimSuffix(u.name, ".socket")
	accept := slices.Contains(onOff[:4], strings.ToLower(u.last("Socket", "Accept"))) || strings.EqualFold(u.last("Socket", "Accept"), "y") ||
		strings.EqualFold(u.last("Socket", "Accept"), "t")
	service := u.last("Socket", "Service")
	if text, ok := d.sd.specifiers(service, u); ok {
		service = text
	}
	if service == "" {
		service = name + ".service"
		if accept {
			service = name + "@.service"
		}
	}
	lookup := service
	if template, instance := splitInstance(service); accept && instance == "" && template == service {
		// systemd makes an instance for each connection. Its name matters only
		// to a unit that uses it.
		lookup = service
	}
	target, err := d.sd.unit(lookup)
	if err != nil || target == nil {
		if err != nil {
			d.gap("the unit %s cannot be read: %s", lookup, why(err))
		}
		return nil // systemd refuses such a socket
	}
	if target.why != "" {
		d.gap("the unit %s cannot be read: %s", lookup, target.why)
		return nil
	}
	base.unit = target.name
	out := d.unitPlaces(target, base)
	for i := range out {
		out[i].files = append(append([]string{u.fragment}, u.dropins...), out[i].files...)
	}
	return out
}

// --- OpenRC ------------------------------------------------------------------

// openrcManager says whether OpenRC is there.
func (d *discovery) openrcManager() (manager, error) {
	have, err := d.c.anyExists(d.ctx, "/sbin/openrc", "/usr/sbin/openrc", "/bin/openrc", "/usr/bin/openrc", "/sbin/openrc-run", "/usr/bin/openrc-run")
	m := manager{installed: have}
	if err == nil && d.c.live {
		m.runs, _, err = d.c.exists(d.ctx, openrcRunning)
	}
	return m, err
}

func (d *discovery) openrcPlaces() error {
	m, err := d.openrcManager()
	if err != nil || !m.installed {
		return err
	}
	entries, err := d.c.readDir(d.ctx, openrcInitDir)
	if isNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", openrcInitDir, err)
	}
	levels := map[string][]string{} // service -> runlevels
	dirs, err := d.c.readDir(d.ctx, openrcRunlevels)
	if err != nil && !isNotExist(err) {
		return fmt.Errorf("%s: %w", openrcRunlevels, err)
	}
	for _, level := range dirs {
		if !level.IsDir {
			continue
		}
		links, err := d.c.readDir(d.ctx, openrcRunlevels+"/"+level.Name)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", openrcRunlevels, level.Name, err)
		}
		for _, l := range links {
			if level.Name != "shutdown" {
				levels[l.Name] = append(levels[l.Name], level.Name)
			}
		}
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir {
			files = append(files, openrcInitDir+"/"+e.Name)
		}
	}
	d.c.prefetchSome(d.ctx, files)
	conf, err := d.openrcConf()
	if err != nil {
		return err
	}
	// Services that another one needs start with it.
	needed := map[string]bool{}
	var scripts []string
	for _, file := range files {
		text, err := d.c.unitText(d.ctx, file)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if line, _, _ := strings.Cut(text, "\n"); !strings.HasPrefix(line, "#!") || !strings.Contains(line, "openrc-run") && !strings.Contains(line, "runscript") {
			continue
		}
		scripts = append(scripts, file)
		if len(levels[path.Base(file)]) > 0 {
			for _, m := range openrcNeedRE.FindAllStringSubmatch(text, -1) {
				for _, name := range strings.Fields(m[1]) {
					needed[name] = true
				}
			}
		}
	}
	for _, text := range conf.texts {
		for _, m := range openrcNeedVarRE.FindAllStringSubmatch(text, -1) {
			for _, name := range strings.Fields(m[1]) {
				needed[name] = true
			}
		}
	}
	for _, file := range scripts {
		name := path.Base(file)
		runlevels := levels[name]
		enabled, why := d.byManager(len(runlevels) > 0 || needed[name], m, "OpenRC")
		if len(runlevels) == 0 {
			runlevels = []string{"default"}
		}
		slices.Sort(runlevels)
		for _, level := range runlevels {
			base := place{kind: model.StartOpenRC, name: file, enabled: enabled, enabledWhy: why, dir: "/", files: []string{file}}
			d.places = append(d.places, d.openrcService(base, name, level, conf)...)
		}
	}
	return nil
}

var (
	openrcNeedRE    = regexp.MustCompile(`(?m)^\s*(?:need|want)\s+([^#\n]*)`)
	openrcNeedVarRE = regexp.MustCompile(`(?m)\brc_(?:need|want)=["']?([^"'\n]*)`)
)

// openrcFiles are the files that OpenRC reads for every service, and the ones
// for single services by name.
type openrcFiles struct {
	common []string // paths, in order
	names  map[string]bool
	texts  map[string]string // by path
}

func (d *discovery) openrcConf() (*openrcFiles, error) {
	out := &openrcFiles{names: map[string]bool{}, texts: map[string]string{}}
	var files []string
	add := func(p string) {
		out.common = append(out.common, p)
		files = append(files, p)
	}
	if have, _, err := d.c.exists(d.ctx, "/etc/rc.conf"); err != nil {
		return nil, err
	} else if have {
		add("/etc/rc.conf")
	}
	for _, dir := range []string{"/etc/rc.conf.d", "/etc/conf.d"} {
		entries, err := d.c.readDir(d.ctx, dir)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		for _, e := range entries {
			switch {
			case e.IsDir:
			case dir == "/etc/conf.d":
				out.names[e.Name] = true
				files = append(files, dir+"/"+e.Name)
			case strings.HasSuffix(e.Name, ".conf"):
				add(dir + "/" + e.Name)
			}
		}
	}
	d.c.prefetchSome(d.ctx, files)
	for _, p := range files {
		text, err := d.c.unitText(d.ctx, p)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out.texts[p] = text
	}
	return out, nil
}

// openrcService works out what a service of OpenRC starts: the common files,
// the files of the service, its script, start_pre and start. Without a start
// of its own the service starts $command with $command_args.
func (d *discovery) openrcService(base place, name, level string, conf *openrcFiles) []place {
	short, _, _ := strings.Cut(name, ".")
	files := slices.Clone(conf.common)
	for _, n := range uniqueStrings(short, name) {
		switch {
		case conf.names[n+"."+level]:
			files = append(files, "/etc/conf.d/"+n+"."+level)
		case conf.names[n]:
			files = append(files, "/etc/conf.d/"+n)
		}
	}
	base.files = append(base.files, files...)
	sh := d.c.newShell(d.ctx, base.name)
	worlds := []*shWorld{newWorld(map[string]string{"RC_SVCNAME": name, "SVCNAME": name, "RC_SERVICE": base.name, "RC_CMD": "start", "RC_RUNLEVEL": level,
		"RC_PREFIX": "", "RC_NAME": name}, "start")}
	run := func(text string) error {
		var err error
		worlds = sh.each(worlds, func(w *shWorld) []*shWorld {
			out, e := sh.text(text, w)
			if e != nil {
				err = e
			}
			return out
		})
		return err
	}
	all := ""
	var err error
	for _, file := range files {
		if text, ok := conf.texts[file]; ok {
			all += withoutComments(text) + "\n"
			if err == nil {
				err = run(text)
			}
		}
	}
	text, e := d.c.unitText(d.ctx, base.name)
	if e != nil {
		return nil
	}
	all += withoutComments(text)
	if err == nil {
		err = run(text)
	}
	if err == nil {
		// What the script starts while it is read is none of the service.
		sh.commands, sh.seen = nil, map[string]int{}
		for _, step := range []string{"start_pre", "start"} {
			body := "if " + step + "; then :; else return 1; fi"
			if sh.funcs[step] == nil {
				if step == "start_pre" {
					continue
				}
				body = openrcStart
			}
			if err = run(body); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = sh.err
	}
	base.files = append(base.files, sh.files...)
	if err != nil {
		base.why, base.text = shellReason(err), all
		return []place{base}
	}
	return d.shellPlaces(base, sh, all)
}

// openrcStart is what OpenRC does for a service without a start function. The
// script of a service can hold options in quotes, which are read once more.
const openrcStart = `if [ -n "$command" ]; then
if [ -n "$chroot" ]; then chroot "$chroot" "$command"; else
eval "start-stop-daemon --start --exec $command $start_stop_daemon_args -- $command_args $command_args_background $command_args_foreground"
fi; fi`

// shellReason is the reason for a script that is not followed.
func shellReason(err error) string {
	if errors.Is(err, errShell) {
		return strings.TrimSuffix(strings.TrimSuffix(err.Error(), errShell.Error()), ": ")
	}
	return why(err)
}

// shellPlaces turns the commands that a script reaches into places. text is
// the script, for the commands that are not known in full.
func (d *discovery) shellPlaces(base place, sh *shRunner, text string) []place {
	var out []place
	for _, c := range sh.commands {
		p := base
		p.argv, p.why, p.text, p.loose = nil, "", "", false
		if c.dir != "" {
			p.dir = c.dir
		}
		p.files = slices.Clone(base.files)
		p.script, p.ways = sh, c.ways
		p.env = map[string]string{}
		for name, v := range base.env {
			p.env[name] = v
		}
		for name, v := range c.env {
			if v.known {
				p.env[name] = v.text
			} else if p.envWhy == "" {
				p.envWhy = "the script sets the variable " + printable(name, 60) + " to a value that is not known"
			}
		}
		var known []string
		for i, w := range c.words {
			if w.known {
				p.argv = append(p.argv, w.text)
				known = append(known, w.text)
				continue
			}
			if i == 0 {
				p.argv = nil
				p.text = text
				p.why, p.loose = "the script starts a program whose name depends on something that is not known", true
				break
			}
			p.why = "the script starts it with an argument that depends on something that is not known"
			p.argv = append(p.argv, "")
			p.text = strings.Join(known, " ")
		}
		out = append(out, p)
	}
	return out
}

// --- Upstart -----------------------------------------------------------------

const upstartDir = "/etc/init"

func (d *discovery) upstartPlaces() error {
	have, err := d.c.anyExists(d.ctx, "/sbin/initctl", "/usr/sbin/initctl")
	if err != nil || !have {
		return err
	}
	if d.sd != nil && !d.initIs("init") {
		return nil // a system that has moved to systemd and left files behind
	}
	m := manager{installed: true, runs: d.initIs("init")}
	entries, err := d.c.readDir(d.ctx, upstartDir)
	if isNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", upstartDir, err)
	}
	var files []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name, ".conf") || strings.HasSuffix(e.Name, ".override") {
			files = append(files, upstartDir+"/"+e.Name)
		}
	}
	d.c.prefetchSome(d.ctx, files)
	for _, file := range files {
		if !strings.HasSuffix(file, ".conf") {
			continue
		}
		job := newUpstartJob()
		base := place{kind: model.StartUpstart, name: file, dir: "/", files: []string{file}}
		text, err := d.c.unitText(d.ctx, file)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		job.parse(text)
		override := strings.TrimSuffix(file, ".conf") + ".override"
		if slices.Contains(files, override) {
			more, err := d.c.unitText(d.ctx, override)
			if err != nil && !isNotExist(err) {
				return fmt.Errorf("%s: %w", override, err)
			}
			job.parse(more)
			base.files = append(base.files, override)
		}
		base.enabled, base.enabledWhy = d.byManager(job.starts, m, "Upstart")
		base.env = job.env
		if job.dir != "" {
			base.dir = job.dir
		}
		if job.chroot {
			base.ownFiles = file + " gives the program a root directory of its own"
		}
		for _, script := range job.scripts {
			sh := d.c.newShell(d.ctx, "/bin/sh")
			_, err := sh.text(script, newWorld(job.env))
			p := base
			p.files = append(slices.Clone(base.files), sh.files...)
			if err != nil {
				p.why, p.text = shellReason(err), script
				d.places = append(d.places, p)
				continue
			}
			d.places = append(d.places, d.shellPlaces(p, sh, script)...)
		}
	}
	return nil
}

// initIs reports whether process 1 has the given name.
func (d *discovery) initIs(name string) bool {
	return d.table != nil && d.table.byPID[1] != nil && d.table.byPID[1].comm == name
}

// upstartJob is what the files of a job say.
type upstartJob struct {
	starts  bool
	env     map[string]string
	dir     string
	chroot  bool
	main    string // exec or script
	pre     string
	post    string
	scripts []string
}

func newUpstartJob() *upstartJob { return &upstartJob{env: map[string]string{}} }

// parse adds the stanzas of one file. A stanza of a later file goes in the
// place of the earlier one.
func (j *upstartJob) parse(text string) {
	lines := strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n")
	for i := 0; i < len(lines); i++ {
		words := strings.Fields(lines[i])
		if len(words) == 0 || words[0][0] == '#' {
			continue
		}
		line := strings.TrimSpace(lines[i])
		target := &j.main
		switch words[0] {
		case "pre-start", "post-start":
			target = &j.pre
			if words[0] == "post-start" {
				target = &j.post
			}
			line = strings.TrimSpace(strings.TrimPrefix(line, words[0]))
			words = words[1:]
		case "pre-stop", "post-stop":
			// It runs when the job ends.
			if len(words) > 1 && words[1] == "script" {
				for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "end script"; i++ {
				}
			}
			continue
		}
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "exec":
			*target = "exec " + strings.TrimSpace(strings.TrimPrefix(line, "exec"))
		case "script":
			var body []string
			for i++; i < len(lines) && strings.Join(strings.Fields(lines[i]), " ") != "end script"; i++ {
				body = append(body, lines[i])
			}
			*target = strings.Join(body, "\n")
		case "start":
			// The condition may go on over several lines in brackets.
			j.starts = true
		case "manual":
			j.starts = false
		case "env":
			for _, word := range unitWordsOrNone(strings.TrimPrefix(line, "env")) {
				if name, value, ok := strings.Cut(word, "="); ok {
					j.env[name] = value
				}
			}
		case "chdir":
			if len(words) > 1 {
				j.dir = words[1]
			}
		case "chroot":
			j.chroot = true
		}
	}
	j.scripts = nil
	for _, s := range []string{j.pre, j.main, j.post} {
		if s != "" {
			j.scripts = append(j.scripts, s)
		}
	}
}

// --- /etc/init.d -------------------------------------------------------------

// sysvPlaces reads the scripts in /etc/init.d for a system that uses them: one
// with SysV init or Upstart, and one with systemd for the scripts that have no
// unit of the same name. A running systemd has made units of those already.
func (d *discovery) sysvPlaces() error {
	entries, err := d.c.readDir(d.ctx, openrcInitDir)
	if isNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", openrcInitDir, err)
	}
	if rc, err := d.openrcManager(); err != nil || rc.installed {
		return err
	}
	have, err := d.c.anyExists(d.ctx, "/etc/init.d/rc", "/etc/rc.d/rc", "/etc/init/rc.conf", "/lib/sysvinit/init", "/etc/inittab")
	if err != nil {
		return err
	}
	bySystemd := d.sd != nil
	if d.sd != nil && d.sd.booted || !have && !bySystemd {
		return nil
	}
	m := manager{installed: true, runs: d.initIs("init")}
	linked := map[string]bool{}
	for _, pattern := range []string{"/etc/rc[2-5S].d/S[0-9][0-9]*", "/etc/rc.d/rc[2-5].d/S[0-9][0-9]*"} {
		links, err := d.c.glob(d.ctx, pattern)
		if err != nil {
			return err
		}
		for _, l := range links {
			linked[path.Base(l)[3:]] = true
		}
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir && !slices.Contains([]string{"rc", "rcS", "skeleton", "functions", "README", "halt", "reboot", "single", "sendsigs", "umountfs", "killprocs"}, e.Name) {
			files = append(files, openrcInitDir+"/"+e.Name)
		}
	}
	d.c.prefetchSome(d.ctx, files)
	var settings []string // most scripts read a file with their own name
	for _, file := range files {
		settings = append(settings, "/etc/default/"+path.Base(file))
	}
	d.c.prefetchSome(d.ctx, settings)
	for _, file := range files {
		name := path.Base(file)
		if bySystemd {
			if u, err := d.sd.unit(name + ".service"); err != nil || u != nil || d.sd.masked[name+".service"] {
				continue
			}
		}
		if target, err := d.c.t.ReadLink(d.ctx, file); err == nil && strings.HasSuffix(target, "upstart-job") {
			continue
		}
		base := place{kind: model.StartSysV, name: file, dir: "/", files: []string{file}}
		base.enabled, base.enabledWhy = d.byManager(linked[name], m, "the program that runs the scripts in "+openrcInitDir)
		d.places = append(d.places, d.scriptPlaces(base, file, []string{"start"})...)
	}
	return nil
}

// maxScripts bounds the scripts that are read for one target.
const maxScripts = 400

// scriptPlaces returns what a script starts when it is called with args. A file
// that is no script gives nothing.
func (d *discovery) scriptPlaces(base place, file string, args []string) []place {
	if d.scripts++; d.scripts > maxScripts {
		d.gap("there are more than %d scripts that start programs", maxScripts)
		return nil
	}
	data, err := d.c.readFile(d.ctx, file, maxShellBytes)
	if isNotExist(err) || errors.Is(err, errNotRegular) {
		return nil
	}
	if err != nil {
		base.why, base.text = "the script "+file+" cannot be read: "+cause(err), path.Base(file)
		d.unread(base, file, err)
		return []place{base}
	}
	text := string(data)
	first, _, _ := strings.Cut(text, "\n")
	base.files = append(slices.Clone(base.files), file)
	if !strings.HasPrefix(first, "#!") {
		// The kernel does not start it. A shell that is asked to reads it
		// itself, and so does cron.
		if base.script == nil || strings.IndexByte(text, 0) >= 0 {
			return nil
		}
		return d.runText(base, file, text, args)
	}
	if !shellRE.MatchString(first) {
		base.why, base.text, base.loose = "it is started by a script in a language that this engine does not follow", withoutComments(text), true
		return []place{base}
	}
	return d.runText(base, file, text, args)
}

var shellRE = regexp.MustCompile(`^#!\s*(/usr/bin/env\s+(-S\s*)?([A-Za-z_][A-Za-z0-9_]*=\S*\s+)*)?(\S*/)?(ba|da|a|k|z)?sh(\s|$)`)

// runText follows the text of a shell script.
func (d *discovery) runText(base place, name, text string, args []string) []place {
	sh := d.c.newShell(d.ctx, name).inherit(base.env)
	sh.openEnv = base.envWhy != ""
	w := newWorld(base.env, args...)
	if base.dir != "" {
		w.vars["PWD"] = shValue{shText: shKnown(base.dir)}
	}
	_, err := sh.text(text, w)
	base.files = append(slices.Clone(base.files), sh.files...)
	if err != nil {
		base.why, base.text, base.loose, base.argv = shellReason(err), withoutComments(text), true, nil
		return []place{base}
	}
	return d.shellPlaces(base, sh, withoutComments(text))
}

// --- scripts at boot, inittab, cron -------------------------------------------

func (d *discovery) bootScripts() error {
	booted := d.sd != nil && d.sd.booted
	// rc.local. A running systemd has a unit for it.
	for _, file := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		fi, err := d.c.stat(d.ctx, file)
		if isNotExist(err) || err == nil && (fi.IsDir || booted) {
			continue
		}
		if err != nil {
			return err
		}
		m := manager{installed: true, runs: d.initIs("init")}
		base := place{kind: model.StartScript, name: file, dir: "/", files: []string{file}}
		base.enabled, base.enabledWhy = d.byManager(fi.Mode&0o111 != 0, m, "the program that runs "+file)
		d.places = append(d.places, d.scriptPlaces(base, file, []string{"start"})...)
		break // the second name is the same file
	}
	// local.d of OpenRC.
	rc, err := d.openrcManager()
	if err != nil {
		return err
	}
	if rc.installed {
		files, err := d.c.glob(d.ctx, "/etc/local.d/*.start")
		if err != nil {
			return err
		}
		on, _, err := d.c.exists(d.ctx, openrcRunlevels+"/default/local")
		if err != nil {
			return err
		}
		for _, file := range files {
			fi, err := d.c.stat(d.ctx, file)
			if err != nil {
				continue
			}
			base := place{kind: model.StartScript, name: file, dir: "/", files: []string{file}}
			base.enabled, base.enabledWhy = d.byManager(on && fi.Mode&0o111 != 0, rc, "OpenRC")
			d.places = append(d.places, d.scriptPlaces(base, file, nil)...)
		}
	}
	// inittab of SysV init and of BusyBox.
	if d.sd == nil {
		text, err := d.c.unitText(d.ctx, "/etc/inittab")
		if err != nil && !isNotExist(err) {
			return fmt.Errorf("/etc/inittab: %w", err)
		}
		m := manager{installed: true, runs: d.initIs("init")}
		for _, line := range strings.Split(text, "\n") {
			f := strings.SplitN(strings.TrimSpace(line), ":", 4)
			if len(f) != 4 || strings.HasPrefix(f[0], "#") || slices.Contains([]string{"off", "initdefault", "ctrlaltdel", "shutdown", "restart"}, f[2]) {
				continue
			}
			base := place{kind: model.StartScript, name: "/etc/inittab", dir: "/", files: []string{"/etc/inittab"}}
			base.enabled, base.enabledWhy = d.byManager(true, m, "init")
			d.places = append(d.places, d.runText(base, "/bin/sh", strings.TrimLeft(f[3], "-+"), nil)...)
		}
	}
	// Start scripts of Webmin and Usermin. The service calls one of them, and
	// a second installation has its own.
	entries, err := d.c.readDir(d.ctx, "/etc")
	if err != nil && !isNotExist(err) {
		return err
	}
	var confs []string
	for _, e := range entries {
		if e.IsDir || e.IsSymlink {
			confs = append(confs, "/etc/"+e.Name+"/miniserv.conf")
		}
	}
	d.c.look(d.ctx, confs)
	for _, conf := range confs {
		have, _, err := d.c.exists(d.ctx, conf)
		if err != nil { // this says nothing about any other program
			d.only["miniserv"] = append(d.only["miniserv"], "whether "+path.Dir(conf)+" is a Webmin is not known: "+cause(err))
			continue
		}
		if !have {
			continue
		}
		file := path.Dir(conf) + "/start"
		base := place{kind: model.StartScript, name: file, dir: "/", files: []string{file},
			enabledWhy: "it is a start script, and nothing shows whether something calls it"}
		d.places = append(d.places, d.scriptPlaces(base, file, nil)...)
	}
	return d.supervisorPlaces()
}

// supervisors are programs that keep others running, with the files that name
// them. The files and those that they include are searched for the name of a
// program and not followed. One that is started with a file of its own is looked
// at there (supervised). The
// ones of a supervisor that is not installed do not count: Debian has a file
// for runit in many packages.
var supervisors = []struct{ programs, files []string }{
	{[]string{"/usr/bin/supervisord", "/usr/local/bin/supervisord", "/usr/sbin/supervisord"},
		[]string{"/etc/supervisord.conf", "/etc/supervisor/supervisord.conf", "/etc/supervisor/conf.d/*", "/etc/supervisord.d/*", "/etc/supervisor.d/*"}},
	{[]string{"/usr/bin/runsvdir", "/sbin/runsvdir", "/usr/sbin/runsvdir", "/usr/local/bin/runsvdir"},
		[]string{"/etc/service/*/run", "/var/service/*/run", "/service/*/run", "/etc/runit/[0-9]", "/etc/runit/runsvdir/*/*/run"}},
	{[]string{"/bin/s6-svscan", "/usr/bin/s6-svscan", "/command/s6-svscan"},
		[]string{"/etc/services.d/*/run", "/etc/s6-overlay/s6-rc.d/*/run", "/run/service/*/run"}},
	{[]string{"/usr/bin/monit", "/usr/sbin/monit"}, []string{"/etc/monitrc", "/etc/monit/monitrc", "/etc/monit/conf.d/*", "/etc/monit/conf-enabled/*", "/etc/monit.d/*"}},
	{[]string{"/usr/bin/circusd", "/usr/local/bin/circusd"}, []string{"/etc/circus/*.ini"}},
}

func (d *discovery) supervisorPlaces() error {
	for _, v := range supervisors {
		have, err := d.c.anyExists(d.ctx, v.programs...)
		if err != nil {
			return err
		}
		if !have {
			continue
		}
		base := place{kind: model.StartScript, name: path.Base(v.programs[0]), enabledWhy: "it is the file of a supervisor, whose state is not known"}
		d.places = append(d.places, d.supervisedPlaces(base, v.files)...)
	}
	return nil
}

// cronPlaces reads the tables of cron. A line that runs a program at a time
// starts it as much as one with @reboot does.
func (d *discovery) cronPlaces() error {
	have, err := d.c.anyExists(d.ctx, "/usr/sbin/cron", "/usr/sbin/crond", "/usr/sbin/fcron", "/usr/bin/cronie")
	if err != nil {
		return err
	}
	runs := false
	if d.table != nil {
		for _, p := range d.table.byPID {
			runs = runs || p.comm == "cron" || p.comm == "crond"
		}
	}
	busybox, err := d.c.anyExists(d.ctx, "/etc/crontabs", "/var/spool/cron")
	if err != nil || !have && !busybox {
		return err
	}
	m := manager{installed: true, runs: runs}
	type table struct {
		file string
		user bool // the sixth field is an account
	}
	var tables []table
	for _, file := range []string{"/etc/crontab", "/etc/anacrontab"} {
		tables = append(tables, table{file, file == "/etc/crontab"})
	}
	entries, err := d.c.readDir(d.ctx, "/etc/cron.d")
	if err != nil && !isNotExist(err) {
		return fmt.Errorf("/etc/cron.d: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir && !strings.HasPrefix(e.Name, ".") {
			tables = append(tables, table{"/etc/cron.d/" + e.Name, true})
		}
	}
	seen := map[string]bool{}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/cron/tabs", "/etc/crontabs"} {
		real, err := resolveVia(d.ctx, d.c.t, dir)
		if isNotExist(err) || seen[real] {
			continue
		}
		if err != nil {
			return fmt.Errorf("the tables of cron: %w", err)
		}
		seen[real] = true
		entries, err := d.c.readDir(d.ctx, dir)
		if isNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the tables of cron: %s: %w", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir && !strings.HasPrefix(e.Name, ".") {
				tables = append(tables, table{dir + "/" + e.Name, false})
			}
		}
	}
	for _, t := range tables {
		text, err := d.c.unitText(d.ctx, t.file)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the tables of cron: %w", err)
		}
		env := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			command, ok := cronCommand(line, t.user, t.file == "/etc/anacrontab", env)
			if !ok {
				continue
			}
			base := place{kind: model.StartCron, name: t.file, files: []string{t.file}, env: env}
			base.enabled, base.enabledWhy = d.byManager(true, m, "cron")
			d.places = append(d.places, d.runText(base, "/bin/sh", command, nil)...)
		}
	}
	return nil
}

var cronVarRE = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$`)

// cronCommand returns the command of a line. A line that sets a variable is
// kept in env.
func cronCommand(line string, user, anacron bool, env map[string]string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", false
	}
	if m := cronVarRE.FindStringSubmatch(line); m != nil {
		env[m[1]] = strings.Trim(m[2], `"'`)
		return "", false
	}
	fields := 5
	if strings.HasPrefix(line, "@") {
		fields = 1
	}
	if anacron {
		fields = 3
	}
	if user {
		fields++
	}
	for ; fields > 0; fields-- {
		at := strings.IndexAny(line, " \t")
		if at < 0 {
			return "", false
		}
		line = strings.TrimLeft(line[at:], " \t")
	}
	// A "%" ends the command, and what follows is its input.
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) && line[i+1] == '%' {
			i++
		} else if line[i] == '%' {
			break
		}
		b.WriteByte(line[i])
	}
	return b.String(), b.Len() > 0
}

// --- inetd and xinetd --------------------------------------------------------

// inetdPlaces reads the services of the super-servers. Whether one of them
// runs decides whether its lines count now.
func (d *discovery) inetdPlaces() error {
	runs := func(names ...string) (bool, []*procEntry) {
		var list []*procEntry
		if d.table != nil {
			for _, pid := range d.table.pids {
				p := d.table.byPID[pid]
				if slices.Contains(names, p.comm) || slices.Contains(names, path.Base(p.exe)) || len(p.argv) > 1 && slices.Contains(names, path.Base(p.argv[0])) {
					list = append(list, p)
				}
			}
		}
		return len(list) > 0, list
	}
	base := func(kind, file string, on, super bool) place {
		p := place{kind: kind, name: file, waits: true, files: []string{file}, env: map[string]string{}, dir: "/"}
		if !d.c.live {
			p.enabledWhy, p.runningWhy = "whether "+kind+" is started is not known", reasonOfflineRuntime
			if !on {
				p.enabled, p.running = no(), no()
			}
			return p
		}
		p.running = model.Bool(on && super)
		switch {
		case !on:
			p.enabled = no()
		case super:
			p.enabled = yes()
		default:
			p.enabledWhy = kind + " does not run, and whether it is started later is not known"
		}
		return p
	}
	live, daemons := runs("inetd", "inetutils-inetd", "openbsd-inetd", "rlinetd")
	files := []string{"/etc/inetd.conf"}
	more, err := d.c.glob(d.ctx, "/etc/inetd.d/*")
	if err != nil {
		return err
	}
	files = append(files, more...)
	installed, err := d.c.anyExists(d.ctx, "/usr/sbin/inetd", "/usr/sbin/inetutils-inetd", "/usr/libexec/inetd", "/usr/local/libexec/inetd", "/usr/sbin/openbsd-inetd")
	if err != nil {
		return err
	}
	for _, p := range daemons {
		for _, a := range p.argv[min(1, len(p.argv)):] {
			if strings.HasPrefix(a, "/") {
				files = append(files, a) // another configuration file or directory
			}
		}
	}
	var there, names []string
	for _, file := range uniqueStrings(files...) {
		text, err := d.c.unitText(d.ctx, file)
		if isNotExist(err) || errors.Is(err, errNotRegular) {
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		there = append(there, file)
		for _, line := range strings.Split(text, "\n") {
			f := strings.Fields(line)
			if len(f) < 6 || strings.HasPrefix(f[0], "#") {
				continue
			}
			names = append(names, f[0])
			if f[5] == "internal" {
				continue
			}
			p := base(model.StartInetd, file, true, live)
			if !live && !installed && d.c.live {
				continue // nothing reads the file
			}
			// The words behind the program are its arguments from the name on.
			p.argv = append([]string{f[5]}, f[min(7, len(f)):]...)
			if path.Base(f[5]) == "tcpd" && len(f) > 6 {
				p.argv = f[6:]
			}
			d.places = append(d.places, p)
		}
	}
	d.superServer("inetd", daemons, append(there, "/etc/inetd.d"), names)
	return d.xinetdPlaces(base, runs)
}

func (d *discovery) xinetdPlaces(base func(kind, file string, on, super bool) place, runs func(names ...string) (bool, []*procEntry)) error {
	live, daemons := runs("xinetd")
	mains := []string{"/etc/xinetd.conf"}
	for _, p := range daemons {
		for i, a := range p.argv {
			if a == "-f" && i+1 < len(p.argv) {
				mains = append(mains, p.argv[i+1])
			}
		}
	}
	installed, err := d.c.anyExists(d.ctx, "/usr/sbin/xinetd", "/usr/local/sbin/xinetd")
	if err != nil {
		return err
	}
	if !live && !installed && d.c.live {
		return nil
	}
	x := &xinetd{d: d, disabled: map[string]bool{}}
	for _, main := range uniqueStrings(mains...) {
		if err := x.file(main, 0); err != nil && !isNotExist(err) {
			return err
		}
	}
	var names, read []string
	for _, s := range x.services {
		read = append(read, s.file)
		if port := s.set["port"]; port != "" {
			names = append(names, port)
		} else {
			names = append(names, s.name)
		}
	}
	d.superServer("xinetd", daemons, uniqueStrings(append(read, append(mains, "/etc/xinetd.d")...)...), names)
	for _, s := range x.services {
		id := s.set["id"]
		if id == "" {
			id = s.name
		}
		on := !strings.EqualFold(s.set["disable"], "yes") && !x.disabled[id] && (x.enabled == nil || slices.Contains(x.enabled, id))
		if s.set["server"] == "" {
			continue
		}
		p := base(model.StartXinetd, s.file, on, live)
		p.argv = append([]string{s.set["server"]}, strings.Fields(s.set["server_args"])...)
		if strings.Contains(s.set["flags"], "NAMEINARGS") && len(p.argv) > 1 {
			p.argv = append(p.argv[:1:1], p.argv[2:]...)
			if path.Base(p.argv[0]) == "tcpd" {
				p.argv = strings.Fields(s.set["server_args"])
			}
		}
		for _, word := range strings.Fields(s.set["env"]) {
			if name, value, ok := strings.Cut(word, "="); ok {
				p.env[name] = value
			}
		}
		if s.set["passenv"] != "" {
			p.envWhy = "xinetd passes variables on"
		}
		d.places = append(d.places, p)
	}
	return nil
}

type xinetdService struct {
	name, file string
	set        map[string]string
}

type xinetd struct {
	d        *discovery
	services []xinetdService
	disabled map[string]bool
	enabled  []string // nil when the defaults do not name any
	files    int
}

func (x *xinetd) file(file string, depth int) error {
	if x.files++; x.files > maxDirectiveFiles || depth > maxDirectiveDepth {
		return fmt.Errorf("%s: too many included files: %w", file, errConfSyntax)
	}
	text, err := x.d.c.unitText(x.d.ctx, file)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	var current *xinetdService
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		words := strings.Fields(line)
		switch {
		case words[0] == "includedir" && len(words) > 1 && current == nil:
			entries, err := x.d.c.readDir(x.d.ctx, words[1])
			if isNotExist(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("%s: %w", words[1], err)
			}
			for _, e := range entries {
				// xinetd leaves out names with a dot and backup copies.
				if e.IsDir || strings.Contains(e.Name, ".") || strings.HasSuffix(e.Name, "~") {
					continue
				}
				if err := x.file(words[1]+"/"+e.Name, depth+1); err != nil && !isNotExist(err) {
					return err
				}
			}
		case words[0] == "include" && len(words) > 1 && current == nil:
			if err := x.file(words[1], depth+1); err != nil && !isNotExist(err) {
				return err
			}
		case words[0] == "defaults" || words[0] == "service" && len(words) > 1:
			current = &xinetdService{file: file, set: map[string]string{}}
			if words[0] == "service" {
				current.name = strings.TrimSuffix(words[1], "{")
			}
		case line == "{":
		case line == "}":
			if current == nil {
				continue
			}
			if current.name == "" {
				for _, id := range strings.Fields(current.set["disabled"]) {
					x.disabled[id] = true
				}
				if list, ok := current.set["enabled"]; ok {
					x.enabled = append([]string{}, strings.Fields(list)...)
				}
			} else {
				x.services = append(x.services, *current)
			}
			current = nil
		case current != nil:
			at := strings.IndexByte(line, '=')
			if at < 0 {
				continue
			}
			key, value := strings.TrimSpace(line[:at]), strings.TrimSpace(line[at+1:])
			if name, add := strings.CutSuffix(key, "+"); add {
				current.set[strings.TrimSpace(name)] += " " + value
			} else if name, sub := strings.CutSuffix(key, "-"); !sub {
				current.set[name] = value
			}
		}
	}
	return nil
}

// --- programs that start others ------------------------------------------------

// program returns the file that a command leads to, "" when there is none.
func (d *discovery) program(name string) string {
	if file, ok := d.real[name]; ok {
		return file
	}
	candidates := []string{name}
	if !strings.HasPrefix(name, "/") {
		candidates = nil
		if !strings.Contains(name, "/") && name != "" {
			for _, dir := range strings.Split(commandPath, ":") {
				candidates = append(candidates, dir+"/"+name)
			}
		}
	}
	// Most programs stand in the directories of commands, whose names are
	// known already.
	d.commandNames()
	for i, p := range candidates {
		dir, ok := d.listed[path.Dir(p)]
		if !ok {
			continue
		}
		entry := d.commandDirs[dir] + "/" + path.Base(p)
		if file := d.commands[dir][entry]; file != "" {
			if path.Base(file) == path.Base(entry) && !d.links[entry] {
				d.real[name] = file
				return file
			}
			candidates = append(candidates[:i:i], file)
			break
		}
		candidates[i] = "" // it is not there
	}
	out := ""
	for _, p := range candidates {
		if p == "" || checkTargetPath(p) != nil {
			continue
		}
		file, err := resolveVia(d.ctx, d.c.t, p)
		if err != nil {
			if !isNotExist(err) && !errors.Is(err, fs.ErrInvalid) {
				d.gap("%s", reasonAt(printable(p, 100), err))
			}
			continue
		}
		if have, isDir, err := d.c.exists(d.ctx, file); err == nil && have && !isDir {
			out = file
			break
		}
	}
	d.real[name] = out
	return out
}

// loadPrograms looks at the program files of many places with few commands.
func (d *discovery) loadPrograms(names []string) {
	bulk, ok := d.c.t.(interface {
		resolveMany(ctx context.Context, paths []string) map[string]string
	})
	if ok {
		var paths []string
		for _, name := range names {
			if _, known := d.real[name]; !known && strings.HasPrefix(name, "/") && !slices.Contains(paths, name) {
				paths = append(paths, name)
			}
		}
		there := d.c.identify(d.ctx, paths)
		paths = slices.DeleteFunc(paths, func(p string) bool {
			id, ok := there[p]
			return !ok || id.dir
		})
		for p, file := range bulk.resolveMany(d.ctx, paths) {
			d.real[p] = file
		}
	}
	var files, scripts []string
	for _, name := range names {
		if file := d.program(name); file != "" && !hasKey(d.heads, file) && !slices.Contains(files, file) {
			files = append(files, file)
		}
	}
	for file, head := range d.c.readProcs(d.ctx, files, 2) {
		d.heads[file] = string(head)
		if string(head) == "#!" {
			scripts = append(scripts, file)
		}
	}
	d.c.prefetchSome(d.ctx, scripts)
	for _, file := range files {
		if !hasKey(d.heads, file) {
			d.heads[file] = ""
		}
	}
}

// resolveMany is resolvePath for many files that are there.
func (r remoteFS) resolveMany(ctx context.Context, paths []string) map[string]string {
	out := map[string]string{}
	for len(paths) > 0 && ctx.Err() == nil {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		if real := r.realPaths(ctx, batch); real != nil {
			for i, p := range batch {
				out[p] = cleanAbs(real[i])
			}
		} else if len(batch) > 1 {
			// One of them leads nowhere.
			paths = slices.Concat(batch[len(batch)/2:], paths)
			for p, file := range r.resolveMany(ctx, batch[:len(batch)/2]) {
				out[p] = file
			}
		}
	}
	return out
}

func (d *discovery) isScript(file string) bool {
	if !hasKey(d.heads, file) {
		d.loadPrograms([]string{file})
	}
	return d.heads[file] == "#!"
}

// follow replaces every command that only starts another one by what it
// starts: shells, scripts, start-stop-daemon, env and the like.
func (d *discovery) follow() {
	todo := d.places
	d.places = nil
	for depth := 0; len(todo) > 0; depth++ {
		var names []string
		for _, p := range todo {
			if len(p.argv) > 0 {
				names = append(names, p.argv[0])
			}
		}
		d.loadPrograms(names)
		var next []place
		for _, p := range todo {
			if len(p.argv) == 0 || depth >= 6 {
				d.places = append(d.places, p)
				continue
			}
			more, done := d.unwrap(p)
			if done {
				d.places = append(d.places, p)
			}
			next = append(next, more...)
		}
		todo = next
	}
}

// runner returns the command that another command starts, given its arguments.
// ok is false when the arguments are not understood.
type runner func(args []string) (command []string, ok bool)

// skipOptions leaves out options in front of a command. valued are those that
// take the next word.
func skipOptions(valued ...string) runner {
	return func(args []string) ([]string, bool) {
		for i := 0; i < len(args); i++ {
			switch {
			case args[i] == "--":
				return args[i+1:], true
			case !strings.HasPrefix(args[i], "-") || args[i] == "-":
				return args[i:], true
			case slices.Contains(valued, args[i]):
				i++
			}
		}
		return nil, true
	}
}

// runners are the commands that start another one from their arguments.
var runners = map[string]runner{
	"nohup": skipOptions(), "setsid": skipOptions(), "exec": skipOptions(), "command": skipOptions(), "time": skipOptions("-f", "-o"),
	"nice": skipOptions("-n", "--adjustment"), "stdbuf": skipOptions("-i", "-o", "-e"), "tini": skipOptions("-p", "-e"), "dumb-init": skipOptions("-r"),
	"catatonit": skipOptions(), "softlimit": skipOptions("-a", "-c", "-d", "-f", "-l", "-m", "-n", "-o", "-p", "-r", "-s", "-t"),
	"setpriv":           skipOptions("--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--securebits"),
	"chpst":             skipOptions("-u", "-U", "-b", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c", "-r", "-t"),
	"ionice":            skipOptions("-c", "-n", "--class", "--classdata"),
	"start_daemon":      skipOptions("-n", "-p"),
	"startproc":         skipOptions("-n", "-p", "-t", "-u", "-g", "-l", "-c"),
	"start-stop-daemon": startStopDaemon,
	"supervise-daemon":  superviseDaemon,
	"daemon":            redhatDaemon,
	"timeout": func(args []string) ([]string, bool) {
		rest, _ := skipOptions("-k", "-s", "--kill-after", "--signal")(args)
		if len(rest) < 2 {
			return nil, true
		}
		return rest[1:], true
	},
	"tcpd": func(args []string) ([]string, bool) { return args, true },
}

// startStopDaemon reads the options of Debian's and of OpenRC's command.
func startStopDaemon(args []string) ([]string, bool) {
	start, exe, as := false, "", ""
	valued := wordSet("--exec", "-x", "--startas", "-a", "--name", "-n", "--pidfile", "-p", "--chuid", "-c", "--user", "-u", "--group", "-g",
		"--signal", "-s", "--retry", "-R", "--chdir", "-d", "--nicelevel", "-N", "--procsched", "-P", "--iosched", "-I", "--umask", "-k",
		"--output", "-O", "--env", "-e", "--stdout", "-1", "--stderr", "-2", "--wait", "-w", "--notify", "--ionice", "--ppid", "--stdout-logger",
		"--stderr-logger", "--capabilities", "--secbits", "--progress", "--scheduler", "--scheduler-priority")
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" {
			args = args[i+1:]
			break
		}
		name, value, joined := strings.Cut(word, "=")
		if !strings.HasPrefix(word, "--") {
			name, joined = word, false
		}
		switch {
		case name == "--start" || name == "-S":
			start = true
		case name == "--stop" || name == "-K" || name == "--status" || name == "-T" || name == "--test" || name == "-t":
			return nil, true
		case name == "--chroot" || name == "-r":
			return nil, false
		case valued[name] || !strings.HasPrefix(word, "--") && len(word) > 2 && strings.Contains(word[1:], "x"):
			// "-Sx file": letters of switches in front of one with a value.
			if !joined && i+1 < len(args) {
				i++
				value = args[i]
			}
			switch {
			case name == "--exec" || strings.HasSuffix(name, "x"):
				exe = value
				start = start || strings.Contains(name[1:], "S")
			case name == "--startas" || name == "-a":
				as = value
			}
		case !strings.HasPrefix(word, "-"):
			// OpenRC takes the command without --exec.
			if exe == "" {
				exe = word
				args = args[i+1:]
				if len(args) > 0 && args[0] == "--" {
					args = args[1:]
				}
				return append([]string{exe}, args...), true
			}
		}
		if i == len(args)-1 {
			args = nil
			break
		}
	}
	if as != "" {
		exe = as
	}
	if !start {
		return nil, true
	}
	if exe == "" {
		return nil, false
	}
	return append([]string{exe}, args...), true
}

// superviseDaemon reads "supervise-daemon NAME --start [options] FILE -- args".
func superviseDaemon(args []string) ([]string, bool) {
	if len(args) == 0 || !slices.Contains(args, "--start") && !slices.Contains(args, "-S") {
		return nil, true
	}
	at := slices.Index(args, "--")
	if at < 2 {
		return nil, false
	}
	return append([]string{args[at-1]}, args[at+1:]...), true
}

// redhatDaemon reads the function "daemon" of the Red Hat family. The command
// goes through a shell, so its words are read once more.
func redhatDaemon(args []string) ([]string, bool) {
	for i := 0; i < len(args); i++ {
		switch word := args[i]; {
		case word == "--user" || word == "--pidfile" || word == "--check":
			i++
		case strings.HasPrefix(word, "--") || strings.HasPrefix(word, "+") || strings.HasPrefix(word, "-"):
		default:
			return []string{"sh", "-c", strings.Join(args[i:], " ")}, true
		}
	}
	return nil, true
}

var shells = wordSet("sh", "bash", "dash", "ash", "ksh", "zsh", "busybox")

// unwrap returns the places that one command makes. done is true when the
// command itself is the program that counts.
func (d *discovery) unwrap(p place) (more []place, done bool) {
	name := d.knownAs(p.argv[0])
	args := p.argv[1:]
	if p.why != "" {
		return nil, true
	}
	with := func(argv []string) []place {
		if len(argv) == 0 {
			return nil
		}
		q := p
		q.argv = argv
		q.files = slices.Clone(p.files)
		return []place{q}
	}
	unclear := func(format string, words ...any) []place {
		q := p
		q.why, q.text = fmt.Sprintf(format, words...), strings.Join(p.argv, " ")
		d.places = append(d.places, q)
		return nil
	}
	// partly is a command that gets more arguments than are known.
	partly := func(argv []string, why string) []place {
		out := with(argv)
		for i := range out {
			out[i].why, out[i].text = why, strings.Join(argv, " ")
		}
		return out
	}
	if patterns, ok := d.supervised(p); ok {
		return d.supervisedPlaces(p, patterns), false
	}
	if loaderRE.MatchString(path.Base(p.argv[0])) {
		command, _ := loaderArgs(args)
		return with(command), false
	}
	switch name {
	case "xargs":
		command, _ := xargsArgs(args)
		return partly(command, "it is started by xargs, with arguments that are not known"), false
	case "find":
		for _, command := range findCommands(args) {
			if slices.ContainsFunc(command, func(a string) bool { return strings.Contains(a, "{}") }) {
				more = append(more, partly(command, "it is started by find, with arguments that are not known")...)
			} else {
				more = append(more, with(command)...)
			}
		}
		return more, false
	case "run-parts":
		more, err := d.runParts(p, args)
		if err != nil {
			d.gap("the programs that run-parts starts cannot be listed: %s", cause(err))
		}
		return more, false
	case "env":
		q := p
		q.env = map[string]string{}
		for k, v := range p.env {
			q.env[k] = v
		}
		for i := 0; i < len(args); i++ {
			switch word := args[i]; {
			case word == "-i" || word == "-":
				q.env, q.envWhy = map[string]string{}, ""
			case word == "-u" && i+1 < len(args):
				i++
				delete(q.env, args[i])
			case word == "-C" && i+1 < len(args):
				i++
				q.dir = args[i]
			case word == "--":
			case strings.HasPrefix(word, "-"):
				return unclear("env has the option %s, which this engine does not know", optionName(word)), false
			case strings.Contains(word, "="):
				k, v, _ := strings.Cut(word, "=")
				q.env[k] = v
			default:
				q.argv = args[i:]
				return []place{q}, false
			}
		}
		return nil, false
	case "su", "runuser", "sudo":
		return d.asAccount(p, name, args, with, unclear), false
	case "systemctl", "service", "rc-service", "invoke-rc.d", "initctl", "start", "restart":
		d.startsService(p, name, args)
		return nil, false
	case "chroot", "unshare", "nsenter", "systemd-nspawn", "ip", "firejail", "bwrap", "schroot":
		return nil, true // the words are searched for the program
	}
	if r, ok := runners[name]; ok {
		command, ok := r(args)
		if !ok {
			return unclear("%s has an option that this engine does not follow", name), false
		}
		return with(command), false
	}
	file := d.program(p.argv[0])
	if shells[name] || shells[path.Base(file)] && (shells[name] || name == "busybox") {
		if name == "busybox" {
			if len(args) == 0 {
				return nil, false
			}
			return with(args), false
		}
		return d.shellCommand(p, args), false
	}
	if file == "" {
		return nil, true
	}
	if !d.isScript(file) {
		if q := d.foreignScript(p, file); q != nil {
			d.places = append(d.places, *q)
		}
		if p.script != nil && d.heads[file] != "\x7fE" && d.heads[file] != "" {
			// A shell reads a file that the kernel cannot start as a script.
			return d.scriptPlaces(p, file, args), false
		}
		return nil, true
	}
	if known := slices.ContainsFunc(model.Programs(), func(q model.Program) bool {
		s := servers[q.Name]
		return d.starter(s, p.argv[0]) != nil || d.isScriptOf(s, file)
	}); known {
		return nil, true // instances.go knows what the script does
	}
	return d.scriptPlaces(p, file, args), false
}

func (d *discovery) shellCommand(p place, args []string) []place {
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--") && strings.Contains(word, "c"):
			if i+1 >= len(args) {
				return nil
			}
			rest := args[i+2:]
			name := "/bin/sh"
			if len(rest) > 0 {
				name, rest = rest[0], rest[1:]
			}
			return d.runText(p, name, args[i+1], rest)
		case word == "-o" || word == "-O":
			i++
		case strings.HasPrefix(word, "-"):
		default:
			if !strings.HasPrefix(word, "/") {
				if p.dir == "" {
					return nil
				}
				word = p.dir + "/" + word
			}
			file := d.program(word)
			if file == "" {
				return nil
			}
			data, err := d.c.readFile(d.ctx, file, maxShellBytes)
			if err != nil {
				p.why, p.text = "the script "+printable(file, 100)+" cannot be read: "+cause(err), strings.Join(p.argv, " ")
				if p.enabled == nil || *p.enabled {
					d.gap("the script %s cannot be read: %s", printable(file, 100), cause(err))
				}
				return []place{p}
			}
			p.files = append(slices.Clone(p.files), file)
			return d.runText(p, file, string(data), args[i+1:])
		}
	}
	return nil
}

// asAccount follows su, runuser and sudo.
func (d *discovery) asAccount(p place, name string, args []string, with func([]string) []place, unclear func(string, ...any) []place) []place {
	var rest []string
	for i := 0; i < len(args); i++ {
		word := args[i]
		switch {
		case name != "sudo" && (word == "-c" || word == "--command") && i+1 < len(args):
			return with([]string{"sh", "-c", args[i+1]})
		case name != "sudo" && strings.HasPrefix(word, "--command="):
			return with([]string{"sh", "-c", strings.TrimPrefix(word, "--command=")})
		case slices.Contains([]string{"-u", "-g", "-s", "-G", "--user", "--group", "--shell", "-w"}, word):
			i++
		case word == "--":
			rest = append(rest, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(word, "-"):
		case name == "sudo" && strings.Contains(word, "=") && len(rest) == 0:
			return unclear("sudo sets a variable")
		case name != "sudo" && !slices.Contains(args, "-u"):
			// The name of the account.
		default:
			return with(args[i:])
		}
	}
	return with(rest)
}

// startsService notes that a command asks the service manager to start a
// service. A service that does not start on its own does so then.
func (d *discovery) startsService(p place, name string, args []string) {
	if p.enabled != nil && !*p.enabled {
		return
	}
	var plain []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			plain = append(plain, a)
		}
	}
	verbs := wordSet("start", "restart", "enable", "reenable", "reload-or-restart", "force-reload", "try-restart", "isolate")
	note := func(names ...string) {
		for _, n := range names {
			d.asked[strings.TrimSuffix(n, ".service")] = true
		}
	}
	switch name {
	case "start", "restart":
		note(plain...)
	case "systemctl", "initctl":
		if len(plain) > 1 && verbs[plain[0]] {
			note(plain[1:]...)
		}
	default:
		if len(plain) > 1 && verbs[plain[1]] {
			note(plain[0])
		}
	}
}
