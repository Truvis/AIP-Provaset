package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/logs"
	"provaset/internal/console/runlog"
	contents "provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/rows"
	scanner "provaset/internal/scan"
	"provaset/internal/vercmp"
)

// The logs and the answers of the sample come from the real service. What is made here
// is what a machine would have said: the facts behind the findings of the sample, and
// the lines of a connection. What the detections decide on these facts is computed by
// the scanner, so no answer is written by hand, and TestLogsAgreeWithTheFindings holds
// the two against each other.

// runRecord is a stored log.
type runRecord struct {
	core.RunLogRecord
	digest string
}

// sampleSet is the content of the sample: the seven detections and the version data
// that the large estate has findings from.
var sampleSet = sync.OnceValue(func() *contents.Set {
	s := load()
	set := &contents.Set{Verified: true, Index: &model.Index{ContentVersion: 42, GeneratedAt: signed, ExpiresAt: signed.AddDate(0, 0, 30)}}
	for _, id := range s.ids {
		set.Detections = append(set.Detections, s.detections[id])
	}
	type key struct{ distro, release string }
	lines := map[key]map[string]map[string][]string{} // package, version that fixes it or "", numbers
	by, _ := flaws()
	for _, f := range by {
		if strings.HasPrefix(f.ID, "CVE-1999-") {
			continue // the entries that only make the list long
		}
		for system, fixed := range f.fixed {
			distro, release, _ := strings.Cut(system, " ")
			k, name := key{distro, release}, f.Packages[0]
			if lines[k] == nil {
				lines[k] = map[string]map[string][]string{}
			}
			if lines[k][name] == nil {
				lines[k][name] = map[string][]string{}
			}
			for n := range copies {
				id := strings.TrimPrefix(f.ID, "CVE-")
				if n > 0 {
					if id[5] == '0' {
						break // the copy of CVE-2026-0989 has no form of a CVE
					}
					id = fmt.Sprintf("%s%02d", id, n)
				}
				lines[k][name][fixed] = append(lines[k][name][fixed], id)
			}
		}
	}
	var loaded []rows.Loaded
	for k, packages := range lines {
		complete := true
		eco, feed := model.EcosystemDeb, "debian-security-tracker"
		switch k.distro {
		case "ubuntu":
			feed = "ubuntu-osv"
		case "rhel":
			eco, feed = model.EcosystemRPM, "redhat-security-data-api"
		case "alpine":
			eco, feed = model.EcosystemAPK, "alpine-secdb"
		}
		e := model.Bundle{Kind: model.BundleRows, Distro: k.distro, Release: k.release, Complete: &complete, Records: len(packages), Feed: feed, FeedTime: signed, URL: "https://www.cve.org/CVERecord?id={id}", Licence: "sample"}
		e.Path = model.BundlePath(e)
		var text strings.Builder
		enc := json.NewEncoder(&text)
		_ = enc.Encode(map[string]any{"kind": "rows", "schema_version": "1.0", "distro": k.distro, "release": k.release, "ecosystem": eco, "package_kind": "source", "feed": feed, "feed_time": e.FeedTime, "url": e.URL, "licence": e.Licence})
		for _, name := range slices.Sorted(maps.Keys(packages)) {
			for fixed, ids := range packages[name] {
				slices.Sort(ids)
				packages[name][fixed] = slices.Compact(ids)
			}
			line := map[string]any{"package": name}
			if open := packages[name][""]; open != nil {
				line["unfixed"] = open
				delete(packages[name], "")
			}
			if len(packages[name]) > 0 {
				line["fixed"] = packages[name]
			}
			_ = enc.Encode(line)
		}
		f, err := rows.Parse(e, []byte(text.String()))
		if err != nil || len(f.Skipped) > 0 {
			panic(fmt.Sprintf("demo: the version data of the sample: %v, %v", err, f))
		}
		loaded = append(loaded, rows.Loaded{Entry: e, File: f, Status: model.BundleCurrent})
	}
	slices.SortFunc(loaded, func(a, b rows.Loaded) int { return strings.Compare(a.Entry.Path, b.Entry.Path) })
	set.Rows = rows.New(loaded, set.Index)
	return set
})

// sampleSets has one version. An older one is no longer there, as after a year.
type sampleSets struct{}

func (sampleSets) SetOf(context.Context, int64) (*contents.Set, int64, error) {
	return sampleSet(), 42, nil
}

// binaries of the source packages that a machine without findings has.
var binaries = map[string][]string{"openssh deb": {"openssh-client", "openssh-server"}, "openssh rpm": {"openssh-clients", "openssh-server"}, "openssh apk": {"openssh-client-default", "openssh-server"}, "glibc deb": {"libc6"}, "glibc rpm": {"glibc"}, "sudo deb": {"sudo"}, "sudo rpm": {"sudo"}}

// systemOf reads "Rocky Linux 9.4" as a scanner would have read the machine.
func systemOf(m *machine) *model.OSFact {
	id, _, _ := strings.Cut(m.platform, "-")
	words := strings.Fields(m.OS)
	version := ""
	for _, w := range words {
		if w[0] >= '0' && w[0] <= '9' {
			version = w[:len(w)-len(strings.TrimLeft(w, "0123456789."))]
			break
		}
	}
	family := map[string]string{"debian": "debian", "ubuntu": "debian", "rhel": "rhel", "rocky": "rhel", "alpine": "alpine"}[id]
	return &model.OSFact{ID: id, VersionID: version, Family: family, PrettyName: model.TraceText(m.OS, 100)}
}

// factsOf is what a scan would have read on a machine, so that the scanner decides on it
// what the sample says.
func (w *World) factsOf(m *machine) *model.Facts {
	f := &model.Facts{OS: systemOf(m), Pkg: map[string]model.PkgFact{}, Unit: map[string]model.UnitFact{}, SSHD: map[string]string{"logingracetime": "120", "permitrootlogin": "prohibit-password", "port": "22", "x11forwarding": "no", "maxauthtries": "6", "allowusers": "provaset deploy"},
		KV: map[string]map[string][]string{"/etc/ssh/ssh_config": {}}, Proc: map[string]model.ProcFact{"sshd": {Running: true}}, Listeners: []model.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd"}}, Product: map[string]model.ProductFact{}}
	eco, manager := model.EcosystemDeb, model.ManagerDpkg
	switch f.OS.Family {
	case "rhel":
		eco, manager = model.EcosystemRPM, model.ManagerRPM
	case "alpine":
		eco, manager = model.EcosystemAPK, model.ManagerAPK
	}
	put := func(name, version, source string) {
		// Three findings of the sample are about builds of its own people, and somebody
		// has marked them as false alarms. The scanner of today does not decide about a
		// build that it does not know, so it gets the build that these are made from.
		version = strings.Replace(strings.TrimSuffix(version, "+int4"), "deb12u5+mail1", "deb12u4", 1)
		f.Pkg[name] = model.PkgFact{Version: version, Source: cmp.Or(source, name), Manager: manager}
	}
	for name, p := range m.packages {
		put(name, p[0], p[1])
	}
	yes, no := true, false
	unit := func(name string, on bool) {
		u := model.UnitFact{Enabled: &no, Active: &no}
		if on {
			u = model.UnitFact{Enabled: &yes, Active: &yes}
		}
		f.Unit[name] = u
	}
	server := "ssh.service"
	if f.OS.Family == "rhel" {
		server = "sshd.service"
	}
	for _, name := range []string{"ssh.service", "sshd.service", "ssh.socket", "sshd.socket"} {
		unit(name, name == server)
	}
	for _, x := range w.findings {
		if x.machine != m || x.State != core.FindingOpen || x.result == nil {
			continue
		}
		if r := x.result; r.Package != "" && r.InstalledVersion != "" {
			source, there := "", false
			if r.MatchedRow != nil && r.MatchedRow.PackageKind == "source" {
				source = r.MatchedRow.Package
			}
			version := strings.TrimSuffix(r.InstalledVersion, Hostile)
			for name, p := range f.Pkg {
				if name == r.Package || source != "" && p.Source == source {
					there = true
					put(name, version, p.Source)
				}
			}
			if !there {
				put(r.Package, version, source)
			}
		}
		for _, e := range x.result.Evidence {
			w.evidence(f, e)
		}
	}
	// A machine that the sample has no packages for has the usual ones, and nothing is
	// wrong with them: the newest version that a detection asks for.
	if len(m.packages) == 0 {
		distro, release := f.OS.ID, f.OS.VersionID
		newest := map[string]string{}
		for _, d := range load().detections {
			for _, row := range d.Applicability.Rows {
				if row.Distro != distro || row.Release != release && row.Release != mainRelease(release) || row.Fixed == "" {
					continue
				}
				if n, err := vercmp.Compare(eco.Scheme(), newest[row.Package], row.Fixed); newest[row.Package] == "" || err == nil && n < 0 {
					newest[row.Package] = row.Fixed
				}
			}
		}
		for source, version := range newest {
			names := binaries[source+" "+string(eco)]
			if slices.ContainsFunc(names, func(n string) bool { return f.Pkg[n].Version != "" }) {
				continue // the finding says which version is there
			}
			for _, name := range names {
				put(name, version, source)
			}
		}
	}
	for _, u := range m.unknown {
		reason := model.TraceText(u.Reason, 300)
		f.Unknown = append(f.Unknown, model.UnknownFact{Path: u.Path, Reason: reason})
		if u.Path == "sshd" {
			f.SSHD = nil
		}
		delete(f.KV, strings.TrimPrefix(u.Path, "kv."))
	}
	runs(m, f)
	return f
}

// mainRelease is the release without its last part: 9 for 9.4.
func mainRelease(release string) string { out, _, _ := strings.Cut(release, "."); return out }

// evidence turns a fact that a finding names back into the fact.
func (w *World) evidence(f *model.Facts, e model.FactValue) {
	on, isBool := e.Value.(bool)
	switch kind, rest, _ := strings.Cut(e.Path, "."); {
	case strings.HasPrefix(e.Path, "nginx_has("):
		if f.Nginx == nil {
			f.Nginx = &model.NginxFact{Directives: []model.NginxDirective{{Name: "worker_processes", Args: []string{"auto"}, Context: "main"}}}
		}
		if name := strings.Split(e.Path, `"`); on && len(name) == 3 {
			f.Nginx.Directives = append(f.Nginx.Directives, model.NginxDirective{Name: name[1], Context: "http/server", Block: 2, Blocks: []int{1, 2}})
		}
	case strings.HasPrefix(e.Path, "listening(") && on:
		f.Listeners = append(f.Listeners, model.Listener{Proto: "udp", Address: "0.0.0.0", Port: 631, Process: "cups-browsed"})
	case kind == "unit" && isBool:
		name, field := rest[:strings.LastIndex(rest, ".")], rest[strings.LastIndex(rest, ".")+1:]
		u := f.Unit[name]
		if field == "enabled" {
			u.Enabled = &on
		} else {
			u.Active = &on
		}
		f.Unit[name] = u
	case kind == "proc" && isBool:
		f.Proc[strings.TrimSuffix(rest, ".running")] = model.ProcFact{Running: on}
	case kind == "sshd":
		if text, ok := e.Value.(string); ok {
			f.SSHD[rest] = strings.TrimSuffix(text, Hostile)
		}
	case kind == "kv":
		i := strings.LastIndex(rest, ".")
		path, key := rest[:i], rest[i+1:]
		if f.KV[path] == nil {
			f.KV[path] = map[string][]string{}
		}
		if list, ok := e.Value.([]any); ok {
			for _, v := range list {
				f.KV[path][key] = append(f.KV[path][key], fmt.Sprint(v))
			}
		}
	}
}

// writer puts lines together with the times that the sample wants.
type writer struct {
	steps, more, extra []model.TraceEvent
	n                  int
	t                  int64
}

func (l *writer) add(level model.TraceLevel, ms int64, e model.TraceEvent) {
	l.n++
	e.N, e.T, e.MS = l.n, l.t, ms
	switch l.t += ms; level {
	case model.TraceSteps:
		l.steps = append(l.steps, e)
	case model.TraceNormal:
		l.more = append(l.more, e)
	default:
		l.extra = append(l.extra, e)
	}
}

// took is how long a step takes on a machine: another time for each, and always the
// same one.
func took(m *machine, step, from, to int) int64 {
	d := digest(m.ID + strconv.Itoa(step))
	return int64(from + (int(d[0])<<8|int(d[1]))%(to-from))
}

// linesOf writes the log of one check of a machine as it is now. failed is the cause
// that stopped it, "" for a machine that answered.
func (w *World) linesOf(m *machine, kind core.ScanKind, failed core.ErrorKind, facts *model.Facts) *writer {
	l := &writer{}
	if m.Kind == core.AccessWeb {
		w.webLines(l, m)
		return l
	}
	addr := m.address + ":22"
	dial := model.TraceEvent{Stage: model.StageConnect, Event: model.TraceDial, Result: model.TraceOK, Addr: addr}
	if failed == core.ErrorUnreachable {
		if dial.Result, dial.Why = model.TraceTimeout, model.WhyTimeout; strings.Contains(m.raw, "refused") {
			dial.Result, dial.Why = model.TraceRefused, model.WhyRefused
		}
		l.add(model.TraceSteps, 15000, dial)
		return l
	}
	l.add(model.TraceSteps, took(m, 1, 9, 48), dial)
	key := model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHostKey, Result: model.TraceOK, KeyType: "ssh-ed25519", Fingerprint: fingerprintOf(m), State: "trusted"}
	if failed == core.ErrorHostKey {
		key.Result, key.State, key.Why = model.TraceRefused, "changed", model.WhyKeyChanged
		if m.HostKey != core.HostKeyChanged {
			key.State, key.Why = "waiting", model.WhyKeyWaits
		}
		l.add(model.TraceSteps, took(m, 2, 8, 20), key)
		return l
	}
	l.add(model.TraceSteps, took(m, 2, 8, 20), key)
	login := model.TraceEvent{Stage: model.StageLogin, Event: model.TraceLogin, Result: model.TraceOK, Key: m.CredentialName, Server: "SSH-2.0-OpenSSH"}
	if failed != "" {
		login.Result, login.Why = model.TraceRefused, model.WhyKeyRefused
		l.add(model.TraceSteps, took(m, 3, 25, 70), login)
		return l
	}
	l.add(model.TraceSteps, took(m, 3, 25, 70), login)

	asked := map[string][]string{}
	for _, a := range scanner.AskedOf(sampleSet().Detections, facts, false) {
		for _, r := range a.Requests {
			name := r.Fact
			if p := r.Param(); p != "" {
				name += "." + p
			}
			if !slices.Contains(asked[name], a.Detection) {
				asked[name] = append(asked[name], a.Detection)
			}
		}
	}
	read := func(name string, count int, commands ...model.TraceEvent) {
		e := model.TraceEvent{Stage: model.StageRead, Event: model.TraceFact, Fact: name, Result: model.TraceRead, Count: count, Commands: len(commands), Asked: asked[name], AskedN: len(asked[name]), Idle: kind == core.KindAccess && len(asked[name]) == 0 && name != "os" && name != "pkg"}
		for _, c := range commands {
			c.Stage, c.Event, c.Fact = model.StageRead, cmp.Or(c.Event, model.TraceCommand), name
			if c.Result == "" {
				c.Result = model.TraceOK
			}
			l.add(model.TraceNormal, took(m, l.n+10, 3, 34), c)
		}
		for _, u := range m.unknown {
			if u.Path != name {
				continue
			}
			e.Result, e.Why, e.Count, e.Missing = model.TraceUnknown, model.CauseOf(u.Reason), 0, []string{u.Path}
			if e.Why == model.WhyOther {
				e.Why = model.WhyPermission
			}
			if e.Msg = model.TraceText(u.Reason, 300); slices.Contains(m.Access.Lost, u.Path) {
				e.Was, e.Since = model.TraceRead, m.Access.ReadUntil.Format(time.DateOnly)
			}
		}
		l.add(model.TraceSteps, 1, e)
	}
	run := func(out int64, argv ...string) model.TraceEvent { return model.TraceEvent{Argv: argv, Out: out} }
	refused := func(argv ...string) model.TraceEvent {
		return model.TraceEvent{Argv: argv, Result: model.TraceFailed, Why: model.WhyPermission, Exit: 1, Err: 52}
	}
	read("os", 0, run(267, "cat", "/etc/os-release"), run(15, "uname", "-r"))
	list := run(int64(40000+1200*len(facts.Pkg)), "head", "-c", "67108865", "--", "/var/lib/dpkg/status")
	switch facts.OS.Family {
	case "rhel":
		list = run(int64(60*len(facts.Pkg)), "rpm", "-qa", "--qf", "%{NAME}\\t%{EPOCH}...")
	case "alpine":
		list = run(int64(700*len(facts.Pkg)), "head", "-c", "67108865", "--", "/lib/apk/db/installed")
	}
	read("pkg", len(facts.Pkg), list)
	lost := func(path string) bool {
		return slices.ContainsFunc(m.unknown, func(u model.UnknownFact) bool { return u.Path == path })
	}
	config := func(path string) model.TraceEvent {
		if lost("kv."+path) || path == "/etc/ssh/sshd_config" && lost("sshd") {
			return refused("head", "-c", "1048577", "--", path)
		}
		return run(took(m, 7, 900, 4000), "head", "-c", "1048577", "--", path)
	}
	read("sshd", len(facts.SSHD), refused("sshd", "-T"), config("/etc/ssh/sshd_config"))
	for _, path := range slices.Sorted(maps.Keys(facts.KV)) {
		read("kv."+path, len(facts.KV[path]), config(path))
	}
	for _, u := range m.unknown {
		if path, ok := strings.CutPrefix(u.Path, "kv."); ok {
			read(u.Path, 0, config(path))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(facts.Unit)) {
		read("unit."+name, 0, run(74, "systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", "--", name))
	}
	read("listeners", len(facts.Listeners), run(int64(120*len(facts.Listeners)), "ss", "-H", "-lntu"))
	if facts.Nginx != nil {
		read("nginx", len(facts.Nginx.Directives), run(took(m, 8, 2000, 9000), "nginx", "-T"))
	}
	if kind == core.KindAccess {
		return l
	}
	w.evaluate(l, facts)
	return l
}

// evaluate lets the scanner decide, and writes down what it says.
func (w *World) evaluate(l *writer, facts *model.Facts) {
	set := sampleSet()
	log := model.NewTracer(model.TraceEverything, func(level model.TraceLevel, _ time.Time, e model.TraceEvent) { l.add(level, 0, e) })
	done := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceChecks, Result: model.TraceOK}
	for _, det := range set.Detections {
		if _, err := eval.Evaluate(det, facts, eval.Options{Feeds: set.Rows, Trace: log}); err != nil {
			done.Failed++
			continue
		}
		done.Count++
	}
	l.add(model.TraceSteps, 1, done)
	host := set.Rows.Host(facts)
	host.Trace(log)
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceRows, Result: model.TraceOK, Packages: len(facts.Pkg), Compared: host.Comparisons()}
	if !set.Rows.Covers(facts.OS) {
		e.Result, e.Why = model.TraceUnknown, model.WhyNoData
	}
	for _, x := range l.extra {
		if x.Event == model.TracePackage && x.Result == string(model.ApplicabilityAffected) {
			e.Affected++
		}
	}
	l.add(model.TraceSteps, 7, e)
}

func (w *World) webLines(l *writer, m *machine) {
	host := strings.TrimPrefix(strings.TrimPrefix(m.address, "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	l.add(model.TraceSteps, 21, model.TraceEvent{Stage: model.StageConnect, Event: model.TraceDial, Result: model.TraceOK, Addr: host + ":443"})
	l.add(model.TraceNormal, 44, model.TraceEvent{Stage: model.StageAsk, Event: model.TraceRequest, Result: model.TraceOK, Method: "GET", Addr: host, Path: "/", Status: 200, TLS: "TLS 1.3", Count: 3, Headers: []string{"Content-Type", "Date", "Server"}})
	checks := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceChecks, Result: model.TraceOK}
	for _, det := range sampleSet().Detections {
		if len(det.Probes) == 0 {
			checks.NoProbe++
			continue
		}
		checks.Count++
		i := slices.IndexFunc(w.findings, func(f *finding) bool { return f.machine == m && f.DetectionID == det.ID && f.result != nil })
		e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceProbe, Detection: det.ID, ID: det.Probes[0].ID, Headers: []string{"Server"}, Result: model.TraceFalse}
		said := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceVerdict, Detection: det.ID, Result: string(model.VerdictNotAffected)}
		if i >= 0 {
			have := model.TraceText(w.findings[i].result.InstalledVersion, 100)
			e.Result, e.Have, said.Result, said.Have = model.TraceTrue, have, string(model.VerdictPotential), have
		}
		l.add(model.TraceNormal, 0, e)
		l.add(model.TraceNormal, 0, said)
	}
	l.add(model.TraceSteps, 1, checks)
}

func fingerprintOf(m *machine) string {
	d := digest("host key of " + m.ID)
	return "SHA256:" + strings.ToUpper(ID("fp", string(d[:]))) + "rNq1vXy8Zk0aW3e9Lb"
}

// drafted is what one machine has said, shared by all nights on which nothing was
// different.
type drafted struct {
	lines  *writer
	facts  []byte
	digest string
}

// draft writes the log of a machine once for each way in which it can end.
func (w *World) draft(m *machine, kind core.ScanKind, failed core.ErrorKind) *drafted {
	key := m.ID + string(kind) + string(failed) + strconv.FormatBool(len(m.unknown) > 0) + strconv.FormatInt(m.LastGoodScanAt.Unix(), 36)
	if d := w.said[key]; d != nil {
		return d
	}
	d := &drafted{}
	var facts *model.Facts
	if m.Kind == core.AccessSSH && failed == "" {
		facts = w.factsOf(m)
		if data, err := runlog.FactsDocument(facts); err == nil && kind == core.KindScan {
			d.facts, d.digest = data, fmt.Sprintf("%x", digest(string(data)))
		}
	}
	d.lines = w.linesOf(m, kind, failed, facts)
	if w.opts.Hostile && strings.HasSuffix(m.Name, Hostile) {
		hostileLines(d.lines)
	}
	w.said[key] = d
	return d
}

// record is the log of one machine of a scan that has ended.
func (w *World) recordOf(x *scan, t *core.ScanTarget, m *machine) *runRecord {
	failed := core.ErrorKind("")
	result := core.LogResult("")
	switch t.State {
	case core.TargetFailed:
		failed, result = cmp.Or(t.ErrorKind, core.ErrorOther), core.LogFailed
	case core.TargetCompleted:
	default:
		return nil // it was never reached
	}
	d := w.draft(m, x.Kind, failed)
	about := core.RunLog{ID: ID("log", x.ID+"/"+strconv.Itoa(t.Position)), Kind: core.LogKindOf(x.Kind, m.Kind), ScanID: x.ID, Position: t.Position, Machine: m.Ref(), Name: t.Machine.Name, Owner: m.Owner, System: m.OS, Level: cmp.Or(x.LogLevel, core.LogNormal),
		Result: result, Cause: string(failed), Engine: scanner.Version(), ContentVersion: x.ContentVersion, StartedAt: t.StartedAt}
	r := &runRecord{RunLogRecord: core.RunLogRecord{RunLog: about, Steps: slices.Clone(d.lines.steps), More: d.lines.more}, digest: d.digest}
	if about.Level == core.LogEverything {
		r.Extra = d.lines.extra
	}
	if about.Level == core.LogSteps {
		r.More = nil
	}
	r.TookMS, r.FactsJSON = d.lines.t+22, d.facts
	r.Steps = append(r.Steps, model.TraceEvent{N: d.lines.n + 1, T: d.lines.t, MS: 22, Stage: model.StageStore, Event: model.TraceStored, Result: model.TraceOK, Opened: t.Opened, Closed: t.Closed})
	runlog.Summarise(&r.RunLogRecord)
	w.dates(&r.RunLog)
	r.Facts = d.digest != ""
	return r
}

// dates says how long a log is kept.
func (w *World) dates(r *core.RunLog) {
	r.StepsUntil, r.DetailUntil = r.StartedAt.AddDate(0, 0, 400), r.StartedAt.AddDate(0, 0, 30)
	r.Detail = r.Level != core.LogSteps && w.now().Before(r.DetailUntil)
	if !r.Detail {
		r.DetailUntil = time.Time{}
	}
}

// logNights is how many nights back the sample has logs for. The large estate would
// have ten thousand of them, and the pages show the last week.
const logNights = 8

// syncLogs writes the logs of the scans that have ended since the last look.
func (w *World) syncLogs() []*runRecord {
	if w.logs == nil {
		w.logs, w.said = map[string]*runRecord{}, map[string]*drafted{}
		w.addOtherLogs()
	}
	changed := false
	for _, x := range w.scans {
		if x.CreatedAt.Before(Now.AddDate(0, 0, -logNights)) {
			continue
		}
		for i := range x.targets {
			t := &x.targets[i]
			key := x.ID + "/" + strconv.Itoa(t.Position)
			if w.logs[key] != nil || !t.State.Ended() {
				continue
			}
			if m := w.machineAt[t.Machine.ID]; m != nil {
				if r := w.recordOf(x, t, m); r != nil {
					w.logs[key], changed = r, true
				}
			}
		}
	}
	if changed || w.logList == nil {
		w.logList = slices.SortedFunc(maps.Values(w.logs), func(a, b *runRecord) int {
			return cmp.Or(b.StartedAt.Compare(a.StartedAt), strings.Compare(b.ID, a.ID))
		})
	}
	return w.logList
}

// addOtherLogs are those of the searches and of the updates of the content.
func (w *World) addOtherLogs() {
	put := func(r *runRecord) {
		r.ID, r.Level, r.Engine = ID("log", string(r.Kind)+r.ObjectID+r.StartedAt.String()), core.LogNormal, scanner.Version()
		r.TookMS = max(r.TookMS, 40)
		what := r.What
		runlog.Summarise(&r.RunLogRecord)
		if r.Problems == 0 || what != "" {
			r.What = cmp.Or(what, r.What)
		}
		w.dates(&r.RunLog)
		r.StepsUntil = r.StartedAt.AddDate(0, 0, 30)
		w.logs[r.ID] = r
	}
	for _, d := range w.discoveries {
		l := &writer{}
		for _, h := range w.hosts[d.ID][:min(len(w.hosts[d.ID]), 200)] {
			l.add(model.TraceSteps, 2, model.TraceEvent{Stage: model.StageConnect, Event: model.TraceHost, Result: model.TraceOK, Addr: h.Address, Reads: []string{"22"}, State: "found"})
		}
		r := &runRecord{RunLogRecord: core.RunLogRecord{RunLog: core.RunLog{Kind: core.LogDiscovery, Name: d.Network, ObjectID: d.ID, StartedAt: d.StartedAt, TookMS: d.FinishedAt.Sub(d.StartedAt).Milliseconds()}, Steps: l.steps}}
		if d.State == core.DiscoveryCancelled {
			r.Result = core.LogCancelled
		}
		put(r)
	}
	look := func(when time.Time, version int64, what string, problem model.TraceEvent, changed ...string) {
		l := &writer{}
		for _, id := range changed {
			l.add(model.TraceNormal, 0, model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceOK, Detection: id, Path: model.EntryPath(id)})
		}
		r := &runRecord{RunLogRecord: core.RunLogRecord{RunLog: core.RunLog{Kind: core.LogContent, Name: "content", ObjectID: strconv.FormatInt(version, 10), ContentVersion: version, StartedAt: when, TookMS: 1240, What: what}}}
		if problem.Event != "" {
			l.add(model.TraceSteps, 900, problem)
		} else {
			l.add(model.TraceSteps, 300, model.TraceEvent{Stage: model.StageStore, Event: model.TraceContent, Result: model.TraceOK, Count: len(load().ids), Changed: len(changed)})
		}
		if r.Steps, r.More = l.steps, l.more; version == 0 {
			r.Result, r.Cause = core.LogFailed, string(core.ErrorUnreachable)
		}
		put(r)
	}
	none := model.TraceEvent{}
	look(at(2026, 12, 25, 7, 5), 42, "Nothing new. Version 42 stays in use", none)
	look(at(2026, 12, 25, 6, 5), 42, "Nothing new. Version 42 stays in use", none)
	look(at(2026, 12, 25, 2, 5), 0, "No content came from the source. The one in use stays", model.TraceEvent{Stage: model.StageRead, Event: model.TraceContent, Result: model.TraceFailed, Why: model.WhyTimeout, Msg: "The source did not answer in time."})
	look(at(2026, 12, 24, 14, 5), 42, "Version 42 is in use, with 7 detections", none, "CVE-2024-6387", "CVE-2025-26465")
}

// watchOne lets one machine write everything down, because somebody looks into what it
// cannot read any more.
func (w *World) watchOne() {
	for _, m := range w.machines {
		if m.Name == "print-gw-01" {
			w.watched = append(w.watched, core.LogWatch{Machine: m.Ref(), Until: at(2026, 12, 25, 18, 0), By: w.person("m.okafor")})
		}
	}
}

// liveOf is the log of a machine that is being checked now, nil for any other.
func (w *World) liveOf(scanID string, position, after int) *core.LiveLog {
	x, err := w.scan(scanID)
	if err != nil || position >= len(x.targets) || x.targets[position].State != core.TargetRunning {
		return nil
	}
	t := &x.targets[position]
	m := w.machineAt[t.Machine.ID]
	if m == nil {
		return nil
	}
	w.syncLogs()
	failed := core.ErrorKind("")
	if core.TroubleOf(m.Machine) != core.TroubleNone && m.LastError != "" {
		failed = cmp.Or(m.Access.ErrorKind, core.ErrorHostKey)
	}
	d := w.draft(m, x.Kind, failed)
	whole := slices.SortedFunc(slices.Values(slices.Concat(d.lines.steps, d.lines.more)), func(a, b model.TraceEvent) int { return a.N - b.N })
	since := time.Since(x.started) - time.Duration(position/atOnce)*w.opts.Pace
	shown := min(1+int(int64(len(whole))*int64(since)/int64(w.opts.Pace)), len(whole))
	out := &core.LiveLog{Run: core.RunLog{ID: ID("log", x.ID+"/"+strconv.Itoa(position)), Kind: core.LogKindOf(x.Kind, m.Kind), ScanID: x.ID, Position: position, Machine: m.Ref(), Name: m.Name, Owner: m.Owner, System: m.OS, Level: core.LogNormal, Engine: scanner.Version(), ContentVersion: x.ContentVersion, StartedAt: t.StartedAt, TookMS: since.Milliseconds(), Running: true}}
	for _, e := range whole[:shown] {
		out.Run.Problems += btoi(e.Problem())
		if out.Last = e.N; e.N > after {
			out.Lines = append(out.Lines, e)
		}
	}
	out.Run.Lines, out.Run.Stages = shown, runlog.StagesOf(out.Run.Kind, whole[:shown], true)
	return out
}

// hostileLines puts a hostile text where a machine can have one in its log. What the
// scanner stores has no control characters, so neither has this.
func hostileLines(l *writer) {
	bad := model.TraceText(Hostile, 200)
	for _, list := range [][]model.TraceEvent{l.steps, l.more, l.extra} {
		for i := range list {
			e := &list[i]
			switch e.Event {
			case model.TraceLogin:
				e.Server += bad
			case model.TraceCommand:
				e.Argv = append(slices.Clone(e.Argv), bad)
			case model.TraceFact:
				if e.Msg != "" {
					e.Msg += bad
				}
			case model.TraceRow, model.TracePackage:
				e.Package, e.Have = e.Package+bad, e.Have+bad
			}
		}
	}
}

// logEngine is the engine as the log service needs it.
type logEngine struct {
	quiet
	services
}

func (e logEngine) Log(ctx context.Context, scanID string, position, after int) (*core.LiveLog, error) {
	w, done := e.open(ctx)
	defer done()
	return w.liveOf(scanID, position, after), nil
}

// consoleLines are the messages of the console in the sample.
var consoleLines = sync.OnceValue(func() *logs.Ring {
	r := logs.NewRing(at(2026, 12, 24, 14, 0))
	say := func(when time.Time, level slog.Level, text string, values ...any) {
		rec := slog.NewRecord(when, level, text, 0)
		rec.Add(values...)
		_ = r.Handler(slog.DiscardHandler).Handle(context.Background(), rec)
	}
	say(at(2026, 12, 24, 14, 0), slog.LevelInfo, "the console is ready", "address", "https://console.example")
	say(at(2026, 12, 24, 14, 5), slog.LevelInfo, "new content is in use", "version", "42", "detections", "7", "skipped", "0")
	say(at(2026, 12, 25, 2, 5), slog.LevelWarn, "the content could not be updated", "error", "The source did not answer in time.")
	say(at(2026, 12, 25, 5, 12), slog.LevelInfo, "a scan has ended", "machines", "41", "failed", "6")
	say(at(2026, 12, 25, 7, 31), slog.LevelWarn, "a message could not be delivered", "destination", "Operations", "error", "the server answered with status 503")
	return r
})
