package web

import (
	"cmp"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
	"provaset/internal/model"
)

var (
	docker  = &model.Containers{Count: 12, Engines: []model.ContainerEngine{{Name: model.EngineDocker, Count: 11}, {Name: model.EngineLXC, Count: 1}}}
	noOne   = &model.Containers{Unknown: "this account cannot see every process: process 1 is not visible" + demo.Hostile}
	saysOne = "12 containers run here (11 Docker, 1 LXC). This scan did not look into them."
	saysNo  = "It is not known whether containers run here: this account cannot see every process"
)

// holding are machines on which a scan has noticed containers, or could not look.
type holding struct {
	core.Machines
	containers *model.Containers
	asked      *core.ContainerFilter
	failed     bool // the last scan
}

func (m holding) Get(ctx context.Context, p core.Principal, id string) (core.Machine, error) {
	x, err := m.Machines.Get(ctx, p, id)
	if x.Containers = m.containers; m.failed {
		x.LastScanAt, x.LastError = x.LastGoodScanAt.Add(time.Hour), "ssh: connection refused"
	}
	return x, err
}

func (m holding) List(ctx context.Context, p core.Principal, f core.MachineFilter, sort core.MachineSort, order core.Order, page core.Page) (core.List[core.Machine], error) {
	*m.asked, f.Containers = f.Containers, ""
	list, err := m.Machines.List(ctx, p, f, sort, order, page)
	for i := range list.Items {
		list.Items[i].Containers = m.containers
	}
	return list, err
}

func (m holding) Count(ctx context.Context, p core.Principal, f core.MachineFilter, by core.MachineGrouping) ([]core.MachineCount, error) {
	f.Containers = ""
	return m.Machines.Count(ctx, p, f, by)
}

type holdingScans struct {
	core.Scans
	containers []*model.Containers // of the machines, in order
}

func (s holdingScans) Targets(ctx context.Context, p core.Principal, id string, states []core.TargetState, page core.Page) (core.List[core.ScanTarget], error) {
	list, err := s.Scans.Targets(ctx, p, id, states, page)
	n := 0
	for i := range list.Items {
		if x := &list.Items[i]; x.State == core.TargetCompleted && n < len(s.containers) {
			x.Containers = s.containers[n]
			n++
		}
	}
	return list, err
}

func (m holding) Health(ctx context.Context, p core.Principal) (core.MachineHealth, error) {
	h, err := m.Machines.Health(ctx, p)
	h.WithContainers, h.ContainersNotKnown = 3, 1
	return h, err
}

// TestPagesSayContainers: nobody takes a machine with containers for one that was
// checked in full. The page of the machine, its findings, the answer about one flaw, the
// scan, the list with its filter and the start page say it.
func TestPagesSayContainers(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	host := machineHref(machineOf("web-03"))
	v.get(host).hasNot(t, "ontainers run", "container runs")
	v.get("/?view=security").hasNot(t, "Containers run")
	v.get("/cve/CVE-2024-6387").hasNot(t, "Containers run")

	var asked core.ContainerFilter
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: docker, asked: &asked}
	for _, page := range []string{host, host + "/findings", host + "/why?cve=CVE-2024-3094"} {
		v.checkPage(v.get(page).has(t, 200, saysOne))
	}
	v.get(host+"/findings").has(t, 200, "Containers12 containersNo scan of this machine looks into them")
	v.checkPage(v.get("/machines?containers=running").has(t, 200, "Containers: Some run", "12 containers not checked"))
	if asked != core.ContainersRun {
		t.Errorf("the list asked for %q", asked)
	}
	v.checkPage(v.get("/cve/CVE-2024-6387").has(t, 200, "Containers run, or may run, on 4 machines. No scan of a machine looks into them, so these numbers say nothing about the software in them."))
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: noOne, asked: &asked}
	v.checkPage(v.get(host).has(t, 200, saysNo))
	v.checkPage(v.get("/machines?containers=unknown").has(t, 200, "Containers: Not known", "ontainers not known"))
	// The list and the start page count it on after a failed scan, so its page says it too.
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: docker, asked: &asked, failed: true}
	v.checkPage(v.get(host).has(t, 200, "Not checked since", "That scan said about containers: "+saysOne))
	if r := v.get("/machines?containers=many"); r.Status == 200 {
		t.Error("a filter that does not exist is ignored")
	}
	page := v.get("/?view=security").has(t, 200, "Containers run on 3 machines. The last good scans did not look into them.", "On 1 machine it is not known whether containers run.")
	v.checkPage(page)
	for _, link := range []string{`href="/machines?containers=running"`, `href="/machines?containers=unknown"`} {
		if !strings.Contains(page.Body, link) {
			t.Errorf("the start page has no %s", link)
		}
	}
	v.s.opts.Services.Machines = services.Machines

	scan, single := "", ""
	for _, m := range regexp.MustCompile(`href="(/scans/[a-z2-7]{26})[?"]`).FindAllStringSubmatch(v.get("/scans").Body, -1) {
		if body := v.get(m[1]).Body; strings.Contains(body, "One mark is one machine") || strings.Contains(body, "The slowest five") {
			scan = cmp.Or(scan, m[1])
		} else if strings.Contains(body, "<h2>Checked") {
			single = cmp.Or(single, m[1])
		}
	}
	if scan == "" || single == "" {
		t.Fatalf("the sample has no scan of many machines (%s) or of one (%s)", scan, single)
	}
	v.get(scan).hasNot(t, "What was noticed")
	v.s.opts.Services.Scans = holdingScans{services.Scans, []*model.Containers{noOne, docker}}
	page = v.get(scan).has(t, 200, "Containers on 2 machines, not checked", saysOne, saysNo, "nobody knows whether any do")
	v.checkPage(page)
	if strings.Index(page.Body, "12 containers run here") > strings.Index(page.Body, "It is not known whether containers") {
		t.Error("the machine with the most containers does not stand first")
	}
	v.s.opts.Services.Scans = holdingScans{services.Scans, []*model.Containers{docker}}
	page = v.get(single).has(t, 200, "Checked", saysOne)
	page.hasNot(t, "What was noticed")
	v.checkPage(page)
	many := make([]*model.Containers, 500)
	for i := range many {
		many[i] = docker
	}
	v.s.opts.Services.Scans = holdingScans{services.Scans, many}
	page = v.get(scan)
	if n := strings.Count(page.Body, "12 containers run here"); n == 0 || n > holdersOnPage {
		t.Errorf("%d rows", n)
	}
	if !strings.Contains(page.Body, "Nothing open, checked in part") || strings.Contains(page.Body, `class="t o"`) {
		t.Error("a machine with containers has the mark of one where nothing is open")
	}
}

// TestGaps opens every page about machines, scans and content in the sample that has
// everything which keeps a console from saying that all is well, in three sizes.
func TestGaps(t *testing.T) {
	for _, size := range []demo.Size{demo.Small, demo.Usual, demo.Large} {
		v := visit(t, demo.Options{Size: size, Gaps: true}, "m.okafor")
		const wrong = "The clock of this server is wrong, or it was."
		for _, page := range []string{"/", "/?view=management", "/?view=audit", "/machines", "/machines?containers=running", "/machines?containers=unknown", "/machines?restart=true", "/scans", "/access", "/findings", "/tasks", "/activity", "/reports", "/settings/content", "/settings/about", "/for-me"} {
			v.checkPage(v.get(page).has(t, 200, wrong, "A scan whose time is still to come does not count"))
		}
		v.get("/settings/content").has(t, 200, "Files with a problem", "rows/debian-11.jsonl.gz", "Cannot be used, and there is no older copy", "The console tries again with every fetch.")
		v.get("/settings/about").has(t, 200, "Is wrong, or it was", "2 files have a problem")
		start := v.get("/?view=security").has(t, 200, "Containers run on 1 machine")
		if size != demo.Small {
			start.has(t, 200, "On 1 machine it is not known whether containers run", "a program runs since before its update or removal", "1 machine on a release without security fixes, 2 machines that the version data covers only in part")
		}
		for name, text := range map[string]string{"containers=running": "12 containers run here (11 Docker, 1 LXC). This scan did not look into them.", "containers=unknown": "It is not known whether containers run here: the account cannot see the processes of others (hidepid=2).", "restart=true": "sshd",
			"trouble=outdated": "Nobody knows how old the last scan is. The time of the last scan is still to come. The clock of this server was wrong", "unsupported=true": "There have been no security fixes for everybody for debian 11 since 2026-08-31."} {
			m := regexp.MustCompile(`href="(/machines/[a-z2-7]{26})[?"]`).FindStringSubmatch(v.get("/machines?" + name).Body)
			if m == nil {
				if size != demo.Small { // it has no machine for each
					t.Errorf("%s: no machine with %s", size, name)
				}
				continue
			}
			for _, part := range []string{"", "/findings", "/access", "/scans", "/edit"} {
				page := v.get(m[1]+part).has(t, 200, text)
				page.hasNot(t, "Not checked since 19 January 2027")
				v.checkPage(page)
			}
		}
		// Nobody is told that nothing is open.
		if body := v.get("/?view=management"); strings.Contains(body.Body, "with current data") {
			t.Errorf("%s: all is well", size)
		}
	}
}
