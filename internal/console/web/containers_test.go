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

type holdingOverview struct{ core.Dashboard }

func (d holdingOverview) Overview(ctx context.Context, p core.Principal) (core.Overview, error) {
	o, err := d.Dashboard.Overview(ctx, p)
	o.Machines.WithContainers, o.Machines.ContainersNotKnown = 3, 1
	return o, err
}

// TestPagesSayContainers: nobody takes a machine with containers for one that was
// checked in full. The page of the machine, the one of the scan, the list with its
// filter and the overview say it.
func TestPagesSayContainers(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	services := v.s.opts.Services
	host := regexp.MustCompile(`href="(/machines/[a-z2-7]{26})"`).FindStringSubmatch(v.get("/machines").Body)
	v.get(host[1]).hasNot(t, "ontainer")
	v.get("/").hasNot(t, "ontainer")

	var asked core.ContainerFilter
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: docker, asked: &asked}
	v.checkPage(v.get(host[1]).has(t, 200, saysOne))
	v.checkPage(v.get("/machines?containers=running").has(t, 200, "Containers: Some run", "12 containers not checked"))
	if asked != core.ContainersRun {
		t.Errorf("the list asked for %q", asked)
	}
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: noOne, asked: &asked}
	v.checkPage(v.get(host[1]).has(t, 200, saysNo))
	v.checkPage(v.get("/machines?containers=unknown").has(t, 200, "Containers: Not known", "ontainers not known"))
	// The list and the overview count it on after a failed scan, so its page says it too.
	v.s.opts.Services.Machines = holding{Machines: services.Machines, containers: docker, asked: &asked, failed: true}
	v.checkPage(v.get(host[1]).has(t, 200, "Not checked since", "That scan said about containers: "+saysOne))
	if r := v.get("/machines?containers=many"); r.Status == 200 {
		t.Error("a filter that does not exist is ignored")
	}

	v.s.opts.Services.Dashboard = holdingOverview{services.Dashboard}
	page := v.get("/").has(t, 200, "Containers run on 3 machines. Their last good scans did not look into them. On 1 machine it is not known whether containers run.")
	v.checkPage(page)
	for _, link := range []string{`href="/machines?containers=running"`, `href="/machines?containers=unknown"`} {
		if !strings.Contains(page.Body, link) {
			t.Errorf("the overview has no %s", link)
		}
	}

	scan, single := "", ""
	for _, m := range regexp.MustCompile(`href="(/scans/[a-z2-7]{26})[?"]`).FindAllStringSubmatch(v.get("/scans").Body, -1) {
		if body := v.get(m[1]).Body; strings.Contains(body, `id="checked"`) {
			scan = cmp.Or(scan, m[1])
		} else if strings.Contains(body, "Completed, the machine was checked.") {
			single = cmp.Or(single, m[1])
		}
	}
	if scan == "" || single == "" {
		t.Fatalf("the sample has no scan of many machines (%s) or of one (%s)", scan, single)
	}
	v.get(scan).hasNot(t, "Containers run")
	v.s.opts.Services.Scans = holdingScans{services.Scans, []*model.Containers{noOne, docker}}
	page = v.get(scan).has(t, 200, "Containers run, or may run, on 2 machines.", saysOne, saysNo)
	v.checkPage(page)
	if strings.Index(page.Body, "12 containers run here") > strings.Index(page.Body, "It is not known whether containers") {
		t.Error("the machine with the most containers does not stand first")
	}
	v.s.opts.Services.Scans = holdingScans{services.Scans, []*model.Containers{docker}}
	page = v.get(single).has(t, 200, "Completed, the machine was checked.", saysOne)
	page.hasNot(t, "What was noticed")
	v.checkPage(page)
	many := make([]*model.Containers, 500)
	for i := range many {
		many[i] = docker
	}
	v.s.opts.Services.Scans = holdingScans{services.Scans, many}
	if n := strings.Count(v.get(scan).Body, "12 containers run here"); n == 0 || n > holdersOnPage {
		t.Errorf("%d rows", n)
	}
}
