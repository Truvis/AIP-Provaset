package demo

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// ---------- discovery ----------

type discoveries struct {
	core.UnimplementedDiscoveries
	services
}

func (w *World) addDiscoveries() {
	hale, okafor := w.person("j.hale"), w.person("m.okafor")
	run := func(network string, ports []int, by core.Actor, started time.Time, total, reached, found int, state core.DiscoveryState) string {
		d := core.Discovery{ID: ID("discovery", network+started.Format(time.DateOnly)), Network: network, Ports: ports, State: state, RequestedBy: by, Total: total, Done: reached, Found: found, CreatedAt: started, StartedAt: started, FinishedAt: started.Add(26 * time.Second)}
		w.discoveries = append(w.discoveries, d)
		return d.ID
	}
	id := run("10.20.1.0/24", []int{22, 2222}, hale, at(2026, 12, 25, 7, 31), 254, 254, 7, core.DiscoveryCompleted)
	seen := at(2026, 12, 25, 7, 31)
	for _, name := range []string{"web-01", "web-02", "web-03", "web-04"} {
		m := w.byName(name)
		r := m.Ref()
		w.hosts[id] = append(w.hosts[id], core.DiscoveredHost{DiscoveryID: id, Address: m.address, Name: name + ".example.internal", OpenPorts: []int{22}, Machine: &r, SeenAt: seen})
	}
	w.hosts[id] = append(w.hosts[id], core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.40", Name: "web-canary-01.example.internal", OpenPorts: []int{22}, SeenAt: seen},
		core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.77", OpenPorts: []int{22}, SeenAt: seen}, core.DiscoveredHost{DiscoveryID: id, Address: "10.20.1.130", Name: "jenkins-old.example.internal", OpenPorts: []int{2222}, SeenAt: seen})
	run("10.20.2.0/24", []int{22, 2222}, hale, at(2026, 12, 11, 9, 14), 254, 254, 2, core.DiscoveryCompleted)
	run("192.168.8.0/24", []int{22}, okafor, at(2026, 12, 2, 15, 40), 254, 254, 9, core.DiscoveryCompleted)
	run("10.20.0.0/20", []int{22, 80, 443}, okafor, at(2026, 12, 2, 15, 31), 4094, 1204, 31, core.DiscoveryCancelled)
}

func (s discoveries) Networks(ctx context.Context, p core.Principal) ([]string, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	if w.opts.Size == Small || w.opts.Size == Empty { // the configuration names none
		return []string{}, nil
	}
	return []string{"10.20.0.0/16", "10.50.3.0/24", "192.168.8.0/24"}, nil
}

func (s discoveries) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Discovery], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Discovery]{}, err
	}
	w.goOnSearching()
	return page("discoveries", w.discoveries, pg)
}

// goOnSearching moves a running search on, a quarter for each look at it.
func (w *World) goOnSearching() {
	for i := range w.discoveries {
		d := &w.discoveries[i]
		if d.State != core.DiscoveryRunning {
			continue
		}
		if d.Done = min(d.Total, d.Done+max(1, d.Total/4)); d.Done == d.Total {
			d.State, d.FinishedAt, d.Found = core.DiscoveryCompleted, d.StartedAt.Add(26*time.Second), 1
			w.hosts[d.ID] = []core.DiscoveredHost{{DiscoveryID: d.ID, Address: strings.TrimSuffix(d.Network[:strings.LastIndex(d.Network, ".")+1], " ") + "40", OpenPorts: d.Ports[:1], SeenAt: w.now()}}
		}
	}
}

func (s discoveries) Get(ctx context.Context, p core.Principal, id string) (core.Discovery, error) {
	w, done := s.open(ctx)
	defer done()
	w.goOnSearching()
	i, err := find(w.discoveries, "search", func(d core.Discovery) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return core.Discovery{}, err
	}
	return w.discoveries[i], nil
}

func (s discoveries) Hosts(ctx context.Context, p core.Principal, id string, pg core.Page) (core.List[core.DiscoveredHost], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.DiscoveredHost]{}, err
	}
	return page("hosts", w.hosts[id], pg)
}

func (s discoveries) Start(ctx context.Context, p core.Principal, in core.NewDiscovery) (core.Discovery, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Discovery{}, err
	}
	network, err := netip.ParsePrefix(strings.TrimSpace(in.Network))
	allowed := err == nil && slices.ContainsFunc([]string{"10.20.0.0/16", "10.50.3.0/24", "192.168.8.0/24"}, func(n string) bool {
		x := netip.MustParsePrefix(n)
		return x.Contains(network.Addr()) && network.Bits() >= x.Bits()
	})
	switch {
	case !allowed:
		return core.Discovery{}, core.Invalidf("network", "Name a network, or a part of one, that the configuration allows, for example 10.20.1.0/24.")
	case 1<<(32-network.Bits()) > core.MaxDiscoveryAddresses:
		return core.Discovery{}, core.Invalidf("network", "One search covers at most a /20. Name a part of this network.")
	}
	d := core.Discovery{ID: core.NewID(), Network: network.Masked().String(), Ports: in.Ports, State: core.DiscoveryRunning, RequestedBy: p.Actor(), Total: max(1, 1<<(32-network.Bits())-2), CreatedAt: w.now(), StartedAt: w.now()}
	if len(d.Ports) == 0 {
		d.Ports = []int{22, 2222}
	}
	w.discoveries = append([]core.Discovery{d}, w.discoveries...)
	w.record(p, "discovery.start", "discovery", d.ID, d.Network, nil)
	return d, nil
}

func (s discoveries) Cancel(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.discoveries, "search", func(d core.Discovery) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	if w.discoveries[i].State.Ended() {
		return core.Conflictf("This search has ended already.")
	}
	w.discoveries[i].State, w.discoveries[i].FinishedAt = core.DiscoveryCancelled, w.now()
	return nil
}

// ---------- destinations ----------

type destinations struct {
	core.UnimplementedDestinations
	services
}

func (s destinations) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Destination], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Destination]{}, err
	}
	return page("destinations", w.destinations, pg)
}

func (s destinations) Get(ctx context.Context, p core.Principal, id string) (core.Destination, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.Destination{}, err
	}
	return w.destinations[i], nil
}

func (s destinations) Save(ctx context.Context, p core.Principal, in core.DestinationInput) (core.Destination, error) {
	w, done := s.open(ctx)
	defer done()
	defer clear(in.Secret)
	d := in.Destination
	if err := p.Require(core.RoleAdmin); err != nil {
		return d, err
	}
	var problems core.Problems
	if d.Kind == core.DestinationWebhook {
		if _, ok := core.SafeLink(d.Address); !ok {
			problems.Addf("address", "A webhook has an address that starts with https://.")
		}
	} else if len(d.Recipients) == 0 {
		problems.Addf("recipients", "Name at least one address.")
	}
	if err := problems.Err(); err != nil {
		return d, err
	}
	d.HasSecret = d.HasSecret || len(in.Secret) > 0
	d.CreatedBy, d.CreatedAt = p.Actor(), w.now()
	w.record(p, "destination.save", "destination", d.ID, d.Name, nil)
	return put(w, &w.destinations, "destination", d, func(x *core.Destination) *string { return &x.ID }, func(x core.Destination) string { return x.Name })
}

func (s destinations) Delete(ctx context.Context, p core.Principal, id string) error {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	return drop(&w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
}

func (s destinations) Test(ctx context.Context, p core.Principal, id string) (core.Delivery, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.destinations, "destination", func(d core.Destination) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.Delivery{}, err
	}
	d := core.Delivery{ID: core.NewID(), DestinationID: id, DestinationName: w.destinations[i].Name, Notice: core.Notice{Kind: core.NoticeDestinationTest, At: w.now(), Subject: "Test message", Lines: []string{}}, State: core.DeliveryDelivered, Attempts: 1, CreatedAt: w.now(), DeliveredAt: w.now()}
	w.deliveries = append([]core.Delivery{d}, w.deliveries...)
	return d, nil
}

func (s destinations) Deliveries(ctx context.Context, p core.Principal, destinationID string, pg core.Page) (core.List[core.Delivery], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Delivery]{}, err
	}
	var out []core.Delivery
	for _, d := range w.deliveries {
		if destinationID == "" || d.DestinationID == destinationID {
			out = append(out, d)
		}
	}
	return page("deliveries", out, pg)
}

// ---------- review ----------

type reviews struct {
	core.UnimplementedReviews
	services
}

func reviewItem(d *model.Detection) core.ReviewItem {
	x := core.ReviewItem{DetectionID: d.ID, Title: d.Title, SHA256: digestOf(d), Issues: []model.Issue{}, TestsPassed: len(d.Tests), TestsTotal: len(d.Tests)}
	if d.Exposure != nil && d.Exposure.Origin == "model" {
		x.ModelConditions++
	}
	for _, m := range d.Mitigations {
		x.ModelConditions += btoi(m.Origin == "model")
	}
	return x
}

// waitingReviews are the detections that no person has approved.
func (w *World) waitingReviews() []core.ReviewItem {
	out := []core.ReviewItem{}
	for _, id := range load().ids {
		d := load().detections[id]
		decided := slices.ContainsFunc(w.reviews, func(r core.Review) bool { return r.DetectionID == id && r.Decision == core.ReviewApproved })
		if (!d.Provenance.Reviewed() || id == "CVE-2024-6387") && !decided {
			out = append(out, reviewItem(d))
		}
	}
	return out
}

func (s reviews) List(ctx context.Context, p core.Principal) ([]core.ReviewItem, error) {
	w, done := s.open(ctx)
	defer done()
	return w.waitingReviews(), p.Require(core.RoleReviewer)
}

func (s reviews) Get(ctx context.Context, p core.Principal, id string) (core.ReviewDetail, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.ReviewDetail{}, err
	}
	d := load().detections[id]
	if d == nil {
		return core.ReviewDetail{}, core.NotFoundf("There is no file for this detection.")
	}
	out := core.ReviewDetail{Item: reviewItem(d), Detection: d, Earlier: []core.Review{}}
	for _, t := range d.Tests {
		out.Tests = append(out.Tests, model.TestResult{Name: t.Name, Passed: true, Want: t.Expect})
	}
	for _, r := range w.reviews {
		if r.DetectionID == id {
			out.Earlier = append(out.Earlier, r)
		}
	}
	return out, nil
}

func (s reviews) Evaluate(ctx context.Context, p core.Principal, detectionID, machineID string) (*model.Finding, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return nil, err
	}
	for _, f := range w.findings {
		if f.DetectionID == detectionID && f.Machine.ID == machineID {
			return f.result, nil
		}
	}
	if _, err := w.machine(machineID); err != nil {
		return nil, err
	}
	return &model.Finding{ID: detectionID, Verdict: model.VerdictNotAffected, Basis: model.BasisVersion, Evidence: []model.FactValue{}, MissingFacts: []string{}, References: []model.Reference{}}, nil
}

func (s reviews) Decide(ctx context.Context, p core.Principal, in core.ReviewInput) (core.Review, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.Review{}, err
	}
	d := load().detections[in.DetectionID]
	var problems core.Problems
	switch {
	case d == nil:
		return core.Review{}, core.NotFoundf("There is no file for this detection.")
	case digestOf(d) != in.SHA256:
		return core.Review{}, core.Conflictf("The file has changed since you opened it. Read it again.")
	case in.Decision == core.ReviewRejected && strings.TrimSpace(in.Comment) == "":
		problems.Addf("comment", "Say what is wrong, so that somebody can repair it.")
	case in.Decision == core.ReviewApproved && slices.ContainsFunc(in.Answers, func(a core.ChecklistAnswer) bool { return !a.Yes }):
		problems.Addf("answers", "Every question has to be answered with yes for an approval.")
	}
	if err := problems.Err(); err != nil {
		return core.Review{}, err
	}
	r := core.Review{ID: core.NewID(), DetectionID: in.DetectionID, SHA256: in.SHA256, Decision: in.Decision, Reviewer: p.Actor(), Answers: in.Answers, Comment: in.Comment, At: w.now()}
	w.reviews = append([]core.Review{r}, w.reviews...)
	w.record(p, core.Action("review."+string(in.Decision)), "detection", in.DetectionID, in.DetectionID, nil)
	return r, nil
}

func (s reviews) History(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Review], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleReviewer); err != nil {
		return core.List[core.Review]{}, err
	}
	return page("reviews", w.reviews, pg)
}
