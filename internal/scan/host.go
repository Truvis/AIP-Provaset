package scan

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"provaset/internal/collect"
	"provaset/internal/device"
	"provaset/internal/document"
	"provaset/internal/eval"
	"provaset/internal/model"
)

// host scans a target that facts can be collected from.
//
// The stages, in this order: what the detections need is read and judged, and the rows with
// it. Then the scan looks at what runs and asks what the conditions of these flaws ask. Then
// come the real tests that persons have read, as it is known now which flaws there are. The
// detections that were made automatically come behind all of that, and their tests last: they
// can only add, and one that is slow or costs the connection takes nothing from what persons
// have released. A flaw that only they find has the answers of the look that was made without
// it, and "not known" for the rest. What applies is answered by the caller, behind all of it
// (answers), from what the look leaves in x.
func (s *scanner) host(ctx context.Context, tr *model.TargetReport, found *answers, log *model.Tracer) (x *seen) {
	t, err := s.open(ctx, tr.Target, log)
	if err != nil {
		tr.Error = err.Error()
		return nil
	}
	defer t.Close()
	ctx = collect.WithMemory(ctx)

	s.step(tr.Target, StepRead)
	var containers *model.Containers
	late := false
	facts, err := s.guard(ctx, t, func() (facts *model.Facts, err error) {
		facts, containers, late, err = s.collect(ctx, t, log)
		return facts, err
	})
	if err != nil {
		tr.Error = err.Error()
		return nil
	}
	if facts.Target != nil {
		tr.ID = facts.Target.ID
	}
	tr.FactsSummary = model.Summarize(facts)
	tr.Unknown = facts.Unknown
	if blind(facts, t.Live()) {
		tr.Error = "nothing on the target could be identified: " + reasons(facts, model.UnknownOS, model.UnknownPkg)
		return nil
	}
	s.step(tr.Target, StepCheck)
	begin := clock(log)
	results := newResults(s.data.On(facts, s.started), facts)
	options := s.evalFor(facts)
	options.Trace = log
	var took map[string]time.Duration
	if s.opts.OnTimes != nil {
		took = make(map[string]time.Duration, len(s.dets))
	}
	for _, det := range s.dets {
		began, from := clock(log), time.Now()
		finding, err := evaluate(ctx, det, facts, options)
		if took != nil {
			took[det.ID] = time.Since(from)
		}
		if err != nil {
			log.Add(model.TraceSteps, began, notRun(det.ID, err))
			tr.DetectionsFailed = append(tr.DetectionsFailed, failed(det, err.Error()))
			found.missing(det, err.Error())
			continue
		}
		tr.DetectionsEvaluated++
		*found = append(*found, Result{DetectionID: det.ID}) // finish knows the answer
		results.answer(det, finding, eval.Decides(det, facts, options))
	}
	results.finish(tr, s.started)
	if late {
		tr.Incomplete = append(slices.Clone(tr.Incomplete), "the time for this machine was nearly over while its programs and settings were read. Its list of packages was read before that and counts. What was not read is not known")
	}
	j := newJudged(s)
	if j.parts(ctx, facts); ctx.Err() != nil {
		*tr = model.TargetReport{Target: tr.Target, Transport: tr.Transport, ID: tr.ID, Error: "comparing what was found: " + ctx.Err().Error()}
		return nil
	}
	results.join(j, tr)
	beside(tr, containers)
	traceResults(log, begin, tr, results)
	if took != nil {
		s.opts.OnTimes(tr.Target, took)
	}
	var earlier []Earlier
	if s.opts.OnResult != nil {
		if s.opts.Earlier != nil {
			earlier = s.opts.Earlier(tr.Target)
		}
		*found = results.follow(*found, earlier, s.skipped)
	}
	if x, err = s.inUse(ctx, t, facts, tr); err != nil {
		*tr = model.TargetReport{Target: tr.Target, Transport: tr.Transport, ID: tr.ID, Error: err.Error()}
		return nil
	}
	if s.opts.OnFacts != nil {
		s.opts.OnFacts(tr.Target, facts)
	}
	tests := trying{scanner: s, left: tryTime}
	if t.Live() {
		// The end of the time of the target releases a call that waits for the other side.
		defer context.AfterFunc(ctx, func() { t.Close() })()
		tests.place = s.hostPlace(t, tr, facts)
		tests.run(ctx, tr, false)
	}
	s.add(ctx, t, tr, facts, results, j, found, earlier, log)
	if t.Live() {
		tests.run(ctx, tr, true)
		tests.done(tr, *found)
	}
	return x
}

// beside notes the containers of the target: their software was not checked, or
// nobody knows whether there are any. It changes no finding and no count.
func beside(tr *model.TargetReport, containers *model.Containers) {
	tr.Containers = containers
	if !containers.Open() {
		return
	}
	tr.RowData.NotChecked = append(slices.Clone(tr.RowData.NotChecked), model.NotChecked{Package: model.RunningContainers, Reason: containers.Reason()})
	tr.Incomplete = append(slices.Clone(tr.Incomplete), containers.Gap())
}

// open opens a transport and gives up when ctx ends. collect.Open has its own
// connection time limit but takes no context.
func (s *scanner) open(ctx context.Context, target string, log *model.Tracer) (collect.Transport, error) {
	type result struct {
		t   collect.Transport
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- result{nil, fmt.Errorf("internal error while connecting: %v", r)}
			}
		}()
		opts := s.opts.Open
		opts.Trace = log
		t, err := s.opts.openTransport(target, opts)
		ch <- result{t, err}
	}()
	select {
	case r := <-ch:
		if r.err == nil && r.t == nil {
			return nil, errors.New("no transport for the target")
		}
		return r.t, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.t != nil {
				r.t.Close()
			}
		}()
		return nil, fmt.Errorf("connecting: %w", ctx.Err())
	}
}

// stopGrace is how long a transport call may take to return after the time of
// its target is over. A variable, so that tests can lower it.
var stopGrace = 10 * time.Second

// Before the end of the time of a target nothing new is read for this long: what was read has to
// be compared, and the command that runs then has to end. It is a part of the time at most.
const (
	readSpare = 2 * time.Minute
	readShare = 5
)

// guard runs a collection so that no call into a transport can outlive the
// target's time. When ctx ends the transport is closed, which releases a
// call that waits for the other side. A call that still does not return is
// left behind with its transport, and the target has failed.
func (s *scanner) guard(ctx context.Context, t collect.Transport, collect func() (*model.Facts, error)) (*model.Facts, error) {
	stop := context.AfterFunc(ctx, func() { t.Close() })
	defer stop()
	type result struct {
		facts    *model.Facts
		err      error
		panicked any
	}
	ch := make(chan result, 1)
	go func() {
		r := result{}
		defer func() {
			if r.panicked = recover(); r.panicked != nil {
				s.warnf("stack of an internal error while collecting facts:\n%s", debug.Stack())
			}
			ch <- r
		}()
		r.facts, r.err = collect()
	}()
	var r result
	select {
	case r = <-ch:
	case <-ctx.Done():
		select {
		case r = <-ch:
		case <-time.After(stopGrace):
			return nil, fmt.Errorf("the collection did not end in time, because the target stopped answering or its files take too long to read: %w", ctx.Err())
		}
	}
	if r.panicked != nil {
		panic(r.panicked) // the caller reports it for this target
	}
	return r.facts, r.err
}

// collect gathers what the detections need from one target and nothing else,
// in steps:
//
//  1. os and pkg, which every detection needs;
//  2. the advisories that the package manager of the target keeps, on
//     distributions whose advisories are not part of the content, and the
//     kernel fact, when a kernel is installed and rows name one: which of the
//     installed kernels runs decides about its versions. Then the programs and
//     libraries outside of packages, of the kinds that rows speak about;
//  3. the products of detections whose rows cannot be decided without them;
//  4. the remaining requests of detections whose rows say "affected", and the
//     programs of those whose package is not there. When one of these runs, its
//     instances are read in another round;
//  5. what the caller wants besides (Options.Also);
//  6. which containers run on the target, for the report alone.
//
// The conditions of a detection are looked at only when the target is
// affected by version, so the facts of all other detections would be read
// from the target and then ignored. The verdicts are the same as with every
// fact collected.
//
// The list of packages gets all the time there is. What comes after it stops a while before the
// end, and late is true then: a slow machine would otherwise lose the list and everything that
// it says, every night again.
func (s *scanner) collect(ctx context.Context, t collect.Transport, log *model.Tracer) (_ *model.Facts, _ *model.Containers, late bool, err error) {
	facts, err := collect.Collect(ctx, t, nil)
	if err != nil {
		return nil, nil, false, err
	}
	if end, ok := ctx.Deadline(); ok {
		rest := collect.Until(end.Add(-min(time.Until(end)/readShare, readSpare)))
		ctx = collect.WithRation(ctx, rest)
		defer func() { late = rest.Empty() }()
	}
	if !s.data.Covers(facts.OS) {
		if err := collect.Advisories(ctx, t, facts); err != nil {
			return nil, nil, false, err
		}
	}
	if s.kernelMatters(facts) {
		if err := collect.Extend(ctx, t, facts, []model.FactRequest{{Fact: model.FactKernel}}); err != nil {
			return nil, nil, false, err
		}
	}
	if err := s.strayKernel(ctx, t, facts); err != nil {
		return nil, nil, false, err
	}
	if err := collect.Parts(ctx, t, facts, s.data.HasParts, s.wantsPart); err != nil {
		return nil, nil, false, err
	}
	served, err := s.ask(ctx, t, facts, s.dets, s.evalFor(facts), log)
	if err != nil {
		return nil, nil, false, err
	}
	if err := s.also(ctx, t, facts, served); err != nil {
		return nil, nil, false, err
	}
	// Only now is it known that nothing else is asked, so the processes are
	// listed once more.
	containers, err := collect.Last(ctx, t, facts, nil)
	if err != nil {
		return nil, nil, false, err
	}
	return facts, containers, false, nil
}

// ask collects what detections need: steps 3 and 4 of collect. served are the requests that
// were answered behind the products.
func (s *scanner) ask(ctx context.Context, t collect.Transport, facts *model.Facts, dets []*model.Detection, options eval.Options, log *model.Tracer) (served map[model.FactRequest]bool, err error) {
	asked := map[string]bool{}
	who := askers{}
	var products []model.FactRequest
	for _, det := range dets {
		for _, r := range eval.Need(det, facts, options) {
			who.add(log, r, det.ID)
			if r.Fact == model.FactProduct && !asked[r.ID()] {
				asked[r.ID()] = true
				products = append(products, r)
			}
		}
	}
	log.SetAsked(who)
	if len(products) > 0 {
		if err := collect.Extend(ctx, t, facts, products); err != nil {
			return nil, err
		}
	}
	served = map[model.FactRequest]bool{}
	for {
		who = askers{}
		var rest []model.FactRequest
		aside, wanted := map[string]bool{}, map[string]bool{}
		for _, det := range dets {
			for _, r := range eval.Need(det, facts, options) {
				who.add(log, r, det.ID)
				if !asked[r.ID()] && !served[r] {
					rest = append(rest, r)
					if leftBehind(det, r) {
						aside[model.UnknownProc(r.Name)] = true
					} else if r.Fact == model.FactProc {
						wanted[model.UnknownProc(r.Name)] = true
					}
				}
			}
		}
		log.SetAsked(who)
		if len(rest) == 0 {
			break
		}
		rest = union(rest)
		for _, r := range rest {
			if r.Fact == model.FactInstances {
				if keys := s.data.Applies(facts.OS).SettingsOf(r.Name); len(keys) > 0 {
					rest = append(rest, model.FactRequest{Fact: r.Fact, Name: r.Name, Keys: model.Keys(keys...)})
				}
			}
		}
		if err := collect.Extend(ctx, t, facts, rest); err != nil {
			return nil, err
		}
		for _, r := range rest {
			served[r] = true
		}
		// Whether a program runs that is not installed is asked in passing. That
		// nobody can say is no gap in what was read about the machine.
		facts.Unknown = slices.DeleteFunc(facts.Unknown, func(u model.UnknownFact) bool { return aside[u.Path] && !wanted[u.Path] })
	}
	return served, nil
}

// also reads what the caller wants besides. A target that is no running system has
// none of it.
func (s *scanner) also(ctx context.Context, t collect.Transport, facts *model.Facts, served map[model.FactRequest]bool) error {
	for _, r := range s.opts.Also {
		if served[r] || !t.Live() {
			continue
		}
		before := len(facts.Unknown)
		if err := collect.Extend(ctx, t, facts, []model.FactRequest{r}); err != nil {
			return err
		}
		if len(facts.Unknown) > before {
			facts.Unknown = slices.DeleteFunc(facts.Unknown, func(u model.UnknownFact) bool { return slices.Contains(r.UnknownPaths(), u.Path) })
		}
	}
	return nil
}

// wantsPart reports whether the content says anything about a program or a library.
func (s *scanner) wantsPart(kind model.PartKind, name string) bool {
	if len(s.data.About(kind, name)) > 0 {
		return true
	}
	_, listed := s.data.Retired(model.RetiredProgram, name, s.started)
	return listed && !kind.Library()
}

// union removes repeated requests and keeps the order of first use. Two kv
// requests for one path with different formats are both kept, although they
// share an ID: the collector must see the conflict to report the path as
// unknown. Dropping one would give one of the detections wrongly parsed
// values.
func union(reqs []model.FactRequest) []model.FactRequest {
	seen := map[model.FactRequest]bool{}
	var out []model.FactRequest
	for _, r := range reqs {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

// Facts collects facts from one target for "provaset facts": os, pkg and every
// request of the given detections, whether or not they apply to the target. What
// runs of the programs that they are about belongs to it (eval.Asks).
func Facts(ctx context.Context, target string, dets []*model.Detection, opts Options) (*model.Facts, error) {
	if err := CheckTarget(target); err != nil {
		return nil, err
	}
	if isHTTP(target) {
		return nil, fmt.Errorf("%w: no facts can be collected from an http or https target, it is for probes only", ErrTarget)
	}
	s := newScanner(dets, opts)
	if document.Understands(target) {
		_, facts, err := s.readRecorded(target)
		return facts, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.TargetTimeout)
	defer cancel()
	if collect.UnderstandsWindows(target) {
		facts, _, err := s.readWindows(ctx, target, s.trace(target))
		if err != nil {
			return nil, err
		}
		return facts, nil
	}
	if device.Understands(target) {
		return s.readDevice(ctx, target)
	}
	log := s.trace(target)
	t, err := s.open(ctx, target, log)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	s.step(target, StepRead)
	var reqs []model.FactRequest
	who := askers{}
	for _, det := range dets {
		for _, r := range eval.Asks(det) {
			who.add(log, r, det.ID)
			reqs = append(reqs, r)
		}
	}
	log.SetAsked(who)
	return s.guard(ctx, t, func() (*model.Facts, error) {
		asked := union(reqs)
		facts, err := collect.Collect(ctx, t, asked)
		if err != nil || len(s.opts.Also) == 0 {
			return facts, err
		}
		served := map[model.FactRequest]bool{}
		for _, r := range asked {
			served[r] = true
		}
		return facts, s.also(ctx, t, facts, served)
	})
}

// evaluate runs eval.Evaluate and turns a panic into an error, so that one
// detection cannot take the scan of a target down.
func evaluate(ctx context.Context, det *model.Detection, facts *model.Facts, opts eval.Options) (f *model.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("the evaluation panicked: %v", r)
		}
	}()
	return eval.EvaluateContext(ctx, det, facts, opts)
}

// blind reports whether the collection learned nothing that a detection
// could be matched against: no distribution, no package list, no product.
// An empty mount point looks like this, and so does a host whose connection
// broke right after the login. Offline, a product that is listed as unknown
// was found on disk and counts as something.
func blind(f *model.Facts, live bool) bool {
	if f.OS != nil || f.Pkg != nil || len(f.Product) > 0 {
		return false
	}
	if !live {
		for _, u := range f.Unknown {
			if ref, ok := model.ParseUnknownPath(u.Path); ok && ref.Fact == model.FactProduct {
				return false
			}
		}
	}
	return true
}

// reasons renders why the given paths are unknown.
func reasons(f *model.Facts, paths ...string) string {
	var parts []string
	for _, p := range paths {
		for _, u := range f.Unknown {
			if u.Path == p {
				parts = append(parts, p+": "+u.Reason)
			}
		}
	}
	return strings.Join(parts, "; ")
}

func failed(det *model.Detection, reason string) model.SkippedDetection {
	return model.SkippedDetection{ID: det.ID, Path: model.EntryPath(det.ID), Reason: reason}
}
