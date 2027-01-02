package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"provaset/internal/console/core"
)

// "Stop all scans": the page that says what ends and asks for the reason, and while the stop
// holds the way on.

// stopPage is the data of areas/scans/stop.html.
type stopPage struct {
	Form   *Form
	Reason Field
	// Stop is nil while nothing is stopped. By says who did it, when and why.
	Stop *core.Stop
	By   string
	// Ends says what runs now and ends. Unread is set when that could not be read: the button
	// works all the same.
	Ends   []string
	Unread bool
	// Left are machines that the stop kept from being scanned, Next is the next plan.
	Left     []Pair
	Operator bool
}

func (stopPage) Place() string { return "/stop" }

// stopLook is how long the page waits for what it says beside the button. A person in an
// emergency gets the button in any case.
const stopLook = 2 * time.Second

func (s *Server) stopShow(w http.ResponseWriter, r *Request) error {
	return s.stopForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) stopForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	stop, err := s.opts.Services.Scans.Stopped(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	form.Name("reason", "reason", "the reason")
	page := stopPage{Form: form, Stop: stop, Reason: form.Field(Field{ID: "reason", Label: "Reason", MaxLength: core.MaxStopReason, Focus: true, Autocomplete: "off", Hint: "Everybody sees it. One word is enough"})}
	title := titleOf(form, "Stop all scans")
	ctx, cancel := context.WithTimeout(r.Context(), stopLook)
	defer cancel()
	if stop == nil {
		page.Ends, err = s.whatRuns(ctx, r)
	} else {
		title = "All scans are stopped"
		page.By = core.Visible(stop.By.Public(), 60) + ", " + whenIn(r.Now, stop.Since) + ": " + core.Visible(stop.Reason, core.MaxStopReason)
		page.Left, err = s.whatIsLeft(ctx, r, *stop)
	}
	if err != nil {
		page.Unread = true
		s.log.Error("the page of the stop could not read what runs", "request", r.ID, "error", err)
	}
	return s.Render(w, r, status, "stop", title, page)
}

// whatRuns names the scans and searches that a stop would end.
func (s *Server) whatRuns(ctx context.Context, r *Request) ([]string, error) {
	p, services := r.Principal, s.opts.Services
	list, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Scan], error) {
		return services.Scans.List(ctx, p, core.ScanFilter{States: []core.ScanState{core.ScanQueued, core.ScanRunning}}, page)
	}, core.MaxPageSize)
	if err != nil {
		return nil, err
	}
	running, waiting := 0, 0
	for _, x := range list {
		progress, err := services.Scans.Progress(ctx, p, x.ID)
		if err != nil {
			return nil, err
		}
		running, waiting = running+progress.Counts.Running, waiting+progress.Counts.Waiting
	}
	var out []string
	if len(list) > 0 {
		text := count(len(list), "scan", "scans") + ": " + count(running, "machine is", "machines are") + " being read"
		if waiting > 0 {
			text += ", " + plural(waiting, "1 waits", "%s wait")
		}
		out = append(out, text)
	}
	searches, err := services.Discoveries.List(ctx, p, core.Page{Limit: 20})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, err
	}
	n := 0
	for _, d := range searches.Items {
		n += btoi(!d.State.Ended())
	}
	if n > 0 {
		out = append(out, count(n, "search of a network", "searches of networks"))
	}
	if len(out) == 0 {
		out = append(out, "No scan runs now")
	}
	return out, nil
}

// leftOver is what a stop has kept from being scanned.
type leftOver struct {
	Machines int // each counted once, also when several scans had it
	Scans    int
	// Href is the page of the scan, or the list when there are several.
	Href string
}

func (s *Server) leftBy(ctx context.Context, r *Request, stop core.Stop) (left leftOver, err error) {
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanCancelled}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return left, err
	}
	seen := map[string]bool{}
	for _, x := range list.Items {
		// The store keeps milliseconds.
		if x.FinishedAt.Before(stop.Since.Truncate(time.Millisecond)) {
			continue
		}
		targets, err := s.targetsOf(ctx, r, x.ID, scanMachines)
		if err != nil {
			return left, err
		}
		for _, t := range targets {
			if t.State != core.TargetCompleted {
				seen[cmp.Or(t.Machine.ID, t.Machine.Name)] = true
			}
		}
		left.Scans++
		left.Href = "/scans/" + x.ID
	}
	if left.Machines = len(seen); left.Scans > 1 {
		left.Href = "/scans?st=stop"
	}
	return left, nil
}

func (s *Server) whatIsLeft(ctx context.Context, r *Request, stop core.Stop) (out []Pair, err error) {
	left, err := s.leftBy(ctx, r, stop)
	if err != nil {
		return nil, err
	}
	if left.Machines > 0 {
		x := Pair{Name: "Not scanned", Text: count(left.Machines, "machine", "machines"), Href: left.Href}
		if left.Scans > 1 {
			x.Sub = "in " + num(left.Scans) + " scans"
		}
		out = append(out, x)
	}
	_, list, err := s.scheduleNames(ctx, r)
	if err != nil {
		return out, err
	}
	for _, x := range scanPlansInOrder(list) {
		if !x.NextRunAt.IsZero() {
			out = append(out, Pair{Name: "Next plan", Text: core.Visible(x.Name, 60), Href: "/scans/plans/" + x.ID, Sub: whenIn(r.Now, x.NextRunAt)})
			break
		}
	}
	return out, nil
}

func (s *Server) stopAll(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	stop, err := s.opts.Services.Scans.StopAll(r.Context(), r.Principal, form.Get("reason"))
	form.Lead = "Nothing was stopped."
	if form.Refuse(err) {
		return s.stopForm(w, r, http.StatusUnprocessableEntity, form)
	}
	if errors.Is(err, core.ErrStopped) {
		return s.Done(w, r, "/stop", Flash{Lead: "All scans were stopped before", Text: "The first reason stays."})
	}
	if err != nil {
		return err
	}
	if stop.Unstored { // the page says what that means
		SeeOther(w, r, "/stop")
		return nil
	}
	return s.Done(w, r, "/stop", Flash{Lead: "Stopped. Nothing is connected to a machine any more"})
}

func (s *Server) stopLift(w http.ResponseWriter, r *Request) error {
	stop, err := s.opts.Services.Scans.GoOn(r.Context(), r.Principal)
	if errors.Is(err, core.ErrConflict) {
		return s.Done(w, r, "/scans", Flash{Lead: "Nothing is stopped", Text: "Somebody was faster."})
	}
	if err != nil {
		return err
	}
	// Nothing starts at that moment. What the stop has left over stands on the page of its
	// scan, with the button that scans the others, and of several in the list.
	done := Flash{Lead: "Scans can start again", Text: "None has started by itself."}
	left, err := s.leftBy(r.Context(), r, stop)
	if err != nil {
		s.log.Error("the page after a stop could not read what is left over", "request", r.ID, "error", err)
	}
	if left.Machines == 0 {
		return s.Done(w, r, "/scans", done)
	}
	done.Text = plural(left.Machines, "1 machine was", "%s machines were") + " not scanned."
	return s.Done(w, r, left.Href, done)
}
