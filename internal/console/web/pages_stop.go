package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"provaset/internal/console/core"
)

// stopPage is the data of pages/stop.html: the question before everything is
// stopped, or the state while it is.
type stopPage struct {
	Form   *Form
	Reason Field
	// Stop is nil while nothing is stopped.
	Stop *core.Stop
	// Ends says what runs now and ends. Unread is set when that could not be
	// read: the button works all the same.
	Ends   []string
	Unread bool
	// Left is what the stop has left over, Next when the next plan runs.
	Left, Next string
	LeftHref   string
}

func (stopPage) Place() string { return "/stop" }

// stopLook is how long the page waits for what it says beside the button. A
// person in an emergency gets the button in any case.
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
	reason := form.Field(Field{ID: "reason", Label: "Why", MaxLength: core.MaxStopReason, Focus: true, Autocomplete: "off", Hint: "One word is enough, for example: storage alarm. Everybody who opens the console reads it, and it stands in the audit log."})
	page, title := stopPage{Form: form, Reason: reason, Stop: stop}, titleOf(form, "Stop everything")
	ctx, cancel := context.WithTimeout(r.Context(), stopLook)
	defer cancel()
	if stop == nil {
		page.Ends, err = s.whatRuns(ctx, r)
	} else {
		title = "Everything is stopped"
		if err = s.whatIsLeft(ctx, r, *stop, &page); err == nil {
			page.Next, err = s.nextPlan(ctx, r)
		}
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
		out = append(out, count(len(list), "scan", "scans")+": "+count(running, "machine is", "machines are")+" being read now, and "+plural(waiting, "1 waits", "%s wait")+".")
	} else {
		out = append(out, "No scan runs or waits now.")
	}
	searches, err := services.Discoveries.List(ctx, p, core.Page{Limit: 20})
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, err
	}
	n := 0
	for _, d := range searches.Items {
		if !d.State.Ended() {
			n++
		}
	}
	if n > 0 {
		out = append(out, count(n, "search", "searches")+" of a network.")
	}
	return append(out, "Access checks, and host keys that are being fetched."), nil
}

// leftBy finds the scan that a stop has ended with the most machines without an
// answer, and how many other scans it has ended.
func (s *Server) leftBy(ctx context.Context, r *Request, stop core.Stop) (scan core.Scan, machines, others int, err error) {
	list, err := s.opts.Services.Scans.List(ctx, r.Principal, core.ScanFilter{Kind: core.KindScan, States: []core.ScanState{core.ScanCancelled}}, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return scan, 0, 0, err
	}
	for _, x := range list.Items {
		// The store keeps milliseconds.
		if x.FinishedAt.Before(stop.Since.Truncate(time.Millisecond)) {
			continue
		}
		checked, err := s.checkedOf(ctx, r, x)
		if err != nil {
			return scan, 0, 0, err
		}
		others++
		if left := x.Machines - checked; left > machines {
			scan, machines = x, left
		}
	}
	return scan, machines, max(0, others-1), nil
}

func (s *Server) whatIsLeft(ctx context.Context, r *Request, stop core.Stop, page *stopPage) error {
	scan, n, others, err := s.leftBy(ctx, r, stop)
	if err != nil {
		return err
	}
	if n == 0 {
		page.Left = "The stop has ended no scan."
		return nil
	}
	page.Left, page.LeftHref = count(n, "machine", "machines")+" of the last scan "+plural(n, "was", "were")+" not checked. Its page can scan the rest, after you go on.", "/scans/"+scan.ID
	if others > 0 {
		page.Left += " The stop has ended " + count(others, "more scan", "more scans") + "."
	}
	return nil
}

// nextPlan is when the next schedule runs, "" when none will.
func (s *Server) nextPlan(ctx context.Context, r *Request) (string, error) {
	_, list, err := s.scheduleNames(ctx, r)
	if err != nil {
		return "", err
	}
	var next core.Schedule
	for _, x := range list {
		if x.Enabled && !x.NextRunAt.IsZero() && (next.NextRunAt.IsZero() || x.NextRunAt.Before(next.NextRunAt)) {
			next = x
		}
	}
	if next.NextRunAt.IsZero() {
		return "", nil
	}
	return "The next one is " + core.Visible(next.Name, 60) + ", " + upcoming(r.Now, next.NextRunAt) + ".", nil
}

func (s *Server) stopAll(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	_, err = s.opts.Services.Scans.StopAll(r.Context(), r.Principal, form.Get("reason"))
	form.Lead = "Nothing was stopped."
	if form.Refuse(err) {
		return s.stopForm(w, r, http.StatusBadRequest, form)
	}
	if errors.Is(err, core.ErrStopped) {
		return s.Done(w, r, "/stop", Flash{Lead: "Everything was stopped before.", Text: "The time and the reason of the first stop stay."})
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/stop", Flash{Lead: "Every connection to a machine is closed.", Text: "No finding was changed."})
}

func (s *Server) stopLift(w http.ResponseWriter, r *Request) error {
	stop, err := s.opts.Services.Scans.GoOn(r.Context(), r.Principal)
	if errors.Is(err, core.ErrConflict) {
		return s.Done(w, r, "/stop", Flash{Lead: "Nothing is stopped.", Text: "Somebody has lifted the stop before you."})
	}
	if err != nil {
		return err
	}
	// Nothing starts at that moment. What the stop has left over stands on the
	// page of its scan, with the button that scans the rest.
	done := Flash{Lead: "Goes on since " + r.Now.UTC().Format("15:04") + " UTC.", Text: "Nothing has started by that. Plans run at their next time."}
	scan, n, others, err := s.leftBy(r.Context(), r, stop)
	if err != nil {
		s.log.Error("the page after a stop could not read what is left over", "request", r.ID, "error", err)
	}
	if n == 0 {
		return s.Done(w, r, "/scans", done)
	}
	done.Text = count(n, "machine", "machines") + " of the last scan " + plural(n, "was", "were") + " not checked. " + done.Text
	if others > 0 {
		done.Text += " The stop had ended " + count(others, "more scan", "more scans") + "."
		done.Href, done.Link = "/scans?state=cancelled", "Show them"
	}
	return s.Done(w, r, "/scans/"+scan.ID, done)
}
