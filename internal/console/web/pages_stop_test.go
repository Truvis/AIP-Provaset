package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestStopPages follows an emergency through the pages: the way in the head,
// the page that asks for a reason, the band on every page for everybody, and the
// end with what is left over. TestStopWhileAScanRuns has the button beside the number.
func TestStopPages(t *testing.T) {
	v := visit(t, demo.Options{Size: demo.Usual}, "j.hale")
	const way = `href="/stop"`
	// While no scan runs, operators find it with the search. Nobody else is offered it.
	for name, offered := range map[string]bool{"j.hale": true, "m.okafor": true, "l.costa": false, "r.lindqvist": false} {
		v.as(name)
		for _, path := range []string{"/search?q=stop"} {
			if a := v.get(path).has(t, 200); strings.Contains(a.Body, way) != offered {
				t.Errorf("%s: the way to the stop is offered to %s: %v", path, name, !offered)
			}
		}
		want := map[bool]int{true: 200, false: 403}[offered]
		v.checkPage(v.get("/stop").has(t, want))
	}

	v.as("j.hale")
	v.get("/stop").has(t, 200, "Stop everything", "No scan runs or waits now.", "What was not read closes nothing", "A scan outside of this console").hasNot(t, "Go on")
	run := v.post("/scans", url.Values{"what": {"all"}}).has(t, 200, "being checked now")
	find := url.Values{"net": {"192.168.8.0/24"}}
	v.post("/settings/discovery", find).has(t, 200, "Searching 192.168.8.0/24")
	a := v.get("/stop").has(t, 200, "1 scan: 4 machines are being read now, and 37 wait.", "1 search of a network.")
	v.checkPage(a)
	if !strings.Contains(a.Body, "autofocus") {
		t.Error("the field for the reason does not have the focus")
	}

	// Without a reason nothing is stopped, and the page says so.
	v.checkPage(v.post("/stop", url.Values{"reason": {"  "}}).has(t, 400, "Nothing was stopped.", "Say in a few words why."))
	v.post("/stop", url.Values{"reason": {strings.Repeat("x", 201)}}).has(t, 400, "Nothing was stopped.", "at most 200 characters")
	v.get("/").hasNot(t, "All scans are stopped")

	search := v.post("/settings/discovery", find).has(t, 200, "Searching 192.168.8.0/24") // in the sample each look moves it on
	const bar = "All scans are stopped"
	a = v.post("/stop", url.Values{"reason": {"storage <b>alarm</b>."}}).has(t, 200, "Every connection to a machine is closed.", "J. Hale, today, 07:40: storage <b>alarm</b>.", "Nothing starts at that moment.", "The next one is ", "of the last scan were not checked.", "Show this scan")
	v.checkPage(a)
	if !strings.Contains(a.text(), bar) || strings.Contains(a.Body, "<b>alarm") {
		t.Errorf("the page of the stop: %.600s", a.text())
	}
	v.get(run.Path).has(t, 200, "cancelled by J. Hale")
	v.get(search.Path).has(t, 200, "The search was stopped")

	// Everybody sees it on every page, and only an operator the way on.
	for _, name := range []string{"l.costa", "r.lindqvist", "m.okafor"} {
		v.as(name)
		for _, path := range []string{"/", "/findings", "/machines", "/scans", "/account", "/nothing-here"} {
			a := v.get(path)
			if !strings.Contains(a.text(), bar) || strings.Contains(a.Body, way) != (name == "m.okafor") {
				t.Errorf("%s as %s: %.300s", path, name, a.text())
			}
		}
	}
	v.as("l.costa")
	v.post("/stop/lift", nil).has(t, 403)

	// Nothing starts, whoever asks, and what was typed is still there.
	v.as("j.hale")
	v.post("/scans", url.Values{"what": {"names"}, "names": {"web-01"}}).has(t, 400, "The scan was not started.", "by j.hale: storage <b>alarm</b>. Nothing is scanned before an operator lifts that.")
	v.post("/settings/discovery", find).has(t, 409, "Nothing is scanned before an operator lifts that.")
	v.post("/machines/"+machineOf("web-01")+"/check", nil).has(t, 409, "This was not started", "Nothing is scanned before an operator lifts that.").hasNot(t, "For support")
	v.post("/stop", url.Values{"reason": {"again"}}).has(t, 200, "Everything was stopped before.", "storage <b>alarm</b>")

	// The end: nothing starts by itself, and the page has the button for the rest.
	a = v.post("/stop/lift", nil).has(t, 200, "Goes on since ", "of the last scan were not checked. Nothing has started by that.", "cancelled by J. Hale", "Scan the ")
	if a.Path != run.Path || !strings.Contains(a.Body, `name="what" value="failed"`) || strings.Contains(a.text(), bar) {
		t.Errorf("after the end: %s %.400s", a.Path, a.text())
	}
	v.checkPage(a)
	v.get("/scans?state=running").has(t, 200, "No scan matches the filter")
	id := strings.TrimPrefix(run.Path, "/scans/")
	v.post("/scans", url.Values{"what": {"failed"}, "scan": {id}}).has(t, 200, "being checked now")
	v.post("/stop/lift", nil).has(t, 200, "Nothing is stopped.", "Somebody has lifted the stop before you.", "Stop everything")

	v.as("m.okafor")
	v.get("/settings/audit").has(t, 200, "Stopped everything", "Reason: storage <b>alarm</b>.", "Lifted the stop of everything", "Stopped by: j.hale")
}

// unstoredScans is a console whose database cannot be written.
type unstoredScans struct {
	core.Scans
	stop *core.Stop
}

func (s *unstoredScans) Stopped(context.Context, core.Principal) (*core.Stop, error) {
	return s.stop, nil
}

// TestStopThatIsNotStored: the page and the bar say that a restart would lift
// it, and offer to store it once more.
func TestStopThatIsNotStored(t *testing.T) {
	w := demo.New(demo.Options{Size: demo.Usual})
	services := demo.Services(w)
	services.Scans = &unstoredScans{services.Scans, &core.Stop{Since: demo.Now, By: core.Actor{Name: "j.hale"}, Reason: "storage alarm", Unstored: true}}
	s, err := New(Options{Services: services, PublicURL: &url.URL{Scheme: "https", Host: "console.example.com"}, Sample: demo.Notice})
	if err != nil {
		t.Fatal(err)
	}
	v := &visitor{t: t, s: s, w: w, cookies: map[string]string{}}
	v.as("j.hale")
	a := v.get("/stop").has(t, 200, "Stopped, but it could not be stored: a restart would lift it.", "Try again to store it")
	if !strings.Contains(a.Body, `name="reason" value="storage alarm"`) {
		t.Error("the second try has no reason")
	}
	v.checkPage(a)
	v.get("/").has(t, 200, "This could not be stored, so a restart would lift it.")
}

// TestStopWithoutNumbers: when nobody can say what runs, the button is there
// all the same.
func TestStopWithoutNumbers(t *testing.T) {
	f := newServer(t, func(o *Options) { o.override = nil })
	resp := f.do(req{path: "/stop", session: "operator"})
	if text := body(t, resp); resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("without a part that can stop: %d %.300s", resp.StatusCode, text)
	}
	f = newServer(t, func(o *Options) { o.override, o.Services.Scans = nil, &unstoredScans{Scans: core.UnimplementedScans{}} })
	resp = f.do(req{path: "/stop", session: "operator"})
	text := body(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(text, "What runs now could not be read. All of it ends.") || !strings.Contains(text, `action="/stop" method="post"`) {
		t.Errorf("%d %.300s", resp.StatusCode, text)
	}
}

// TestStopIsNoFailure: what is refused during a stop is what a person wanted.
// The log does not fill with warnings, and the API says why.
func TestStopIsNoFailure(t *testing.T) {
	stop := core.Stop{Since: now, By: core.Actor{Name: "j.hale"}, Reason: "storage alarm"}
	f := newServer(t, func(o *Options) {
		o.override = func(routes []Route) []Route {
			for i := range routes {
				if routes[i].Access.String() != "always" {
					routes[i].Handler = func(http.ResponseWriter, *Request) error { return stop.Err() }
				}
			}
			return routes
		}
	})
	resp := f.do(req{method: "POST", path: "/api/v1/scans", token: "operator"})
	if text := body(t, resp); resp.StatusCode != 409 || !strings.Contains(text, `"conflict"`) || !strings.Contains(text, "by j.hale: storage alarm. Nothing is scanned before an operator lifts that.") {
		t.Errorf("the API: %d %s", resp.StatusCode, text)
	}
	if log := f.log.String(); strings.Contains(log, "level=WARN") || strings.Contains(log, "level=ERROR") {
		t.Errorf("the log: %s", log)
	}
}
