package web

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestStopPages follows an emergency: the way from every page while a scan runs, the page that
// says what ends and asks for the reason, the band for everybody, and the way on.
func TestStopPages(t *testing.T) {
	v := visit(t, demo.Options{Pace: time.Hour}, "j.hale")
	const way = `href="/stop"`
	// While nothing runs the search leads there, and nobody is offered it who may not stop.
	for name, may := range map[string]bool{"j.hale": true, "m.okafor": true, "t.nakamura": false, "l.costa": false, "audit-2026": false, "r.lindqvist": false} {
		v.as(name)
		if a := v.get("/search?q=stop").has(t, 200); strings.Contains(a.Body, way) != may {
			t.Errorf("the search offers the stop to %s: %v", name, !may)
		}
		v.checkPage(v.get("/stop").has(t, map[bool]int{true: 200, false: 403}[may]))
		if strings.Contains(v.get("/vulnerabilities").Body, way) {
			t.Errorf("%s is offered a stop while nothing runs", name)
		}
	}
	v.as("j.hale")
	v.get("/stop").has(t, 200, "Stop all scans", "No scan runs now", "Reason", "nothing starts until somebody lets it go on").hasNot(t, "Go on")
	run := v.running(url.Values{"m": {"all"}})
	// While a scan runs the small button stands on every page, for everybody who may stop and for
	// nobody else, and it leads here.
	for name, may := range map[string]bool{"j.hale": true, "m.okafor": true, "t.nakamura": false, "l.costa": false, "r.lindqvist": false} {
		v.as(name)
		for _, path := range []string{"/", "/vulnerabilities", "/scans", run.Path, "/account", "/nothing-here"} {
			if a := v.get(path); strings.Contains(a.Body, way) != may {
				t.Errorf("%s offers the stop to %s: %v", path, name, !may)
			}
		}
	}
	v.as("j.hale")
	find := url.Values{"net": {"192.168.8.0/24"}, "port": {"22"}}
	v.post("/settings/discovery", find).has(t, 200)
	a := v.get("/stop").has(t, 200, "1 scan: 4 machines are being read, 37 wait", "1 search of a network")
	v.checkPage(a)
	if !strings.Contains(a.Body, "autofocus") {
		t.Error("the field for the reason does not have the focus")
	}

	// Without a reason nothing is stopped, and the page says so at the field.
	v.checkPage(v.post("/stop", url.Values{"reason": {"  "}}).has(t, 422, "Nothing was stopped.", "Say in a few words why."))
	v.post("/stop", url.Values{"reason": {strings.Repeat("x", 201)}}).has(t, 422, "Nothing was stopped.", "at most 200 characters")
	v.get("/").hasNot(t, "All scans are stopped")

	search := v.post("/settings/discovery", find).has(t, 200) // in the sample each look moves it on
	const bar = "All scans are stopped"
	a = v.post("/stop", url.Values{"reason": {"storage <b>alarm</b>."}}).has(t, 200, "Stopped. Nothing is connected to a machine any more", bar, "J. Hale, today, 07:40 UTC: storage <b>alarm</b>.", "Go on", "Not scanned", "Next plan")
	v.checkPage(a)
	if strings.Contains(a.Body, "<b>alarm") {
		t.Error("the reason is not text")
	}
	v.get(run.Path).has(t, 200, "Stopped by J. Hale", "What was open on the ")
	v.get(search.Path).has(t, 200, "The search was stopped")
	v.get("/scans").has(t, 200, "Waits", "Planned").hasNot(t, "Stop all scans")

	// Everybody sees it on every page, and only who may lift it the way on.
	for _, name := range []string{"l.costa", "r.lindqvist", "m.okafor"} {
		v.as(name)
		for _, path := range []string{"/", "/vulnerabilities", "/machines", "/scans", "/account", "/nothing-here"} {
			a := v.get(path)
			if !strings.Contains(a.text(), bar) || strings.Contains(a.Body, way) != (name == "m.okafor") {
				t.Errorf("%s as %s: %.300s", path, name, a.text())
			}
		}
	}
	v.as("l.costa")
	v.post("/stop/lift", nil).has(t, 403)

	// Nothing starts, whoever asks.
	v.as("j.hale")
	v.post("/scans", url.Values{"m": {"some"}, "machine": {machineOf("web-01")}}).has(t, 422, "Nothing was started.", "All scans are stopped.")
	v.post("/settings/discovery", find).has(t, 409, "Nothing is scanned before an operator lifts that.")
	v.post("/machines/"+machineOf("web-01")+"/check", nil).has(t, 409)
	v.post("/stop", url.Values{"reason": {"again"}}).has(t, 200, "All scans were stopped before", "storage <b>alarm</b>")

	// The end: nothing starts by itself, and the page has the button for the others.
	a = v.post("/stop/lift", nil).has(t, 200, "Scans can start again", " machines were not scanned.", "Stopped by J. Hale", "Scan again")
	if a.Path != run.Path || !strings.Contains(a.Body, `name="m" value="rest"`) || strings.Contains(a.text(), bar) {
		t.Errorf("after the end: %s %.400s", a.Path, a.text())
	}
	v.checkPage(a)
	if _, rows := v.get("/scans").rows(); strings.Contains(strings.Join(slices.Collect(maps.Values(rows)), ""), "Runs") {
		t.Error("something has started by itself")
	}
	v.post("/stop/lift", nil).has(t, 200, "Nothing is stopped", "Somebody was faster.")

	v.as("m.okafor")
	v.get("/settings/audit").has(t, 200, "Stopped everything", "Lifted the stop of everything")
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
	a := v.get("/stop").has(t, 200, "The stop could not be stored", "It holds now, and a restart of the console would lift it.", "Store it again")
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
	if resp.StatusCode != 200 || !strings.Contains(text, "What runs could not be read. All of it ends") || !strings.Contains(text, `method="post" action="/stop"`) {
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
