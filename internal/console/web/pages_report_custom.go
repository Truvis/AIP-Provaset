package web

import (
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// Custom reports, the basket and the pictures for one report. The builder and
// the page of the basket are in pages_report_builder.go, and
// docs/CONSOLE_API.md section 12.12 has what they get and send.

// customReportRoutes are the addresses of a custom report that need no page of
// their own.
func (s *Server) customReportRoutes() []Route {
	return []Route{
		{Method: post, Pattern: "/reports/basket", Access: operator, Handler: s.changeBasket},
		{Method: get, Pattern: "/reports/logos/{id}", Access: operator, Handler: s.reportLogo},
		{Method: post, Pattern: "/reports/templates/{id}/copy", Access: operator, Handler: s.copyTemplate},
	}
}

// builderPath is the page that shows the parts of a custom report. what is
// "template", "report" or "plan". The form of the nine types would lose the
// parts, so whoever opens it for a custom report is sent there.
func builderPath(what, id string) string {
	return address("/reports/builder", url.Values{what: {id}})
}

// changeBasket collects rows of a list for a report, or takes them out. The
// field do is "add finding", "add machine", "add detection" or "add update", the
// same with "remove", or "clear". The rows are those of the selection that the
// lists of findings and machines send anyway ("finding", "machine", "group",
// "query"), else the CVEs in "detection" and the keys of the updates in "fix".
// "next" is the page to come back to. A list needs one more button for it:
//
//	<button formaction="/reports/basket" name="do" value="add finding">
func (s *Server) changeBasket(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	to := "/reports/basket"
	if form.Has("next") {
		to = SafeNext(form.Get("next"))
	}
	reports := s.opts.Services.Reports
	what, name, _ := strings.Cut(form.Get("do"), " ")
	kind := core.BasketKind(name)
	switch {
	case what == "clear" && kind == "":
		n, err := reports.RemoveFromBasket(r.Context(), r.Principal, "", nil)
		if err != nil {
			return err
		}
		return s.Done(w, r, to, Flash{Lead: "The report basket is empty.", Text: count(n, "entry was", "entries were") + " in it. Reports and templates keep what they took from it."})
	case what == "add" && kind != "":
		in, err := s.basketInput(r, form, kind)
		if err != nil {
			return err
		}
		n, err := reports.AddToBasket(r.Context(), r.Principal, in)
		if err != nil {
			return err
		}
		f := Flash{Lead: count(n, "entry is", "entries are") + " new in the report basket."}
		if to != "/reports/basket" {
			f.Href, f.Link = "/reports/basket", "Open the basket"
		}
		return s.Done(w, r, to, f)
	case what == "remove" && kind != "":
		in, err := s.basketInput(r, form, kind)
		if err != nil {
			return err
		}
		n, err := reports.RemoveFromBasket(r.Context(), r.Principal, kind, in.Refs)
		if err != nil {
			return err
		}
		return s.Done(w, r, to, Flash{Lead: count(n, "entry is", "entries are") + " out of the report basket."})
	}
	return core.Invalidf("do", "Choose what to do with the basket.")
}

func (s *Server) basketInput(r *Request, form *Form, kind core.BasketKind) (core.BasketInput, error) {
	in := core.BasketInput{Kind: kind}
	switch kind {
	case core.BasketFinding:
		if text := form.Get("query"); text != "" {
			q, err := url.ParseQuery(text)
			if err != nil {
				return in, core.Invalidf("query", "The filter cannot be read.")
			}
			f, err := core.ParseFindingFilter(q)
			in.Findings = &f
			return in, err
		}
		in.Refs = form.Values["finding"]
	case core.BasketMachine:
		sel, err := s.chosenMachines(r.Context(), r, form)
		in.Refs, in.Machines = sel.IDs, sel.Filter
		return in, err
	case core.BasketDetection:
		in.Refs = form.Values["detection"]
	case core.BasketUpdate:
		in.Refs = form.Values["fix"]
	}
	return in, nil
}

// reportLogo sends the picture of one report. The console has drawn it again
// from its points, whatever somebody uploaded.
func (s *Server) reportLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, kind, err := s.opts.Services.Reports.Logo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	if kind != "image/png" && kind != "image/jpeg" {
		return core.NotFoundf("There is no such logo.")
	}
	w.Header().Set("Content-Type", kind)
	_, err = w.Write(data)
	return ignoreWrite(err)
}

// copyTemplate makes another template with the same definition and opens it.
// Without a name in the form it gets one.
func (s *Server) copyTemplate(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	t, err := s.opts.Services.Reports.CopyTemplate(r.Context(), r.Principal, id, form.Get("name"))
	if err != nil {
		return err
	}
	to := "/reports/templates/" + t.ID
	if t.Definition.Type == core.ReportCustom {
		to = builderPath("template", t.ID)
	}
	return s.Done(w, r, to, Flash{Lead: "The template is copied. The copy is called " + core.Visible(t.Name, 100) + "."})
}
