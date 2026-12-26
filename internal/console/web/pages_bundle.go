package web

import (
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// What leaves the console about a run, and what was read on the machine. Both need
// an operator, and nothing is sent by the console itself.

// bundlePage is the data of pages/scans/bundle.html.
type bundlePage struct {
	Crumb  []Segment
	Form   *Form
	Here   string
	Log    string
	Lines  int
	CVEs   Field
	Facts  Choice
	Names  []Choice
	Admin  bool
	Files  []bundleText
	Size   string
	Table  []core.BundleName
	Never  []string
	Broken bool // a field is wrong, so there is nothing to look at
}

type bundleText struct{ Name, Size, Text string }

func (bundlePage) Place() string { return "/machines" }

// runTrail is where a page about one run stands.
func runTrail(run core.RunLog, here, log string) []Segment {
	name := core.Visible(run.Name, 100)
	out := []Segment{{Text: "Machines", Href: "/machines"}, {Text: name}, {Text: "Log", Href: log}, {Text: here}}
	if run.Machine.ID != "" {
		out[1].Href = "/machines/" + run.Machine.ID
	}
	return out
}

func (s *Server) bundleShow(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	ctx, p, logs := r.Context(), r.Principal, s.opts.Services.Logs
	base := "/scans/" + scan + "/machines/" + itoa(n) + "/"
	q := r.URL.Query()
	ask := BundleQueryOf(q)
	form := NewForm(url.Values{"cve": {strings.Join(ask.CVEs, ", ")}, "facts": {q.Get("facts")}, "real_names": {q.Get("real_names")}})
	form.Name("cve", "cve", "CVEs")
	log, err := logs.Of(ctx, p, scan, n, core.LogQuery{Limit: 1})
	if err != nil {
		return err
	}
	page := bundlePage{Form: form, Here: base + "bundle", Log: base + "log", Lines: log.Run.Lines, Admin: p.Roles.Has(core.RoleAdmin), Crumb: runTrail(log.Run, "Support bundle", base+"log")}
	bundle, err := logs.Bundle(ctx, p, scan, n, ask)
	status := http.StatusOK
	form.Lead = "The bundle was not made."
	switch {
	case err == nil:
	case form.Refuse(err):
		status, page.Broken = http.StatusBadRequest, true
	default:
		return err
	}
	page.CVEs = form.Field(Field{ID: "cve", Label: "CVEs to explain", InputClass: "mono", Plain: true, Hint: "At most " + num(core.MaxBundleCVEs) + ", with a comma between them", Placeholder: "CVE-2024-47176"})
	page.Facts = Choice{Name: "facts", Value: "true", Many: true, On: ask.Facts, Head: "What was read from the machine", Text: "Names and versions of packages, open ports, and which settings there are. Their values are left out, but for plain words such as on and off"}
	page.Names = []Choice{{Name: "real_names", Value: "", On: !ask.RealNames, Head: "Replaced", Text: "Machines become m-01, addresses 192.0.2.1, home directories /home/user. The table of the names stays here"},
		{Name: "real_names", Value: "true", On: ask.RealNames, Head: "As they are", Text: "Only an admin can choose this"}}
	for _, f := range bundle.Files {
		page.Files = append(page.Files, bundleText{Name: f.Name, Size: fileSize(int64(f.Bytes)), Text: visibleLines(f.Text)})
	}
	page.Size, page.Table = fileSize(int64(bundle.Bytes)), bundle.Names
	for _, x := range bundle.Never {
		page.Never = append(page.Never, sentence(x))
	}
	return s.Render(w, r, status, "bundle", "Support bundle", page)
}

// visibleLines shows a text of several lines. What a machine has put into it to
// hide something from the reader is written out. The file itself has it as it is.
func visibleLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = core.Visible(l, 0)
	}
	return strings.Join(lines, "\n")
}

// factsPage is the data of pages/scans/facts.html.
type factsPage struct {
	Crumb  []Segment
	Name   string
	When   string
	Groups []sideItem
	Head   string
	Rows   []core.FactRow
	Pager  Pager
	About  []Pair
	File   string
}

func (factsPage) Place() string { return "/machines" }

func (s *Server) factsShow(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	ctx, p, logs := r.Context(), r.Principal, s.opts.Services.Logs
	log, err := logs.Of(ctx, p, scan, n, core.LogQuery{Limit: 1})
	if err != nil {
		return err
	}
	q := r.URL.Query()
	facts, err := logs.Facts(ctx, p, scan, n, q.Get("group"), core.Page{Cursor: q.Get("cursor"), Limit: 100})
	if err != nil {
		return err
	}
	base := "/scans/" + scan + "/machines/" + itoa(n) + "/"
	page := factsPage{Crumb: runTrail(log.Run, "What was read", base+"log"), Name: core.Visible(log.Run.Name, 100), When: longDay(log.Run.StartedAt) + ", " + log.Run.StartedAt.UTC().Format("15:04") + " UTC", Rows: facts.Items}
	total := 0
	for _, g := range facts.Groups {
		on := g.Key == facts.Group
		page.Groups = append(page.Groups, sideItem{Icon: "list", Text: core.Visible(g.Name, 80), N: g.N, On: on, Href: base + "facts?" + url.Values{"group": {g.Key}}.Encode()})
		if on {
			page.Head, total = core.Visible(g.Name, 80), g.N
		}
	}
	page.Pager = newPager(r, len(facts.Items), facts.Next, num(total))
	page.About = []Pair{{Name: "Size", Text: fileSize(int64(facts.Bytes))}, {Name: "SHA-256", Text: facts.SHA256, Mono: true}, {Name: "Kept", Text: "90 days"}}
	if p.Roles.Has(core.RoleAdmin) {
		page.File = base + "facts/file"
	}
	return s.Render(w, r, http.StatusOK, "facts", "What was read", page)
}
