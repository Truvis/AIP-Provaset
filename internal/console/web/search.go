package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The search of the head: machines, vulnerabilities, CVE numbers, programs, ports, reports
// and settings. /search is its page, and /search/suggest the same in short for the list below
// the field, which the script fetches.

// searchPage is the data of areas/dashboard/search.html and suggest.html.
type searchPage struct {
	Text   string
	N      int
	More   bool // a group had more than it shows
	Groups []searchGroup
}

type searchGroup struct {
	Name string
	Hits []searchHit
	// All leads to the list with everything of this kind.
	All  string
	More bool
}

// searchHit is one line.
type searchHit struct {
	Icon, Text, Href, Sub string
	Rated                 bool
	Severity              model.Level
	Answer                core.Answer
}

func (s *Server) search(w http.ResponseWriter, r *Request) error {
	page, err := s.searched(r, 8)
	if err != nil {
		return err
	}
	if m := cveNumber.FindStringSubmatch(page.Text); m != nil && core.IsCVE(strings.ToUpper(m[1])) {
		SeeOther(w, r, "/cve/"+strings.ToUpper(m[1]))
		return nil
	}
	title := "Search"
	if page.Text != "" {
		title += ": " + core.Visible(page.Text, 60)
	}
	return s.Render(w, r, http.StatusOK, "search", title, page)
}

func (s *Server) searchSuggest(w http.ResponseWriter, r *Request) error {
	page, err := s.searched(r, 4)
	if err != nil {
		return err
	}
	return s.renderBare(w, r, "suggest", page)
}

// searched looks for a text in everything that the person may see, at most first of a kind.
func (s *Server) searched(r *Request, first int) (*searchPage, error) {
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	page := &searchPage{Text: strings.TrimSpace(r.URL.Query().Get("q"))}
	text := page.Text
	if len([]rune(text)) > maxSearch {
		return nil, core.Invalidf("q", "Search for at most %d characters.", maxSearch)
	}
	if text == "" {
		return page, nil
	}
	found, err := services.Dashboard.Search(ctx, p, text)
	if err != nil {
		return nil, err
	}
	things, err := services.Vulnerabilities.List(ctx, p, core.VulnFilter{Query: text}, 1)
	if err != nil {
		return nil, err
	}
	add := func(g searchGroup) {
		if len(g.Hits) == 0 {
			return
		}
		if len(g.Hits) > first {
			g.Hits, g.More = g.Hits[:first], true
		}
		page.N += len(g.Hits)
		page.More = page.More || g.More
		page.Groups = append(page.Groups, g)
	}
	machines := searchGroup{Name: "Machines", All: address("/machines", url.Values{"q": {text}})}
	for _, m := range found.Machines {
		machines.Hits = append(machines.Hits, searchHit{Icon: "server", Text: core.Visible(m.Name, 100), Href: "/machines/" + m.ID})
	}
	if err := s.searchSystems(ctx, r, &machines, first); err != nil {
		return nil, err
	}
	add(machines)
	// A team or a tag leads to its machines.
	owners := searchGroup{Name: "Owners and tags"}
	for _, by := range []struct {
		group      core.MachineGrouping
		icon, name string
		before     string // of the value in the address
	}{{core.GroupOwner, "team", "who", "="}, {core.GroupTag, "list", "tag", ""}} {
		counts, err := services.Machines.Count(ctx, p, core.MachineFilter{}, by.group)
		if err != nil {
			return nil, err
		}
		for _, c := range counts {
			if c.Key != "" && strings.Contains(strings.ToLower(c.Key), strings.ToLower(text)) {
				owners.Hits = append(owners.Hits, searchHit{Icon: by.icon, Text: core.Visible(c.Key, 100), Href: address("/machines", url.Values{by.name: {by.before + c.Key}}), Sub: count(c.Machines, "machine", "machines")})
			}
		}
	}
	add(owners)
	vulns := searchGroup{Name: "Vulnerabilities", All: address("/vulnerabilities", url.Values{"q": {text}})}
	for _, v := range slices.Concat(things.Items, things.Waits) {
		if len(vulns.Hits) > first {
			break
		}
		sub := onMachines(v.Names, v.Machines)
		if v.NotReviewed() || v.Unread {
			sub += ", not reviewed"
		}
		vulns.Hits = append(vulns.Hits, searchHit{Rated: true, Severity: v.Severity, Text: core.Visible(v.Title, 200), Href: vulnHref(v.Key), Sub: sub, Answer: v.Answer})
	}
	vulns.More = things.Total+things.WaitsTotal > len(vulns.Hits)
	add(vulns)
	cves := searchGroup{Name: "CVEs"}
	for _, d := range found.Detections {
		if core.IsCVE(d.ID) {
			cves.Hits = append(cves.Hits, searchHit{Icon: "vuln", Text: core.Visible(d.ID, 60), Href: "/cve/" + d.ID, Sub: title(d.Title, 160)})
		}
	}
	add(cves)
	programs := searchGroup{Name: "Programs"}
	for _, x := range found.Programs {
		programs.Hits = append(programs.Hits, searchHit{Icon: "box", Text: core.Visible(x.Name, 100), Href: address("/machines/"+x.First.ID+"/software", url.Values{"q": {x.Name}}), Sub: "on " + onMachines([]core.MachineRef{x.First}, x.Machines)})
	}
	add(programs)
	ports := searchGroup{Name: "Ports"}
	for _, x := range found.Ports {
		sub := "on " + onMachines([]core.MachineRef{x.First}, x.Machines)
		if x.Program != "" {
			sub = core.Visible(x.Program, 60) + " " + sub
		}
		ports.Hits = append(ports.Hits, searchHit{Icon: "net", Text: itoa(x.Port) + " " + core.Visible(x.Proto, 10), Href: "/machines/" + x.First.ID + "/services", Sub: sub})
	}
	add(ports)
	reports := searchGroup{Name: "Reports", All: "/reports"}
	list, err := services.Reports.List(ctx, p, core.Page{Limit: core.MaxPageSize})
	if err != nil {
		return nil, err
	}
	low := strings.ToLower(text)
	for _, x := range list.Items {
		if name := x.Definition.Title; strings.Contains(strings.ToLower(name), low) {
			reports.Hits = append(reports.Hits, searchHit{Icon: "reports", Text: core.Visible(name, 160), Href: "/reports/" + x.ID, Sub: dayIn(r.Now, x.CreatedAt)})
		}
	}
	add(reports)
	pages := searchGroup{Name: "Settings"}
	for _, e := range append(slices.Clone(settings), otherPages...) {
		if (strings.Contains(strings.ToLower(e.Text), low) || slices.ContainsFunc(searchWords[e.Href], func(x string) bool { return strings.HasPrefix(x, low) })) && s.mayOpen(p, e.Href) {
			pages.Hits = append(pages.Hits, searchHit{Icon: e.Icon, Text: e.Text, Href: e.Href})
		}
	}
	add(pages)
	return page, nil
}

// searchSystems says which system the machines that were found have.
func (s *Server) searchSystems(ctx context.Context, r *Request, g *searchGroup, first int) error {
	for i := range g.Hits[:min(len(g.Hits), first)] {
		m, err := s.opts.Services.Machines.Get(ctx, r.Principal, strings.TrimPrefix(g.Hits[i].Href, "/machines/"))
		if err != nil {
			return err
		}
		g.Hits[i].Sub, g.Hits[i].Icon = core.Visible(m.OS, 60), machineIcon(m.Kind, m.OS)
	}
	return nil
}

// otherPages are found by their names too, and have no place among the settings.
var otherPages = []NavEntry{{Text: "Stop all scans", Href: "/stop", Icon: "stop"}, {Text: "Add a machine", Href: "/machines/new", Icon: "plus"}, {Text: "Your account", Href: "/account", Icon: "user"}}

// searchWords are other words by which people look for a page.
var searchWords = map[string][]string{
	"/settings/discovery": {"network", "find machines", "address"}, "/settings/logins": {"credential", "ssh", "password", "host key", "access"}, "/settings/users": {"people", "role", "account"},
	"/settings/content": {"cve data", "feed", "update", "review", "kev"}, "/settings/due-dates": {"policy", "sla", "deadline"}, "/settings/notifications": {"mail", "webhook", "message"},
	"/settings/reports/brands": {"logo", "brand"}, "/settings/api": {"token", "wall", "screen"}, "/settings/appearance": {"colour", "color", "dark", "light", "theme"}, "/settings/about": {"version", "backup", "disk", "licence"},
}
