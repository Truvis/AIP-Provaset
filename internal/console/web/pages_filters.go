package web

import (
	"net/http"
	"net/url"

	"provaset/internal/console/core"
)

// filterPage is the data of pages/filter-save.html.
type filterPage struct {
	Form     *Form
	List     core.FilterPage
	ListName string
	Facts    []Pair
	Name     Field
	Mine     Choice
	Shared   Choice
	Show     bool
	Query    string
	Back     string
	CanShow  bool // the filter can be shared
	// Saved are the filters that the person sees and did not get by default.
	Saved []savedRow
}

// savedRow is a saved filter that somebody can open or delete.
type savedRow struct {
	ID, Name, Href  string
	List, Who       string
	N               string
	Own, OnOverview bool
}

func (p filterPage) Place() string {
	switch p.List {
	case core.FilterFixes:
		return "/fixes"
	case core.FilterMachines:
		return "/machines"
	}
	return "/findings"
}

// filterLists are the lists whose filters can be saved here, with their name
// for people.
var filterLists = map[core.FilterPage]string{core.FilterFindings: "Findings", core.FilterFixes: "Fixes", core.FilterMachines: "Machines"}

// filterNew is the form that saves the filter of a list. The query is the
// filter itself, and the address says which list it is.
func (s *Server) filterNew(w http.ResponseWriter, r *Request) error {
	list := core.FilterFindings
	switch r.URL.Path {
	case "/fixes/save-filter":
		list = core.FilterFixes
	case "/machines/save-filter":
		list = core.FilterMachines
	}
	return s.filterForm(w, r, http.StatusOK, NewForm(url.Values{"page": {string(list)}, "query": {r.URL.Query().Encode()}, "overview": {"yes"}}))
}

func (s *Server) filterForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	text := form.Get("query")
	values, err := url.ParseQuery(text)
	if err != nil {
		return core.Invalidf("query", "The filter cannot be read.")
	}
	page := filterPage{Form: form, List: core.FilterPage(form.Get("page")), Show: form.Is("overview", "yes"), CanShow: r.Principal.Roles.Has(core.RoleOperator)}
	if page.List == core.FilterMachines {
		err = s.machineFilterFacts(r, &page, values)
	} else {
		err = s.findingFilterFacts(r, &page, values)
	}
	if err != nil {
		return err
	}
	form.Name("name", "name", "the name")
	page.Name = form.Field(Field{ID: "name", Label: "Name", MaxLength: 100, Required: true, Hint: "Short, because it stands in a row with others."})
	page.Mine = form.Choice("who", "me", "Only you", "", true)
	page.Shared = form.Choice("who", "all", "Everybody", "Only you and an admin can change or delete it.", false)
	if page.Saved, err = s.savedFilters(r); err != nil {
		return err
	}
	title := "Save this filter"
	if len(values) == 0 {
		title = "Saved filters"
	}
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "filter-save", title, page)
}

// findingFilterFacts says what a filter of findings or fixes finds.
func (s *Server) findingFilterFacts(r *Request, page *filterPage, values url.Values) error {
	read, path := readFindingQuery, "/findings"
	if page.List == core.FilterFixes {
		read, path = readFixQuery, "/fixes"
	} else {
		page.List = core.FilterFindings
	}
	q, err := read(values)
	if err != nil {
		return err
	}
	total, err := s.opts.Services.Findings.Total(r.Context(), r.Principal, q.filter)
	if err != nil {
		return err
	}
	if onlyClosed(q.url) {
		path = "/findings/closed"
	}
	n := count(total.N, "finding", "findings")
	if total.More {
		n = "More than " + n
	}
	page.facts(s.findingTokens(r.Context(), r, q), q.url, path, n)
	return nil
}

// machineFilterFacts says what a filter of machines finds.
func (s *Server) machineFilterFacts(r *Request, page *filterPage, values url.Values) error {
	q, err := readMachineQuery(values)
	if err != nil {
		return err
	}
	keys, err := s.credentialList(r.Context(), r)
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Machines.Count(r.Context(), r.Principal, q.filter, core.GroupNothing)
	if err != nil {
		return err
	}
	page.facts(machineTokens(q, keys), q.encoded(), "/machines", count(oneCount(list).Machines, "machine", "machines"))
	return nil
}

func (p *filterPage) facts(tokens []Token, q url.Values, path, matches string) {
	p.Query, p.Back, p.ListName = q.Encode(), address(path, q), filterLists[p.List]
	p.Facts = []Pair{{Name: "List", Text: p.ListName}}
	for _, t := range tokens {
		name, value, _ := cutToken(t.Text)
		p.Facts = append(p.Facts, Pair{Name: name, Text: value})
	}
	p.Facts = append(p.Facts, Pair{Name: "Matches now", Text: matches, Href: p.Back})
}

// savedFilters are those that somebody made, with their numbers.
func (s *Server) savedFilters(r *Request) ([]savedRow, error) {
	var out []savedRow
	for _, list := range []core.FilterPage{core.FilterFindings, core.FilterFixes, core.FilterMachines} {
		saved, err := s.opts.Services.SavedFilters.Counts(r.Context(), r.Principal, list)
		if err != nil {
			return nil, err
		}
		links := savedLinks(saved)
		for i, f := range saved {
			if f.Filter.ID == "" {
				continue // everybody has it
			}
			x := savedRow{ID: f.Filter.ID, Name: core.Visible(f.Filter.Name, 60), Href: links[i].Href, List: filterLists[list], Who: "Only you", N: num(f.Total.N), OnOverview: f.Filter.Dashboard,
				Own: f.Filter.UserID == r.Principal.UserID || r.Principal.Roles.Has(core.RoleAdmin)}
			if f.Total.More {
				x.N += "+"
			}
			if f.Filter.Shared {
				x.Who = "Everybody, from " + core.Visible(f.Filter.CreatedBy.Name, 60)
			}
			out = append(out, x)
		}
	}
	return out, nil
}

// cutToken splits "Owner: Data" at the first colon.
func cutToken(s string) (name, value string, ok bool) {
	for i := range len(s) - 1 {
		if s[i] == ':' && s[i+1] == ' ' {
			return s[:i], s[i+2:], true
		}
	}
	return s, "", false
}

func (s *Server) filterSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	list := core.FilterPage(form.Get("page"))
	if filterLists[list] == "" {
		list = core.FilterFindings
	}
	f, err := s.opts.Services.SavedFilters.Save(r.Context(), r.Principal, core.SavedFilter{Name: form.Get("name"), Page: list, Query: form.Get("query"),
		Shared: form.Is("who", "all"), Dashboard: form.Is("overview", "yes")})
	form.Lead = "The filter was not saved."
	if form.Refuse(err) {
		return s.filterForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, savedLinks([]core.FilterCount{{Filter: f}})[0].Href, Flash{Lead: "The filter " + f.Name + " is saved.", Text: "It stands above the list with its number."})
}

func (s *Server) filterDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.SavedFilters.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/findings/save-filter", Flash{Lead: "The filter is deleted."})
}
