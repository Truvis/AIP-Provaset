package web

import (
	"net/http"
	"net/url"

	"provaset/internal/console/core"
)

// filterPage is the data of pages/filter-save.html.
type filterPage struct {
	Form    *Form
	Facts   []Pair
	Name    Field
	Mine    Choice
	Shared  Choice
	Show    bool
	Query   string
	Back    string
	CanShow bool // the filter can be shared
}

func (filterPage) Place() string { return "/findings" }

// filterNew is the form that saves the filter of a list. The query is the
// filter itself.
func (s *Server) filterNew(w http.ResponseWriter, r *Request) error {
	return s.filterForm(w, r, http.StatusOK, NewForm(url.Values{"query": {r.URL.Query().Encode()}, "overview": {"yes"}}))
}

func (s *Server) filterForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	text := form.Get("query")
	values, err := url.ParseQuery(text)
	if err != nil {
		return core.Invalidf("query", "The filter cannot be read.")
	}
	q, err := readFindingQuery(values)
	if err != nil {
		return err
	}
	total, err := s.opts.Services.Findings.Total(r.Context(), r.Principal, q.filter)
	if err != nil {
		return err
	}
	back := address("/findings", q.url)
	page := filterPage{Form: form, Query: q.url.Encode(), Back: back, Show: form.Is("overview", "yes"), CanShow: r.Principal.Roles.Has(core.RoleOperator)}
	page.Facts = []Pair{{Name: "List", Text: "Findings"}}
	for _, t := range s.findingTokens(r.Context(), r, q) {
		name, value, _ := cutToken(t.Text)
		page.Facts = append(page.Facts, Pair{Name: name, Text: value})
	}
	n := count(total.N, "finding", "findings")
	if total.More {
		n = "More than " + n
	}
	page.Facts = append(page.Facts, Pair{Name: "Matches now", Text: n, Href: back})
	form.Name("name", "name", "the name")
	page.Name = form.Field(Field{ID: "name", Label: "Name", MaxLength: 60, Required: true, Hint: "Short, because it stands in a row with others."})
	page.Mine = form.Choice("who", "me", "Only you", "", true)
	page.Shared = form.Choice("who", "all", "Everybody", "Only you and an admin can change or delete it.", false)
	title := "Save this filter"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "filter-save", title, page)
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
	f, err := s.opts.Services.SavedFilters.Save(r.Context(), r.Principal, core.SavedFilter{Name: form.Get("name"), Page: core.FilterFindings, Query: form.Get("query"),
		Shared: form.Is("who", "all"), Dashboard: form.Is("overview", "yes")})
	form.Lead = "The filter was not saved."
	if form.Refuse(err) {
		return s.filterForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/findings?"+f.Query, Flash{Lead: "The filter " + f.Name + " is saved.", Text: "It stands above the list with its number."})
}

func (s *Server) filterDelete(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	if err := s.opts.Services.SavedFilters.Delete(r.Context(), r.Principal, id); err != nil {
		return err
	}
	return s.Done(w, r, "/findings", Flash{Lead: "The filter is deleted."})
}
