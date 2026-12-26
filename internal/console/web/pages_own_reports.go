package web

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Own reports: links of the organisation to what it has written about a flaw, a
// product, a tag of machines or a technique. The console stores the address and
// never opens it.

// ownReportsPage is the data of pages/own-reports.html.
type ownReportsPage struct {
	Filters FilterForm
	Rows    []ownReportRow
	Pager   Pager
	Bulk    Bulk
	Empty   *Empty
}

type ownReportRow struct {
	Pick  rowPick
	Title string
	// Href is the address outside of the console, "" when it may not be a link.
	Href string
	// For says what it belongs to. ForHref is the list of it here.
	ForKind, For, ForHref string
	Flaw                  bool
	Kind, Owner, Of       string
	Handling              core.Handling
	Again                 Due
}

// rowPick is the box in front of a row, for the partial "pick".
type rowPick struct {
	Name, Value, Item, Label string
	On                       bool
}

var linkKindNames = map[core.LinkKind]string{core.LinkReport: "Report", core.LinkTicket: "Ticket", core.LinkHunt: "Hunt", core.LinkPlaybook: "Playbook", core.LinkAdvisory: "Advisory"}

var linkTargetNames = map[core.LinkTarget]string{core.LinkCVE: "A flaw", core.LinkProduct: "A product", core.LinkTag: "A tag", core.LinkTechnique: "A technique"}

func newOwnReportRow(now time.Time, x core.OwnReport) ownReportRow {
	title := core.Visible(x.Title, core.MaxLinkTitle)
	row := ownReportRow{Pick: rowPick{Name: "link", Value: x.ID, Item: title, Label: title}, Title: title, For: core.Visible(x.Target, 100), Kind: linkKindNames[x.Kind], Owner: core.Visible(x.Owner, 60), Handling: x.Handling}
	row.Href, _ = core.SafeLink(x.URL)
	if !x.Day.IsZero() {
		row.Of = day(now, x.Day)
	}
	if !x.ReviewBy.IsZero() {
		if row.Again = dueAt(now, x.ReviewBy, true); x.Old {
			row.Again.Late = "to be read again"
		} else {
			row.Again.Late = ""
		}
	}
	switch x.TargetKind {
	case core.LinkCVE:
		row.Flaw, row.ForHref = true, address("/findings", url.Values{"q": {x.Target}})
	case core.LinkProduct:
		row.ForKind, row.ForHref = "Product", address("/findings", url.Values{"q": {x.Target}})
	case core.LinkTag:
		row.ForKind, row.ForHref = "Tag", address("/machines", url.Values{"tag": {x.Target}})
	default:
		row.ForKind = "Technique"
	}
	return row
}

func (s *Server) ownReportList(w http.ResponseWriter, r *Request) error {
	if to, ok := clean(r, nil); ok {
		SeeOther(w, r, to)
		return nil
	}
	q := r.URL.Query()
	f := core.OwnReportFilter{TargetKind: core.LinkTarget(q.Get("for")), Kind: core.LinkKind(q.Get("kind")), Query: q.Get("q")}
	switch q.Get("old") {
	case "":
	case "true":
		f.Old = new(true)
	default:
		return core.Invalidf("old", "It is true or nothing.")
	}
	list, err := s.opts.Services.OwnReports.List(r.Context(), r.Principal, f, r.Page())
	if err != nil {
		return err
	}
	may := r.Principal.Roles.Has(core.RoleOperator)
	page := ownReportsPage{Pager: newPager(r, len(list.Items), list.Next, ""), Bulk: Bulk{Many: "links", Actions: []Option{{Value: "change", Text: "Change"}, {Value: "delete", Text: "Delete"}}}}
	for _, x := range list.Items {
		page.Rows = append(page.Rows, newOwnReportRow(r.Now, x))
	}
	form := NewForm(q)
	kinds, targets := []Option{{Text: "Any"}}, []Option{{Text: "Any"}}
	for _, k := range core.LinkKinds() {
		kinds = append(kinds, Option{Value: string(k), Text: linkKindNames[k]})
	}
	for _, k := range []core.LinkTarget{core.LinkCVE, core.LinkProduct, core.LinkTag, core.LinkTechnique} {
		targets = append(targets, Option{Value: string(k), Text: linkTargetNames[k]})
	}
	page.Filters = FilterForm{Action: "/own-reports", Text: q.Get("q"), Hint: "Title, target, owner", Label: "Title, target, owner", Clear: "/own-reports", Fields: []Field{
		form.Field(Field{ID: "for", Label: "For", Type: "select", InputClass: "auto", Options: targets}),
		form.Field(Field{ID: "kind", Label: "Kind", Type: "select", InputClass: "auto", Options: kinds}),
		form.Field(Field{ID: "old", Label: "Review", Type: "select", InputClass: "auto", Options: []Option{{Text: "Any"}, {Value: "true", Text: "Day has passed"}}})}}
	token := func(name, text string) {
		if q.Get(name) != "" {
			page.Filters.Tokens = append(page.Filters.Tokens, Token{text, address("/own-reports", with(q, name, "", "cursor", "", "from", ""))})
		}
	}
	token("q", "Text: "+core.Visible(q.Get("q"), 60))
	token("for", "For: "+strings.ToLower(linkTargetNames[f.TargetKind]))
	token("kind", "Kind: "+strings.ToLower(linkKindNames[f.Kind]))
	token("old", "To be read again")
	if len(page.Rows) == 0 {
		switch {
		case len(page.Filters.Tokens) > 0:
			page.Empty = &Empty{Head: "No link matches", Text: "Nothing in the list has all of this.", Actions: []Button{{Href: "/own-reports", Text: "Clear all", Main: true}}}
		case may:
			page.Empty = &Empty{Head: "There is no link yet", Text: "Add what your organisation has written about a flaw, a product or a group of machines: a report, a playbook, a ticket. It then stands beside the findings that it is about.",
				Actions: []Button{{Href: "/own-reports/new", Text: "Add a link", Icon: "plus", Main: true}, {Href: "/own-reports/import", Text: "Import a list", Icon: "file"}}}
		default:
			page.Empty = &Empty{Head: "There is no link yet", Text: "An operator can add what your organisation has written about a flaw, a product or a group of machines."}
		}
	}
	return s.Render(w, r, http.StatusOK, "own-reports", "Own reports", page)
}

// ownReportPage is the data of pages/own-report.html.
type ownReportPage struct {
	Form   *Form
	Fields map[string]Field
	New    bool
	Head   string
	Action string
	// For and Handling are the choices. Each of the first has a field of its own.
	Flaw, Product, Tag, Technique Choice
	Handling                      []handlingChoice
	Other                         Choice
}

type handlingChoice struct {
	Choice
	Label core.Handling
}

func (ownReportPage) Place() string { return "/own-reports" }

// handlingSays says who may read something with a label.
var handlingSays = map[core.Handling]string{core.TLPClear: "Everybody", core.TLPGreen: "Your community", core.TLPAmber: "Your organisation, and who has to know", core.TLPAmberStrict: "Your organisation only"}

const reviewMonths = 6 // the usual time until somebody should read a link again

func (s *Server) ownReportNew(w http.ResponseWriter, r *Request) error {
	usual, err := s.opts.Services.OwnReports.Settings(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	v := url.Values{"kind": {string(core.LinkReport)}, "day": {isoDate(r.Now)}, "review": {isoDate(r.Now.AddDate(0, reviewMonths, 0))}, "for": {string(core.LinkCVE)}}
	setHandling(v, usual.Handling)
	// A page about a flaw, a product or a tag can lead here.
	q := r.URL.Query()
	for name, field := range map[string]string{"cve": "cves", "product": "product", "tag": "tag"} {
		if x := q.Get(name); x != "" {
			v.Set("for", name)
			v.Set(field, core.Visible(x, 100))
		}
	}
	return s.ownReportForm(w, r, http.StatusOK, NewForm(v), "")
}

func setHandling(v url.Values, h core.Handling) {
	switch {
	case h == "":
		v.Set("handling", "none")
	case slices.Contains(core.Handlings(), h):
		v.Set("handling", string(h))
	default:
		v.Set("handling", "other")
		v.Set("word", string(h))
	}
}

func (s *Server) ownReportOf(r *Request) (core.OwnReport, error) {
	id, err := r.PathID()
	if err != nil {
		return core.OwnReport{}, err
	}
	return s.opts.Services.OwnReports.Get(r.Context(), r.Principal, id)
}

func (s *Server) ownReportEdit(w http.ResponseWriter, r *Request) error {
	x, err := s.ownReportOf(r)
	if err != nil {
		return err
	}
	return s.ownReportForm(w, r, http.StatusOK, NewForm(ownReportValues(x)).Stored(ownReportValues(x), ownReportShared(x)), x.ID)
}

// ownReportValues is a link as the form has it.
func ownReportValues(x core.OwnReport) url.Values {
	v := url.Values{"title": {x.Title}, "url": {x.URL}, "kind": {string(x.Kind)}, "owner": {x.Owner}, "summary": {x.Summary}, "for": {string(x.TargetKind)}}
	if !x.Day.IsZero() {
		v.Set("day", isoDate(x.Day))
	}
	if !x.ReviewBy.IsZero() {
		v.Set("review", isoDate(x.ReviewBy))
	}
	v.Set(map[core.LinkTarget]string{core.LinkCVE: "cves", core.LinkProduct: "product", core.LinkTag: "tag", core.LinkTechnique: "technique"}[x.TargetKind], x.Target)
	setHandling(v, x.Handling)
	return v
}

func ownReportShared(x core.OwnReport) []Shared {
	now := cmp.Or(core.Visible(x.Target, 60), "another one")
	return []Shared{{Key: "title", ID: "ltitle", Words: "the title"}, {Key: "url", ID: "lurl", Words: "the address"}, {Key: "kind", Words: "the kind", Now: linkKindNames[x.Kind]}, {Key: "owner", ID: "lowner", Words: "the owner"}, {Key: "summary", ID: "lsummary", Words: "the summary"},
		{Key: "day", ID: "lday", Words: "the day"}, {Key: "review", ID: "lreview", Words: "the day to read it again"}, {Key: "for", Words: "what it is for", Now: now}, {Key: "cves", ID: "lcves", Words: "the flaw"}, {Key: "product", ID: "lproduct", Words: "the package"}, {Key: "tag", ID: "ltag", Words: "the tag"},
		{Key: "technique", ID: "ltechnique", Words: "the technique"}, {Key: "handling", Words: "the handling", Now: cmp.Or(core.Visible(string(x.Handling), 40), "no label")}, {Key: "word", ID: "lword", Words: "the word"}}
}

// ownReportForm shows the form. id is "" for a new link.
func (s *Server) ownReportForm(w http.ResponseWriter, r *Request, status int, form *Form, id string) error {
	people, err := s.opts.Services.Teams.Assignable(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	var owners []string
	for _, t := range people.Teams {
		owners = append(owners, core.Visible(t.Name, core.MaxTeamName))
	}
	for _, p := range people.People {
		owners = append(owners, nameOf(p))
	}
	kinds := []Option{}
	for _, k := range core.LinkKinds() {
		kinds = append(kinds, Option{Value: string(k), Text: linkKindNames[k]})
	}
	// The problem of the target stands at the field of the choice that was made.
	target := map[string]string{"cve": "cves", "product": "product", "tag": "tag", "technique": "technique"}
	form.Name("ltitle", "title", "the title")
	form.Name("lurl", "url", "the address")
	form.Name("lday", "day", "the day")
	form.Name("lowner", "owner", "the owner")
	form.Name("lsummary", "summary", "the summary")
	for kind, field := range target {
		service := "target." + kind
		if form.Is("for", kind) {
			service = "target"
		}
		form.Name("l"+field, service, "what it is for")
	}
	form.Name("lword", "handling", "the handling")
	form.Name("lreview", "review_by", "the day to read it again")
	page := ownReportPage{Form: form, New: id == "", Head: "Add a link", Action: "/own-reports",
		Flaw: form.Choice("for", "cve", "A flaw", "", true), Product: form.Choice("for", "product", "A product", "", false),
		Tag:       form.Choice("for", "tag", "A tag of machines", "Shown folded, because it says less about one flaw", false),
		Technique: form.Choice("for", "technique", "A technique of ATT&CK", "Shown folded too: one technique fits hundreds of flaws", false),
		Other:     form.Choice("handling", "other", "Another word", "For example Internal. Such a link never leaves in a report", false)}
	flaws := Field{ID: "lcves", Name: "cves", Label: "CVEs", Hint: "Separated by commas. Each gets the link.", InputClass: "mono", Plain: true, Autocomplete: "off"}
	if !page.New {
		page.Head, page.Action = "Change a link", "/own-reports/"+id
		flaws.Label, flaws.Hint = "CVE", ""
	}
	page.Fields = fieldsOf(form,
		Field{ID: "ltitle", Name: "title", Label: "Title", MaxLength: core.MaxLinkTitle, Required: true, Autocomplete: "off"},
		Field{ID: "lurl", Name: "url", Label: "Address", Type: "url", Placeholder: "https://", Hint: "The console never opens it.", Required: true, Autocomplete: "off"},
		Field{ID: "lkind", Name: "kind", Label: "Kind", Type: "select", Options: kinds},
		Field{ID: "lday", Name: "day", Label: "Day", Type: "date"},
		Field{ID: "lowner", Name: "owner", Label: "Owner", Hint: "A team or a person.", MaxLength: core.MaxOwner, Suggest: owners, Autocomplete: "off"},
		Field{ID: "lsummary", Name: "summary", Label: "In short", Type: "area", Rows: 2, MaxLength: core.MaxLinkSummary, Hint: "Not needed. It stands below the title, so that nobody has to open the link to know what it says."},
		flaws,
		Field{ID: "lproduct", Name: "product", Label: "Package", Hint: "For example openssh.", InputClass: "mono", Plain: true, Autocomplete: "off"},
		Field{ID: "ltag", Name: "tag", Label: "Tag", MaxLength: core.MaxTagLength, Autocomplete: "off"},
		Field{ID: "ltechnique", Name: "technique", Label: "Technique", Hint: "For example T1068.", InputClass: "mono", Plain: true, Autocomplete: "off"},
		Field{ID: "lword", Name: "word", Label: "The word", InputClass: "mid2", MaxLength: core.MaxHandling, Autocomplete: "off"},
		Field{ID: "lreview", Name: "review", Label: "Read again on", Type: "date", InputClass: "mid2", Hint: "Then it says that somebody should look at it. Empty for never."})
	for _, h := range []core.Handling{core.TLPAmberStrict, core.TLPAmber, core.TLPGreen, core.TLPClear} {
		page.Handling = append(page.Handling, handlingChoice{form.Choice("handling", string(h), "", handlingSays[h], false), h})
	}
	page.Handling = append(page.Handling, handlingChoice{Choice: form.Choice("handling", "none", "No label", "It stays inside of the console", true)})
	return s.Render(w, r, status, "own-report", titleOf(form, page.Head), page)
}

// ownReportInput reads the form. Several flaws make several links.
func ownReportInput(form *Form) ([]core.OwnReportInput, error) {
	var problems core.Problems
	in := core.OwnReportInput{TargetKind: core.LinkTarget(form.Get("for")), Kind: core.LinkKind(form.Get("kind")), Title: form.Get("title"), URL: form.Get("url"), Owner: form.Get("owner"), Summary: form.Get("summary"),
		Day: form.Date("day", &problems, "day"), ReviewBy: form.Date("review", &problems, "review_by"), Handling: new(core.Handling(form.Get("handling")))}
	switch *in.Handling {
	case "none":
		*in.Handling = ""
	case "other":
		if *in.Handling = core.Handling(form.Get("word")); *in.Handling == "" {
			problems.Addf("handling", "Write the word, or choose another label.")
		}
	}
	var out []core.OwnReportInput
	switch in.TargetKind {
	case core.LinkCVE:
		for _, id := range splitTags(form.Get("cves")) {
			x := in
			x.Target = id
			out = append(out, x)
		}
	case core.LinkProduct:
		in.Target = form.Get("product")
	case core.LinkTag:
		in.Target = form.Get("tag")
	default:
		in.Target = form.Get("technique")
	}
	if len(out) == 0 {
		out = []core.OwnReportInput{in}
	}
	return out, problems.Err()
}

// oneOf takes "links.3." away from the field of a problem, and names the flaw
// that has it.
func oneOf(err error, in []core.OwnReportInput) error {
	e := core.AsError(err)
	if e == nil || e.Code != core.CodeInvalid {
		return err
	}
	var problems core.Problems
	for _, x := range e.FieldErrors() {
		i := 0
		if n, _ := fmt.Sscanf(x.Field, "links.%d.", &i); n == 1 && i < len(in) {
			x.Field = x.Field[strings.LastIndex(x.Field, ".")+1:]
			if x.Field == "target" {
				x.Message = core.Visible(in[i].Target, 40) + ": " + x.Message
			}
		}
		problems.Addf(x.Field, "%s", x.Message)
	}
	return problems.Err()
}

func (s *Server) ownReportSave(w http.ResponseWriter, r *Request, id string) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if form.Lead = "The link was not added."; id != "" {
		form.Lead = "The link was not changed."
	}
	var x core.OwnReport
	if id != "" {
		if x, err = s.opts.Services.OwnReports.Get(r.Context(), r.Principal, id); err != nil {
			return err
		}
		if !form.Rebase(ownReportValues(x), ownReportShared(x)) {
			return s.ownReportForm(w, r, http.StatusConflict, form, id)
		}
	}
	in, err := ownReportInput(form)
	if err == nil && id != "" {
		// Its name in another system is no field of the page and stays.
		in = in[:1]
		in[0].ID, in[0].ExternalID = id, x.ExternalID
	}
	var saved []core.OwnReport
	if err == nil {
		saved, err = s.opts.Services.OwnReports.Save(r.Context(), r.Principal, in)
	}
	if form.Refuse(oneOf(err, in)) {
		return s.ownReportForm(w, r, statusOf(err), form, id)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The link is stored.", Text: "It stands wherever " + core.Visible(saved[0].Target, 100) + " is."}
	if n := len(saved); n > 1 {
		f.Lead, f.Text = num(n)+" links are stored.", "One for each flaw."
	}
	return s.Done(w, r, "/own-reports", f)
}

func (s *Server) ownReportCreate(w http.ResponseWriter, r *Request) error {
	return s.ownReportSave(w, r, "")
}

func (s *Server) ownReportChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	return s.ownReportSave(w, r, id)
}

func (s *Server) ownReportDelete(w http.ResponseWriter, r *Request) error {
	x, err := s.ownReportOf(r)
	if err != nil {
		return err
	}
	if _, err := s.opts.Services.OwnReports.Delete(r.Context(), r.Principal, []string{x.ID}); err != nil {
		return err
	}
	return s.Done(w, r, "/own-reports", Flash{Lead: "The link is deleted.", Text: "The report itself is where it was."})
}

// ownReportSelection does something with the links that were ticked in the list.
func (s *Server) ownReportSelection(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ids := form.Values["link"]
	switch {
	case len(ids) == 0:
		return s.Done(w, r, "/own-reports", Flash{Lead: "Nothing was changed.", Text: "Select a link first.", Stop: true})
	case form.Is("do", "change") && len(ids) > 1:
		return s.Done(w, r, "/own-reports", Flash{Lead: "Nothing was changed.", Text: "One link can be changed at a time. Select one.", Stop: true})
	case form.Is("do", "change"):
		if !core.ValidID(ids[0]) {
			return core.NotFoundf("This link does not exist, or no longer.")
		}
		SeeOther(w, r, "/own-reports/"+ids[0])
		return nil
	case !form.Is("do", "delete"):
		return core.Invalidf("do", "There is no such action.")
	}
	n, err := s.opts.Services.OwnReports.Delete(r.Context(), r.Principal, ids)
	if err != nil {
		return err
	}
	return s.Done(w, r, "/own-reports", Flash{Lead: count(n, "link is", "links are") + " deleted.", Text: "The reports themselves are where they were."})
}

// ---------- import ----------

// ownImportPage is the data of pages/own-reports-import.html.
type ownImportPage struct {
	Form        *Form
	File, Lines Field
	Pasted      bool
	Columns     []string
	// Preview is nil before a file was read. Text is the file, for the button
	// that stores it.
	Head    string
	Rows    []ownImportRow
	Text    string
	Good    int
	Store   string
	Ignored string
	Cut     bool
}

func (ownImportPage) Place() string { return "/own-reports" }

type ownImportRow struct {
	Line       int
	Title, For string
	Flaw, Bad  bool
	What       string
}

func (s *Server) ownImport(w http.ResponseWriter, r *Request) error {
	return s.ownImportForm(w, r, http.StatusOK, NewForm(nil), nil, "")
}

func (s *Server) ownImportForm(w http.ResponseWriter, r *Request, status int, form *Form, preview *core.OwnReportImport, text string) error {
	form.Name("csv", "file", "the file")
	page := ownImportPage{Form: form, Pasted: form.Has("lines") && preview == nil, Columns: core.OwnReportColumns(), Text: text,
		File:  form.Field(Field{ID: "csv", Label: "CSV file", Type: "file", Accept: ".csv,text/csv", Hint: "The first line names the columns: " + strings.Join(core.OwnReportColumns(), ", ") + ". A target is a CVE, a technique, product:name or tag:name."}),
		Lines: form.Field(Field{ID: "lines", Label: "Lines", Type: "area", Rows: 5, InputClass: "mono", Plain: true})}
	if preview != nil {
		page.Lines.Value = ""
		changed := 0
		for _, l := range preview.Lines {
			if l.Updates && len(l.Problems) == 0 {
				changed++
			}
		}
		page.Good = preview.Good
		page.Head = count(len(preview.Lines), "line", "lines") + ": " + num(preview.Good-changed) + " new, " + num(changed) + " changed, " + num(preview.Bad) + " refused"
		page.Store = "Store " + count(preview.Good, "link", "links")
		if preview.Bad > 0 {
			page.Store += ", leave " + num(preview.Bad) + " out"
		}
		for _, name := range preview.Ignored {
			if page.Ignored != "" {
				page.Ignored += ", "
			}
			page.Ignored += core.Visible(name, 40)
		}
		left := importRows - min(preview.Bad, importRows) // every line with a problem comes first
		for _, l := range preview.Lines {
			bad := len(l.Problems) > 0
			if !bad {
				if left--; left < 0 {
					page.Cut = true
					continue
				}
			}
			row := ownImportRow{Line: l.Line, Title: core.Visible(l.Input.Title, core.MaxLinkTitle), For: core.Visible(l.Input.Target, 100), Flaw: l.Input.TargetKind == core.LinkCVE, Bad: bad, What: "New"}
			if !row.Flaw {
				row.For = sentence(string(l.Input.TargetKind)) + " " + row.For
			}
			if l.Updates {
				row.What = "Changes the link with the same external_id"
			}
			if bad {
				var says []string
				for _, p := range l.Problems {
					says = append(says, core.Visible(p.Message, 300))
				}
				row.What = "Refused: " + strings.Join(says, " ")
			}
			if page.Rows = append(page.Rows, row); len(page.Rows) == importRows {
				page.Cut = page.Cut || len(preview.Lines) > importRows
				break
			}
		}
	}
	return s.Render(w, r, status, "own-reports-import", titleOf(form, "Import links"), page)
}

func (s *Server) ownImportPost(w http.ResponseWriter, r *Request) error {
	if err := r.ParseMultipartForm(ImportMaxBody); err != nil && err != http.ErrNotMultipart {
		return badForm(err)
	}
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	data := []byte(form.Values.Get("lines"))
	if file, _, err := r.FormFile("csv"); err == nil {
		defer file.Close()
		read, err := io.ReadAll(file)
		if err != nil {
			return badForm(err)
		}
		if len(read) > 0 {
			data = read
		}
	}
	form.Lead = "Nothing was stored."
	if len(bytes.TrimSpace(data)) == 0 {
		form.Refuse(core.Invalidf("file", "Choose a file with these columns, or paste the lines."))
		return s.ownImportForm(w, r, http.StatusBadRequest, form, nil, "")
	}
	if form.Is("do", "store") {
		n, err := s.opts.Services.OwnReports.Import(r.Context(), r.Principal, bytes.NewReader(data), true)
		if form.Refuse(err) {
			return s.ownImportForm(w, r, statusOf(err), form, nil, "")
		}
		if err != nil {
			return err
		}
		return s.Done(w, r, "/own-reports", Flash{Lead: count(n, "link is", "links are") + " stored."})
	}
	preview, err := s.opts.Services.OwnReports.PreviewImport(r.Context(), r.Principal, bytes.NewReader(data))
	if form.Refuse(err) {
		return s.ownImportForm(w, r, statusOf(err), form, nil, "")
	}
	if err != nil {
		return err
	}
	return s.ownImportForm(w, r, http.StatusOK, form, &preview, string(data))
}
