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

// Settings, Detection content: links of the organisation to what it has written about a flaw, a
// product, a tag of machines or a technique. They show on the vulnerability under "Threat
// reports". The console stores the address and never opens it.

// linksPage is the data of settings-links.html.
type linksPage struct {
	Filters Filters
	Rows    []linkRow
	Foot    Pager
	Start   *Empty
	Nothing string
}

func (linksPage) Place() string { return "/settings/content" }
func (linksPage) Alone() bool   { return true }

type linkRow struct {
	Title string
	// Href is the address outside of the console, "" when it may not be a link. Edit is the
	// form.
	Href, Edit string
	// For says what it belongs to. ForHref is the list of it here.
	For, ForHref    string
	Kind, Owner, Of string
	Handling        string
	Again           string // the day on which somebody should read it again
	Old             bool
}

var linkKindNames = map[core.LinkKind]string{core.LinkReport: "Report", core.LinkTicket: "Ticket", core.LinkHunt: "Hunt", core.LinkPlaybook: "Playbook", core.LinkAdvisory: "Advisory"}

func linkHref(id string) string { return "/settings/content/links/" + id }

func newLinkRow(now time.Time, x core.OwnReport) linkRow {
	row := linkRow{Title: core.Visible(x.Title, core.MaxLinkTitle), Edit: linkHref(x.ID), For: core.Visible(x.Target, 100), Kind: linkKindNames[x.Kind], Owner: core.Visible(x.Owner, 60), Of: dueDay(now, x.Day), Handling: core.Visible(string(x.Handling), 40), Old: x.Old, Again: dueDay(now, x.ReviewBy)}
	row.Href, _ = core.SafeLink(x.URL)
	switch x.TargetKind {
	case core.LinkCVE:
		row.ForHref = "/cve/" + url.PathEscape(x.Target)
	case core.LinkProduct:
		row.ForHref = address("/vulnerabilities", url.Values{"q": {x.Target}})
	case core.LinkTag:
		row.For, row.ForHref = "Tag "+row.For, address("/vulnerabilities", url.Values{"tag": {x.Target}})
	default:
		row.For = "Technique " + row.For
	}
	return row
}

func (s *Server) linkList(w http.ResponseWriter, r *Request) error {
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
	l := listQuery{path: "/settings/content/links", q: with(q, "cursor", "", "from", "", "limit", "")}
	one := func(g FilterGroup) FilterGroup { g.One = true; return g }
	var kinds [][2]string
	for _, k := range core.LinkKinds() {
		kinds = append(kinds, [2]string{string(k), linkKindNames[k]})
	}
	page := linksPage{Foot: newPager(r, len(list.Items), list.Next, ""), Filters: Filters{Action: l.path, Clear: l.path, Find: &Find{"q", q.Get("q")}, Groups: []FilterGroup{
		one(l.group("For", "for", [2]string{string(core.LinkCVE), "A CVE"}, [2]string{string(core.LinkProduct), "A product"}, [2]string{string(core.LinkTag), "A tag"}, [2]string{string(core.LinkTechnique), "A technique"})),
		one(l.group("Kind", "kind", kinds...)), one(l.group("Read again", "old", [2]string{"true", "The day has passed"}))}}}
	page.Filters.Tokens = l.tokens(page.Filters.Groups)
	page.Filters.N = len(page.Filters.Tokens)
	if text := q.Get("q"); text != "" {
		page.Filters.Tokens = append(page.Filters.Tokens, Token{"“" + core.Visible(text, 60) + "”", l.with("q")})
	}
	for _, x := range list.Items {
		page.Rows = append(page.Rows, newLinkRow(r.Now, x))
	}
	if len(page.Rows) == 0 {
		if len(page.Filters.Tokens) > 0 {
			page.Nothing = l.path
		} else {
			page.Start = &Empty{Icon: "file", Head: "No link yet", Text: "What your organisation has written about a flaw, a product or a group of machines."}
			if r.Principal.Roles.Has(core.RoleOperator) {
				page.Start.Actions = []Button{{Href: l.path + "/new", Text: "Add a link", Icon: "plus", Main: true}, {Href: l.path + "/import", Text: "Add from a list"}}
			}
		}
	}
	return s.Render(w, r, http.StatusOK, "settings-links", "Links to own reports", page)
}

// linkPage is the data of settings-link.html.
type linkPage struct {
	Form      *Form
	Fields    map[string]Field
	New       bool
	ID, Title string
	// Each of the first choices has a field of its own.
	Flaw, Product, Tag, Technique Choice
	Handling                      []Choice
	Other                         Choice
	More                          bool // open what is rarely needed
}

func (linkPage) Place() string { return "/settings/content" }
func (linkPage) Alone() bool   { return true }

// handlingSays says who may read something with a label.
var handlingSays = map[core.Handling]string{core.TLPClear: "Everybody", core.TLPGreen: "Your community", core.TLPAmber: "Your organisation, and who has to know", core.TLPAmberStrict: "Your organisation only"}

const reviewMonths = 6 // the usual time until somebody should read a link again

func (s *Server) linkNew(w http.ResponseWriter, r *Request) error {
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
	return s.linkForm(w, r, http.StatusOK, NewForm(v), "")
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

func (s *Server) linkOf(r *Request) (core.OwnReport, error) {
	id, err := r.PathID()
	if err != nil {
		return core.OwnReport{}, err
	}
	return s.opts.Services.OwnReports.Get(r.Context(), r.Principal, id)
}

func (s *Server) linkEdit(w http.ResponseWriter, r *Request) error {
	x, err := s.linkOf(r)
	if err != nil {
		return err
	}
	return s.linkForm(w, r, http.StatusOK, NewForm(linkValues(x)).Stored(linkValues(x), linkShared(x)), x.ID)
}

// linkValues is a link as the form has it.
func linkValues(x core.OwnReport) url.Values {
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

func linkShared(x core.OwnReport) []Shared {
	now := cmp.Or(core.Visible(x.Target, 60), "another one")
	return []Shared{{Key: "title", ID: "ltitle", Words: "the title"}, {Key: "url", ID: "lurl", Words: "the address"}, {Key: "kind", Words: "the kind", Now: linkKindNames[x.Kind]}, {Key: "owner", ID: "lowner", Words: "the owner"}, {Key: "summary", ID: "lsummary", Words: "the summary"},
		{Key: "day", ID: "lday", Words: "the day"}, {Key: "review", ID: "lreview", Words: "the day to read it again"}, {Key: "for", Words: "what it is for", Now: now}, {Key: "cves", ID: "lcves", Words: "the flaw"}, {Key: "product", ID: "lproduct", Words: "the package"}, {Key: "tag", ID: "ltag", Words: "the tag"},
		{Key: "technique", ID: "ltechnique", Words: "the technique"}, {Key: "handling", Words: "the handling", Now: cmp.Or(core.Visible(string(x.Handling), 40), "no label")}, {Key: "word", ID: "lword", Words: "the word"}}
}

// linkForm shows the form. id is "" for a new link.
func (s *Server) linkForm(w http.ResponseWriter, r *Request, status int, form *Form, id string) error {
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
	page := linkPage{Form: form, New: id == "", ID: id, Title: "Add a link",
		Flaw: form.Choice("for", "cve", "A CVE", "", true), Product: form.Choice("for", "product", "A product", "", false), Tag: form.Choice("for", "tag", "A tag of machines", "", false), Technique: form.Choice("for", "technique", "A technique of ATT&CK", "", false),
		Other: form.Choice("handling", "other", "Another word", "Such a link never leaves in a report", false)}
	flaws := Field{ID: "lcves", Name: "cves", Label: "CVEs", Hint: "With a comma between them. Each gets the link", InputClass: "mono", Plain: true, Autocomplete: "off"}
	if !page.New {
		page.Title = "Change a link"
		flaws.Label, flaws.Hint = "CVE", ""
	}
	page.Fields = fieldsOf(form,
		Field{ID: "ltitle", Name: "title", Label: "Title", MaxLength: core.MaxLinkTitle, Required: true, Autocomplete: "off"},
		Field{ID: "lurl", Name: "url", Label: "Address", Type: "url", Placeholder: "https://", Required: true, Autocomplete: "off"},
		Field{ID: "lkind", Name: "kind", Label: "Kind", Type: "select", Options: kinds},
		Field{ID: "lday", Name: "day", Label: "Day", Type: "date"},
		Field{ID: "lowner", Name: "owner", Label: "Owner", MaxLength: core.MaxOwner, Suggest: owners, Autocomplete: "off"},
		Field{ID: "lsummary", Name: "summary", Label: "In short", Type: "area", Rows: 2, MaxLength: core.MaxLinkSummary, Hint: "It stands below the title"},
		flaws,
		Field{ID: "lproduct", Name: "product", Label: "Package", Placeholder: "openssh", InputClass: "mono", Plain: true, Autocomplete: "off"},
		Field{ID: "ltag", Name: "tag", Label: "Tag", MaxLength: core.MaxTagLength, Autocomplete: "off"},
		Field{ID: "ltechnique", Name: "technique", Label: "Technique", Placeholder: "T1068", InputClass: "mono", Plain: true, Autocomplete: "off"},
		Field{ID: "lword", Name: "word", Label: "The word", MaxLength: core.MaxHandling, Autocomplete: "off"},
		Field{ID: "lreview", Name: "review", Label: "Read it again on", Type: "date"})
	for _, h := range []core.Handling{core.TLPAmberStrict, core.TLPAmber, core.TLPGreen, core.TLPClear} {
		page.Handling = append(page.Handling, form.Choice("handling", string(h), string(h), handlingSays[h], false))
	}
	page.Handling = append(page.Handling, form.Choice("handling", "none", "No label", "It stays in the console", true))
	for _, id := range []string{"lowner", "lsummary", "lword", "lreview"} {
		page.More = page.More || form.Error(id) != ""
	}
	return s.Render(w, r, status, "settings-link", titleOf(form, page.Title), page)
}

// linkInput reads the form. Several flaws make several links.
func linkInput(form *Form) ([]core.OwnReportInput, error) {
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

func (s *Server) linkSave(w http.ResponseWriter, r *Request, id string) error {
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
		if !form.Rebase(linkValues(x), linkShared(x)) {
			return s.linkForm(w, r, http.StatusConflict, form, id)
		}
	}
	in, err := linkInput(form)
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
		return s.linkForm(w, r, statusOf(err), form, id)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The link is saved", Text: "It stands wherever " + core.Visible(saved[0].Target, 100) + " is."}
	if n := len(saved); n > 1 {
		f.Lead, f.Text = num(n)+" links are saved", "One for each CVE."
	}
	return s.Done(w, r, "/settings/content/links", f)
}

func (s *Server) linkCreate(w http.ResponseWriter, r *Request) error {
	return s.linkSave(w, r, "")
}

func (s *Server) linkChange(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	return s.linkSave(w, r, id)
}

func (s *Server) linkDelete(w http.ResponseWriter, r *Request) error {
	x, err := s.linkOf(r)
	if err != nil {
		return err
	}
	if _, err := s.opts.Services.OwnReports.Delete(r.Context(), r.Principal, []string{x.ID}); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/content/links", Flash{Lead: "The link is deleted"})
}

// ---------- import ----------

// linkImportPage is the data of settings-links-import.html.
type linkImportPage struct {
	Form        *Form
	File, Lines Field
	Columns     string
	// Head is "" before a file was read. Text is the file, for the button that stores it.
	Head, Text, Store, Ignored string
	Rows                       []linkImportRow
	Good                       int
	Cut                        bool
}

func (linkImportPage) Place() string { return "/settings/content" }
func (linkImportPage) Alone() bool   { return true }

type linkImportRow struct {
	Line             int
	Title, For, What string
	Bad              bool
}

func (s *Server) linkImport(w http.ResponseWriter, r *Request) error {
	return s.linkImportForm(w, r, http.StatusOK, NewForm(nil), nil, "")
}

func (s *Server) linkImportForm(w http.ResponseWriter, r *Request, status int, form *Form, preview *core.OwnReportImport, text string) error {
	form.Name("csv", "file", "the file")
	page := linkImportPage{Form: form, Columns: strings.Join(core.OwnReportColumns(), ", "), Text: text,
		File:  form.Field(Field{ID: "csv", Label: "CSV file", Type: "file", Accept: ".csv,text/csv"}),
		Lines: form.Field(Field{ID: "lines", Label: "Or its lines", Type: "area", Rows: 5, InputClass: "mono", Plain: true})}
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
		page.Store = "Save " + count(preview.Good, "link", "links")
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
			row := linkImportRow{Line: l.Line, Title: core.Visible(l.Input.Title, core.MaxLinkTitle), For: core.Visible(l.Input.Target, 100), Bad: bad, What: "New"}
			if l.Input.TargetKind != core.LinkCVE {
				row.For = sentence(string(l.Input.TargetKind)) + " " + row.For
			}
			if l.Updates {
				row.What = "Changes one that is there"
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
	return s.Render(w, r, status, "settings-links-import", titleOf(form, "Add links from a list"), page)
}

func (s *Server) linkImportPost(w http.ResponseWriter, r *Request) error {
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
	form.Lead = "Nothing was saved."
	if len(bytes.TrimSpace(data)) == 0 {
		form.Refuse(core.Invalidf("file", "Choose a file, or paste its lines."))
		return s.linkImportForm(w, r, http.StatusBadRequest, form, nil, "")
	}
	if form.Is("do", "store") {
		n, err := s.opts.Services.OwnReports.Import(r.Context(), r.Principal, bytes.NewReader(data), true)
		if form.Refuse(err) {
			return s.linkImportForm(w, r, statusOf(err), form, nil, "")
		}
		if err != nil {
			return err
		}
		return s.Done(w, r, "/settings/content/links", Flash{Lead: count(n, "link is", "links are") + " saved"})
	}
	preview, err := s.opts.Services.OwnReports.PreviewImport(r.Context(), r.Principal, bytes.NewReader(data))
	if form.Refuse(err) {
		return s.linkImportForm(w, r, statusOf(err), form, nil, "")
	}
	if err != nil {
		return err
	}
	return s.linkImportForm(w, r, http.StatusOK, form, &preview, string(data))
}
