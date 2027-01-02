package web

import (
	"cmp"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"provaset/internal/console/core"
)

// Report brands: logo, colour and the lines of whoever sends a report. Beside them stands
// what an admin decides for all reports: the mark on each page, how long they stay, and
// whether a file may go out by mail.

// brandsPage is the data of areas/reports/settings-brands.html.
type brandsPage struct {
	Brands []brandLine
	Form   *Form // what an admin decides, nil for the others
	Mark   Field
	Keep   Field
	Paper  Field
	Mail   Field
	// Label and From are what a link to an own report has when nobody writes anything else.
	// Links is set when this console has such links.
	Links       bool
	Label, From Field
}

type brandLine struct{ Name, Href, Used, Made, Logo string }

// brandPage is the data of areas/reports/settings-brand.html.
type brandPage struct {
	Form    *Form
	New     bool
	Head    string
	Action  string
	Fields  map[string]Field
	Colour  Field
	Darker  string
	HasLogo bool
	NoLogo  bool
	Hide    bool
	Default bool
	More    bool
	Preview *previewPart
	Stop    string
}

func (s *Server) brandList(w http.ResponseWriter, r *Request) error {
	return s.brandsForm(w, r, http.StatusOK, nil)
}

var reportShared = []Shared{{Key: "mark", Words: "the mark"}, {Key: "paper", Words: "the paper"}, {Key: "keep", Words: "how long reports stay"}, {Key: "dom", Words: "the mail domains"}, {Key: "from", ID: "rfrom", Words: "the name"}, {Key: "label", ID: "rlabel", Words: "the label"}}

// reportValues are what an admin has decided, as the form has it.
func (s *Server) reportValues(r *Request) (stored url.Values, in core.ReportSettings, links bool, err error) {
	own, err := s.opts.Services.OwnReports.Settings(r.Context(), r.Principal)
	if links = err == nil; err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, in, false, err
	}
	in, err = s.opts.Services.Reports.Settings(r.Context(), r.Principal)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, in, false, err
	}
	mark := in.Mark
	if mark == "" {
		mark = core.StampInternal
	}
	return url.Values{"mark": {mark}, "paper": {string(cmp.Or(in.PageSize, core.PageA4))}, "keep": {strconv.Itoa(in.KeepDays)}, "dom": {strings.Join(in.AttachmentDomains, ", ")}, "from": {own.From}, "label": {string(own.Handling)}}, in, links, nil
}

func (s *Server) brandsForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	var page brandsPage
	brands, err := s.allBrands(r)
	if err != nil {
		return err
	}
	templates, err := s.allTemplates(r)
	if err != nil {
		return err
	}
	plans, err := s.allPlans(r)
	if err != nil {
		return err
	}
	for _, b := range brands {
		n, m := 0, 0
		for _, t := range templates {
			n += map[bool]int{true: 1}[t.Definition.BrandID == b.ID]
		}
		for _, x := range plans {
			m += map[bool]int{true: 1}[x.Definition.BrandID == b.ID]
		}
		var used []string
		if b.Default {
			used = append(used, "new reports")
		}
		if b.Tag != "" {
			used = append(used, "machines with the tag "+core.Visible(b.Tag, 40))
		}
		if n > 0 {
			used = append(used, count(n, "template", "templates"))
		}
		if m > 0 {
			used = append(used, count(m, "plan", "plans"))
		}
		line := brandLine{Name: core.Visible(b.Name, 100), Href: "/settings/reports/brands/" + b.ID, Used: sentence(andMore(used, 4)), Made: day(r.Now, b.CreatedAt)}
		if b.LogoType != "" {
			line.Logo = "/settings/reports/brands/logo/" + b.ID
		}
		page.Brands = append(page.Brands, line)
	}
	if r.Principal.Roles.Has(core.RoleAdmin) {
		stored, in, links, err := s.reportValues(r)
		if err != nil {
			return err
		}
		if form == nil {
			form = NewForm(maps.Clone(stored)).Stored(stored, reportShared)
		}
		form.Name("mark", "mark", "the mark")
		form.Name("paper", "page_size", "the paper")
		form.Name("keep", "keep_days", "how long reports stay")
		form.Name("dom", "attachment_domains", "the mail domains")
		keep := []Option{{Value: "365", Text: "One year"}, {Value: "730", Text: "Two years"}, {Value: strconv.Itoa(core.KeepForEver), Text: "For ever"}}
		if in.KeepDays == 0 { // what the configuration says, until somebody chooses
			keep = append([]Option{{Value: "0", Text: keepWords(s.opts.ReportDays)}}, keep...)
		}
		form.Name("rfrom", "from", "the name")
		form.Name("rlabel", "handling", "the label")
		labels := []Option{{Value: "", Text: "No label"}}
		for _, h := range core.Handlings() {
			labels = append(labels, Option{Value: string(h), Text: string(h)})
		}
		if x := form.Get("label"); x != "" && !core.Handling(x).MayLeave(core.TLPAmberStrict) {
			labels = append(labels, Option{Value: x, Text: core.Visible(x, core.MaxHandling)}) // a word of the organisation, set through the API
		}
		page.Links = links
		page.Label = form.Field(Field{ID: "rlabel", Name: "label", Label: "Label", Type: "select", Options: labels})
		page.From = form.Field(Field{ID: "rfrom", Name: "from", Label: "Who adds them"})
		page.Form = form
		page.Mark = form.Field(Field{ID: "mark", Label: "Mark of new reports", Type: "select", Options: []Option{{Value: core.StampInternal, Text: core.StampInternal}, {Value: core.StampConfidential, Text: core.StampConfidential}, {Value: core.StampNone, Text: core.StampNone}}})
		page.Paper = form.Field(Field{ID: "paper", Label: "Paper", Type: "select", Options: []Option{{Value: string(core.PageA4), Text: "A4"}, {Value: string(core.PageLetter), Text: "Letter"}}})
		page.Keep = form.Field(Field{ID: "keep", Label: "Keep reports", Type: "select", Options: keep})
		page.Mail = form.Field(Field{ID: "dom", Label: "Files by mail may go to", Plain: true, Placeholder: "example.com"})
	}
	title := "Report brands"
	if form != nil {
		title = titleOf(form, title)
	}
	return s.Render(w, r, status, "settings-brands", title, page)
}

// keepWords is a number of days as people say it.
func keepWords(days int) string {
	switch {
	case days <= 0:
		return "As configured"
	case days%365 == 0:
		return count(days/365, "year", "years")
	}
	return count(days, "day", "days")
}

// reportSettingsSave stores what an admin decides about all reports.
func (s *Server) reportSettingsSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	stored, in, links, err := s.reportValues(r)
	if err != nil {
		return err
	}
	form.Lead = "Nothing was saved."
	if !form.Rebase(stored, reportShared) {
		return s.brandsForm(w, r, http.StatusConflict, form)
	}
	in.Mark, in.KeepDays, in.AttachmentDomains = form.Get("mark"), number(form.Get("keep"), 0, core.KeepForEver), []string{}
	if paper := core.PageSize(form.Get("paper")); paper != "" && (in.PageSize != "" || paper != core.PageA4) { // nobody has chosen A4 by leaving it there
		in.PageSize = paper
	}
	for _, d := range strings.FieldsFunc(strings.ToLower(form.Get("dom")), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' }) {
		in.AttachmentDomains = append(in.AttachmentDomains, strings.TrimPrefix(d, "@"))
	}
	// Both parts are checked before one of them is stored.
	both := links && (form.Values.Has("label") || form.Values.Has("from"))
	var problems core.Problems
	if _, wrong := core.CheckHandling(core.Handling(form.Get("label"))); wrong != nil {
		problems.Add(wrong)
	}
	if from := form.Get("from"); utf8.RuneCountInString(from) > core.MaxTeamName || core.Visible(from, 0) != from {
		problems.Addf("from", "The name is one line of at most %d visible characters.", core.MaxTeamName)
	}
	if err = problems.Err(); err == nil {
		err = s.opts.Services.Reports.SaveSettings(r.Context(), r.Principal, in)
	}
	if err == nil && both {
		_, err = s.opts.Services.OwnReports.SaveSettings(r.Context(), r.Principal, core.OwnReportSettings{From: form.Get("from"), Handling: core.Handling(form.Get("label"))})
	}
	if form.Refuse(err) {
		return s.brandsForm(w, r, http.StatusUnprocessableEntity, form)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/reports/brands", Flash{Lead: "Saved"})
}

// ---------- one brand ----------

func (s *Server) brandNew(w http.ResponseWriter, r *Request) error {
	return s.brandForm(w, r, http.StatusOK, brandFormOf(core.Brand{Accent: "#0f479f"}), nil, core.Brand{}, "")
}

func (s *Server) brandOf(r *Request) (core.Brand, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Brand{}, err
	}
	return s.opts.Services.Reports.Brand(r.Context(), r.Principal, id)
}

func (s *Server) brandView(w http.ResponseWriter, r *Request) error {
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	form := brandFormOf(b)
	return s.brandForm(w, r, http.StatusOK, form.Stored(form.Values, brandShared), nil, b, "")
}

var brandShared = []Shared{{Key: "name", Words: "the name"}, {Key: "for", Words: "the line Prepared for"}, {Key: "by", Words: "the line Prepared by"}, {Key: "contact", Words: "the contact line"}, {Key: "foot", Words: "the last line"}, {Key: "colour", Words: "the colour"},
	{Key: "tag", Words: "the tag"}, {Key: "noname", Words: "whether the name of the product stands in it", Box: true}, {Key: "default", Words: "whether new reports have it", Box: true}}

func brandFormOf(b core.Brand) *Form {
	v := url.Values{"name": {b.Name}, "for": {b.PreparedFor}, "by": {b.PreparedBy}, "contact": {b.Contact}, "foot": {b.Footer}, "colour": {b.Accent}, "tag": {b.Tag}}
	if b.HideProduct {
		v.Set("noname", "1")
	}
	if b.Default {
		v.Set("default", "1")
	}
	return NewForm(v)
}

func brandFrom(form *Form, old core.Brand) core.Brand {
	b := old
	b.Name, b.PreparedFor, b.PreparedBy, b.Contact, b.Footer = form.Get("name"), form.Get("for"), form.Get("by"), form.Get("contact"), form.Get("foot")
	b.Accent, b.Tag, b.HideProduct, b.Default = strings.ToLower(form.Get("colour")), form.Get("tag"), form.Has("noname"), form.Has("default")
	return b
}

// logoOf is the picture that a form stores: nil leaves the stored one.
func logoOf(form *Form, logo []byte, old core.Brand) []byte {
	switch {
	case form.Has("nologo"):
		return []byte{}
	case len(logo) > 0:
		return logo
	case old.ID == "":
		return []byte{}
	}
	return nil
}

func (s *Server) brandForm(w http.ResponseWriter, r *Request, status int, form *Form, logo []byte, b core.Brand, stop string) error {
	s.takeTime(w)
	for _, x := range [][3]string{{"name", "name", "the name"}, {"logo", "logo", "the logo"}, {"colour", "accent", "the colour"}, {"foot", "footer", "the last line"}, {"for", "prepared_for", "the line Prepared for"}, {"by", "prepared_by", "the line Prepared by"}, {"contact", "contact", "the contact line"}, {"tag", "tag", "the tag"}} {
		form.Name(x[0], x[1], x[2])
	}
	page := brandPage{Form: form, New: b.ID == "", Head: "Add a brand", Action: "/settings/reports/brands", NoLogo: form.Has("nologo"), Hide: form.Has("noname"), Default: form.Has("default"), Stop: stop, HasLogo: b.LogoType != ""}
	if !page.New {
		page.Head, page.Action = core.Visible(b.Name, 100), "/settings/reports/brands/"+b.ID
	}
	if c, err := core.ContrastToWhite(form.Get("colour")); err == nil && c < core.MinAccentContrast {
		page.Darker = darker(form.Get("colour"))
	}
	tags, err := s.opts.Services.Machines.Tags(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	options, known := []Option{{Value: "", Text: "None"}}, form.Get("tag") == ""
	for _, t := range tags {
		options = append(options, Option{Value: t.Tag, Text: core.Visible(t.Tag, 60)})
		known = known || t.Tag == form.Get("tag")
	}
	if !known {
		options = append(options, Option{Value: form.Get("tag"), Text: core.Visible(form.Get("tag"), 60)})
	}
	page.Colour = form.Field(Field{ID: "colour", Label: "Colour", Type: "color"})
	page.Fields = fieldsOf(form, Field{ID: "name", Label: "Name", MaxLength: 100, Required: true}, Field{ID: "logo", Label: "Logo", Type: "file", Accept: "image/png,image/jpeg", Hint: "PNG or JPEG, up to 1 MB"}, Field{ID: "foot", Label: "Last line of each page", MaxLength: 200},
		Field{ID: "for", Label: "Prepared for", MaxLength: 200}, Field{ID: "by", Label: "Prepared by", MaxLength: 200}, Field{ID: "contact", Label: "Contact", MaxLength: 200}, Field{ID: "tag", Label: "For machines with the tag", Type: "select", Options: options})
	page.More = form.Has("for") || form.Has("by") || form.Has("contact") || form.Has("tag") || page.Hide
	in := brandFrom(form, b)
	shown, err := s.opts.Services.Reports.ShowBrand(r.Context(), r.Principal, core.BrandInput{Brand: in, Logo: logoOf(form, logo, b)})
	switch e := core.AsError(err); {
	case err == nil:
		page.Preview = newPreview(shown, core.FormatPDF)
		page.Preview.Count, page.Preview.Rest, page.Preview.New = "First page", "", len(logo) > 0
		if b.ID != "" && len(shown.Logo) > 0 {
			page.Preview.Logo = "/settings/reports/brands/logo/" + b.ID
		}
	case e != nil && e.Code == core.CodeInvalid:
		if form.Is("do", "preview") && !form.Refused { // say it while somebody tries
			form.Lead = "There is no preview."
			form.Refuse(err)
		}
	default:
		return err
	}
	return s.Render(w, r, status, "settings-brand", titleOf(form, page.Head), page)
}

// darker makes a colour darker, step by step, until it can be read on white.
func darker(colour string) string {
	rgb := [3]float64{}
	for i := range rgb {
		rgb[i] = float64(hexByte(colour[1+2*i : 3+2*i]))
	}
	for share := 0.98; share > 0; share -= 0.02 {
		out := "#"
		for _, c := range rgb {
			out += hexText(int(c * share))
		}
		if c, err := core.ContrastToWhite(out); err == nil && c >= core.MinAccentContrast {
			return out
		}
	}
	return "#000000"
}

const hexDigits = "0123456789abcdef"

func hexByte(s string) int {
	n := 0
	for _, c := range strings.ToLower(s) {
		n = n*16 + max(strings.IndexRune(hexDigits, c), 0)
	}
	return n
}

func hexText(n int) string { return string([]byte{hexDigits[n>>4&15], hexDigits[n&15]}) }

// brandUpload reads the form of a brand, which has a file.
func brandUpload(r *Request) (*Form, []byte, error) {
	if err := r.ParseMultipartForm(LogoMaxBody); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return nil, nil, badForm(err)
	}
	form := NewForm(r.PostForm)
	if r.MultipartForm == nil {
		return form, nil, nil
	}
	defer r.MultipartForm.RemoveAll()
	files := r.MultipartForm.File["logo"]
	if len(files) == 0 || files[0].Size == 0 {
		return form, nil, nil
	}
	f, err := files[0].Open()
	if err != nil {
		return nil, nil, badForm(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, LogoMaxBody))
	return form, data, err
}

func (s *Server) brandCreate(w http.ResponseWriter, r *Request) error {
	form, logo, err := brandUpload(r)
	if err != nil {
		return err
	}
	return s.brandSave(w, r, form, logo, core.Brand{})
}

func (s *Server) brandChange(w http.ResponseWriter, r *Request) error {
	form, logo, err := brandUpload(r)
	if err != nil {
		return err
	}
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	return s.brandSave(w, r, form, logo, b)
}

func (s *Server) brandSave(w http.ResponseWriter, r *Request, form *Form, logo []byte, old core.Brand) error {
	if form.Is("do", "preview") {
		return s.brandForm(w, r, http.StatusOK, form, logo, old, "")
	}
	form.Lead = "Nothing was saved."
	if old.ID != "" && !form.Rebase(brandFormOf(old).Values, brandShared, map[string]string{"noname": yesNo(!old.HideProduct), "default": yesNo(old.Default)}) {
		return s.brandForm(w, r, http.StatusConflict, form, nil, old, "")
	}
	b, err := s.opts.Services.Reports.SaveBrand(r.Context(), r.Principal, core.BrandInput{Brand: brandFrom(form, old), Logo: logoOf(form, logo, old)})
	if form.Refuse(taken(err, "name")) {
		return s.brandForm(w, r, statusOf(err), form, nil, old, "")
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/reports/brands", Flash{Lead: "Saved", Text: core.Visible(b.Name, 100)})
}

func (s *Server) brandDelete(w http.ResponseWriter, r *Request) error {
	b, err := s.brandOf(r)
	if err != nil {
		return err
	}
	err = s.opts.Services.Reports.DeleteBrand(r.Context(), r.Principal, b.ID)
	if errors.Is(err, core.ErrConflict) {
		form := brandFormOf(b)
		return s.brandForm(w, r, http.StatusConflict, form.Stored(form.Values, brandShared), nil, b, core.AsError(err).Message)
	}
	if err != nil {
		return err
	}
	return s.Done(w, r, "/settings/reports/brands", Flash{Lead: "Deleted", Text: core.Visible(b.Name, 100)})
}

// brandLogo sends the logo of a brand.
func (s *Server) brandLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, kind, err := s.opts.Services.Reports.BrandLogo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return sendLogo(w, data, kind)
}
