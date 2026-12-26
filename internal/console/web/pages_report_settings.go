package web

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"provaset/internal/console/core"
)

// Settings, Reports and mail: who may get a report as a file, how long reports
// stay, and the usual label of the links to own reports.

// reportSettingsPage is the data of pages/report-settings.html.
type reportSettingsPage struct {
	Form   *Form
	Fields map[string]Field
	// Days is how long a report stays, as the configuration says. 0 leaves the
	// sentence out.
	Days int
	// Links is set when the console has links to own reports to label.
	Links bool
}

func (s *Server) reportSettings(w http.ResponseWriter, r *Request) error {
	return s.reportSettingsForm(w, r, http.StatusOK, nil)
}

// reportSettingsForm shows the settings. form is nil for the stored ones.
func (s *Server) reportSettingsForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	stored, has, err := s.reportValues(r)
	if err != nil {
		return err
	}
	if form == nil {
		form = NewForm(maps.Clone(stored)).Stored(stored, reportShared)
	}
	form.Name("dom", "attachment_domains", "the domains")
	form.Name("rfrom", "from", "the name")
	form.Name("rlabel", "handling", "the label")
	labels := []Option{{Value: "", Text: "No label"}}
	for _, h := range core.Handlings() {
		labels = append(labels, Option{Value: string(h), Text: string(h)})
	}
	if x := form.Get("label"); x != "" && !core.Handling(x).MayLeave(core.TLPAmberStrict) {
		labels = append(labels, Option{Value: x, Text: core.Visible(x, core.MaxHandling)}) // a word of the organisation, set through the API
	}
	page := reportSettingsPage{Form: form, Days: s.opts.ReportDays, Links: has, Fields: fieldsOf(form,
		Field{ID: "dom", Label: "Allowed domains", Plain: true, Hint: "Separated by commas. Leave it empty to allow links only. At most 10 MB for each mail."},
		Field{ID: "rlabel", Name: "label", Label: "Handling", Type: "select", Options: labels, Hint: "For a link that names no label."},
		Field{ID: "rfrom", Name: "from", Label: "Who adds them", MaxLength: core.MaxTeamName, Autocomplete: "off", Hint: "This name stands beside the links on a finding."})}
	return s.Render(w, r, status, "report-settings", titleOf(form, "Reports and mail"), page)
}

// reportValues are the stored settings as the form has them. links is false when this
// console has no links to own reports.
func (s *Server) reportValues(r *Request) (stored url.Values, links bool, err error) {
	own, err := s.opts.Services.OwnReports.Settings(r.Context(), r.Principal)
	if links = err == nil; err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, false, err
	}
	in, err := s.opts.Services.Reports.Settings(r.Context(), r.Principal)
	if err != nil && !errors.Is(err, core.ErrNotImplemented) {
		return nil, false, err
	}
	return url.Values{"dom": {strings.Join(in.AttachmentDomains, ", ")}, "from": {own.From}, "label": {string(own.Handling)}}, links, nil
}

var reportShared = []Shared{{Key: "dom", Words: "the domains"}, {Key: "from", ID: "rfrom", Words: "the name"}, {Key: "label", ID: "rlabel", Words: "the label"}}

func (s *Server) reportSettingsSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	stored, _, err := s.reportValues(r)
	if err != nil {
		return err
	}
	if !form.Rebase(stored, reportShared) {
		return s.reportSettingsForm(w, r, http.StatusConflict, form)
	}
	in := core.ReportSettings{AttachmentDomains: []string{}}
	for _, d := range strings.FieldsFunc(strings.ToLower(form.Get("dom")), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' }) {
		in.AttachmentDomains = append(in.AttachmentDomains, strings.TrimPrefix(d, "@"))
	}
	// Both parts are checked before one of them is stored.
	both := form.Values.Has("label") || form.Values.Has("from")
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
		return s.reportSettingsForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "The changes are saved.", Text: "Reports can go as a file to " + strings.Join(in.AttachmentDomains, ", ") + "."}
	if len(in.AttachmentDomains) == 0 {
		f.Text = "Reports go out as a link only."
	}
	return s.Done(w, r, "/settings/reports", f)
}
