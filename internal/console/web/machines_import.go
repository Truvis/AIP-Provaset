package web

import (
	"bytes"
	"cmp"
	"io"
	"net/http"
	"net/url"
	"strings"

	"provaset/internal/console/core"
)

// Adding many machines from a list: a file, or lines that somebody pastes. The next page shows
// every line and what is wrong with it, and nothing is stored before somebody says so.

// importPage is the data of areas/machines/machine-import.html.
type importPage struct {
	Form  *Form
	File  Field
	Lines Field
	Key   *Field
	Tag   Field
}

func (importPage) Place() string { return "/machines" }

// importPreviewPage is the data of areas/machines/machine-import-check.html. The list goes
// along in the form.
type importPreviewPage struct {
	Title, Sub string
	// Rows are the lines, those with a problem first. More is how many are not shown.
	Rows      []importRow
	More      int
	Good, Bad int
	Note      string
	Button    string
	Kept      []Hidden
}

func (importPreviewPage) Place() string { return "/machines" }

type importRow struct {
	Line                 int
	Name, Address, Owner string
	Sub                  string
	Problem              string
}

// importRows is how many lines the preview shows.
const importRows = 200

func (s *Server) machineImport(w http.ResponseWriter, r *Request) error {
	return s.importForm(w, r, http.StatusOK, NewForm(nil))
}

func (s *Server) importForm(w http.ResponseWriter, r *Request, status int, form *Form) error {
	keys, err := s.credentialList(r.Context(), r)
	if err != nil {
		return err
	}
	form.Name("csv", "csv", "the file")
	form.Name("lines", "lines", "the lines")
	form.Name("dkey", "credential", "the login")
	form.Name("dtag", "tag", "the tag")
	page := importPage{Form: form, Lines: form.Field(Field{ID: "lines", Label: "Or paste it", Type: "area", Rows: 5, Plain: true, Placeholder: "shop-03,10.20.0.73,Web,shop"}),
		File: form.Field(Field{ID: "csv", Label: "File", Type: "file", Accept: ".csv,text/csv"}), Tag: form.Field(Field{ID: "dtag", Label: "Tag for all of them", MaxLength: core.MaxTagLength})}
	if len(keys) > 0 {
		f := form.Field(Field{ID: "dkey", Label: "Login", Type: "select", Options: append(keyOptions(keys), Option{Value: "none", Text: "Choose it later"})})
		page.Key = &f
	}
	title := "Add from a list"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machine-import", title, page)
}

// importColumns stand in front of a list without a first line that names them.
const importColumns = "name,address,owner,tags\n"

// withColumns puts the names of the columns in front of lines that do not have them. bare is
// true then, and every number of a line is one too high.
func withColumns(data []byte) (out []byte, bare bool) {
	first, _, _ := bytes.Cut(bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))), []byte("\n"))
	for name := range strings.SplitSeq(string(first), ",") {
		if strings.EqualFold(strings.Trim(strings.TrimSpace(name), `"`), "address") {
			return data, false
		}
	}
	// A first line that is no machine is one with names that nobody knows: "Host,IP,Team".
	if _, second, _ := strings.Cut(string(first), ","); !strings.ContainsAny(strings.SplitN(second, ",", 2)[0], ".:") {
		return data, false
	}
	return append([]byte(importColumns), bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))...), true
}

// importInput reads the form of an import: a file, or lines that were pasted
// or carried along from the preview.
func importInput(r *Request) (*Form, []byte, core.ImportOptions, error) {
	var opts core.ImportOptions
	if err := r.ParseMultipartForm(ImportMaxBody); err != nil && err != http.ErrNotMultipart {
		return nil, nil, opts, badForm(err)
	}
	if err := r.ParseForm(); err != nil {
		return nil, nil, opts, badForm(err)
	}
	form := NewForm(url.Values{})
	for name, v := range r.PostForm {
		form.Values[name] = v
	}
	if r.MultipartForm != nil {
		for name, v := range r.MultipartForm.Value {
			form.Values[name] = v
		}
	}
	data := []byte(form.Values.Get("lines"))
	if file, _, err := r.FormFile("csv"); err == nil {
		defer file.Close()
		read, err := io.ReadAll(file)
		if err != nil {
			return nil, nil, opts, badForm(err)
		}
		if len(read) > 0 {
			data = read
		}
	}
	if key := form.Get("dkey"); key != "none" {
		opts.CredentialID = key
	}
	opts.Tag = form.Get("dtag")
	return form, data, opts, nil
}

// machineImportPost shows the preview, or stores the machines, or writes the
// lines that have a problem into a file.
func (s *Server) machineImportPost(w http.ResponseWriter, r *Request) error {
	form, data, opts, err := importInput(r)
	if err != nil {
		return err
	}
	ctx, p, machines := r.Context(), r.Principal, s.opts.Services.Machines
	form.Lead = "Nothing was stored."
	if len(bytes.TrimSpace(data)) == 0 {
		form.Refuse(core.Invalidf("csv", "Choose a file, or paste the lines."))
		return s.importForm(w, r, http.StatusBadRequest, form)
	}
	data, bare := withColumns(data)
	if form.Get("do") == "store" {
		opts.SkipBad, opts.Expect = form.Is("skip", "yes"), number(form.Get("expect"), 0, core.MaxImportMachines)
		n, err := machines.Import(ctx, p, bytes.NewReader(data), opts)
		if e := core.AsError(err); e != nil && (e.Code == core.CodeInvalid || e.Code == core.CodeConflict) {
			form.Refuse(core.Invalidf("csv", "%s", e.Message))
			return s.importForm(w, r, http.StatusBadRequest, form)
		}
		if err != nil {
			return err
		}
		return s.Done(w, r, "/settings/logins/host-keys", Flash{Lead: plural(n, "1 machine was added", "%s machines were added"), Text: "Compare their keys next. Nothing is scanned before."})
	}
	preview, err := machines.PreviewImport(ctx, p, bytes.NewReader(data), opts)
	if form.Refuse(err) {
		return s.importForm(w, r, http.StatusBadRequest, form)
	}
	if err != nil {
		return err
	}
	if form.Get("do") == "problems" {
		return s.importProblems(w, r, preview)
	}
	page := importPreviewPage{Good: preview.Good, Bad: preview.Bad, Kept: []Hidden{{"lines", string(data)}, {"dkey", form.Get("dkey")}, {"dtag", opts.Tag}}}
	shown := 0
	for _, good := range []bool{false, true} {
		for _, l := range preview.Lines {
			if (len(l.Problems) == 0) != good {
				continue
			}
			if shown++; shown > importRows {
				continue
			}
			x := importRow{Line: l.Line - btoi(bare), Name: core.Visible(cmp.Or(strings.TrimSpace(l.Input.Name), l.Input.Address), 100), Address: core.Visible(l.Input.Address, 100), Owner: core.Visible(l.Input.Owner, 60), Sub: importedAbout(l.Input)}
			if !good {
				var all []string
				for _, y := range l.Problems {
					all = append(all, core.Visible(y.Message, 300))
				}
				x.Problem = strings.Join(all, " ")
			}
			page.Rows = append(page.Rows, x)
		}
	}
	page.More = len(preview.Lines) - len(page.Rows)
	page.Title = "Add " + count(preview.Good, "machine", "machines")
	if page.Button = page.Title; preview.Good == 0 {
		page.Title = "No line can be added"
	}
	if page.Sub = count(len(preview.Lines), "line", "lines"); preview.Bad > 0 {
		page.Sub += ", " + plural(preview.Bad, "1 is left out", "%s are left out")
		page.Kept = append(page.Kept, Hidden{"skip", "yes"})
	}
	page.Kept = append(page.Kept, Hidden{"expect", itoa(preview.Good)})
	if len(preview.Ignored) > 0 {
		var names []string
		for _, x := range preview.Ignored {
			names = append(names, core.Visible(x, 40))
		}
		page.Note = plural(len(names), "One column is not known: ", "%s columns are not known: ") + someNames(names, 5)
	}
	return s.Render(w, r, http.StatusOK, "machine-import-check", page.Title, page)
}

// importedAbout says what a line sets beside the usual: nobody reads "normal" and "not
// known" on every line.
func importedAbout(in core.NewMachine) string {
	var parts []string
	for _, t := range in.Tags {
		if t = strings.TrimSpace(t); t != "" {
			parts = append(parts, core.Visible(t, 40))
		}
	}
	if in.Importance != "" && in.Importance != core.ImportanceNormal {
		parts = append(parts, importanceLabel(in.Importance)+" importance")
	}
	switch in.Internet {
	case core.ReachYes:
		parts = append(parts, "reachable from the internet")
	case core.ReachNo:
		parts = append(parts, "inside only")
	}
	return strings.Join(parts, ", ")
}

// importProblems writes the lines that have a problem into a file, so that
// they can be corrected.
func (s *Server) importProblems(w http.ResponseWriter, r *Request, preview core.ImportPreview) error {
	out := &lazyFile{w: w, contentType: exportTypes[core.ExportCSV], name: "machines-import-problems.csv"}
	t, err := core.NewCSV(out, []string{"line", "name", "address", "problem"})
	if err != nil {
		return ignoreWrite(err)
	}
	for _, l := range preview.Lines {
		var problems []string
		for _, x := range l.Problems {
			problems = append(problems, x.Message)
		}
		if len(problems) > 0 {
			if err := t.Row(l.Line, l.Input.Name, l.Input.Address, strings.Join(problems, " ")); err != nil {
				return ignoreWrite(err)
			}
		}
	}
	return ignoreWrite(t.Close())
}

// importTemplate is an empty file with the columns.
func (s *Server) importTemplate(w http.ResponseWriter, _ *Request) error {
	out := &lazyFile{w: w, contentType: exportTypes[core.ExportCSV], name: "machines-import-template.csv"}
	_, err := io.WriteString(out, strings.Join(core.ImportColumns(), ",")+"\r\n")
	return ignoreWrite(err)
}
