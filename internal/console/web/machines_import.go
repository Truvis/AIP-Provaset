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

// importPage is the data of pages/machines-import.html.
type importPage struct {
	Form    *Form
	File    Field
	Lines   Field
	Key     *Field
	Tag     Field
	Pasted  bool
	Most    string // machines in one file
	Example Command
}

func (importPage) Place() string { return "/machines" }

// importPreviewPage is the data of pages/machines-import-preview.html. The
// file goes along in the form, so nothing is stored before somebody says so.
type importPreviewPage struct {
	Title string
	Lead  string
	Bad   []badLine
	Good  []goodLine
	// NBad and NGood are all of them, More how many good ones the table leaves
	// out.
	NBad, NGood int
	MoreGood    int
	MoreBad     int
	Note        string
	Button      string
	File        string
	Key, Tag    string
}

func (importPreviewPage) Place() string { return "/machines" }

type badLine struct {
	Line          int
	Name, Address string
	Problem       string
	More          []string
}

type goodLine struct {
	Line               int
	Name               Host
	Address, User, Key string
	Tags               []string
	Owner, About       string
}

// importRows is how many lines of each kind the preview shows.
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
	form.Name("dkey", "credential", "the key")
	form.Name("dtag", "tag", "the tag")
	page := importPage{Form: form, Pasted: form.Has("lines"), Most: num(core.MaxImportMachines), Example: newCommand("name,address,port,user,credential,tags,owner,importance,internet\nweb-05,10.20.1.15,22,provaset,fleet,web,Web,high,yes\nweb-06,web-06.example.internal,,,,web;frankfurt,Web,,"),
		File:  form.Field(Field{ID: "csv", Label: "CSV file", Type: "file", InputClass: "file", Accept: ".csv,text/csv"}),
		Lines: form.Field(Field{ID: "lines", Label: "Lines", Type: "area", Rows: 5, InputClass: "mono", Plain: true, Hint: "The first line names the columns"}),
		Tag:   form.Field(Field{ID: "dtag", Label: "Tag for all lines", MaxLength: core.MaxTagLength, Hint: "Optional. It is added to the tags in the file"})}
	if len(keys) > 0 {
		f := form.Field(Field{ID: "dkey", Label: "SSH key", Type: "select", Options: append(keyOptions(keys), Option{Value: "none", Text: "None, choose it later"})})
		page.Key = &f
	}
	title := "Import a list of machines"
	if status != http.StatusOK {
		title = "Error: " + title
	}
	return s.Render(w, r, status, "machines-import", title, page)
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
		form.Refuse(core.Invalidf("csv", "Choose a file with the columns described beside, or paste the lines."))
		return s.importForm(w, r, http.StatusBadRequest, form)
	}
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
		return s.Done(w, r, "/host-keys", Flash{Lead: plural(n, "1 machine was added.", "%s machines were added."), Text: "Nothing is scanned before you approve the keys. Provaset asks the machines for them now, and again every hour when one does not answer."})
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
	page := importPreviewPage{NBad: preview.Bad, NGood: preview.Good, File: string(data), Key: form.Get("dkey"), Tag: opts.Tag}
	filled := opts.CredentialID != ""
	for _, l := range preview.Lines {
		name := cmp.Or(strings.TrimSpace(l.Input.Name), l.Input.Address)
		if len(l.Problems) > 0 {
			if len(page.Bad) < importRows {
				x := badLine{Line: l.Line, Name: core.Visible(name, 100), Address: core.Visible(l.Input.Address, 100), Problem: core.Visible(l.Problems[0].Message, 300)}
				for _, y := range l.Problems[1:] {
					x.More = append(x.More, core.Visible(y.Message, 300))
				}
				page.Bad = append(page.Bad, x)
			}
			continue
		}
		if len(page.Good) < importRows {
			page.Good = append(page.Good, goodLine{Line: l.Line, Name: newHost(name, ""), Address: core.Visible(l.Input.Address, 100), User: core.Visible(cmp.Or(l.Input.User, core.DefaultSSHUser), 40),
				Key: core.Visible(l.CredentialName, 60), Tags: l.Input.Tags, Owner: core.Visible(l.Input.Owner, 60), About: importedAbout(l.Input)})
		}
	}
	page.MoreBad, page.MoreGood = preview.Bad-len(page.Bad), preview.Good-len(page.Good)
	n := len(preview.Lines)
	switch {
	case preview.Bad == 0:
		page.Title, page.Lead = plural(n, "1 line, and it is ready", "%s lines, all of them ready"), "Nothing is stored yet."
		page.Button = "Add " + count(n, "machine", "machines")
	default:
		page.Title = count(n, "line", "lines") + ", " + plural(preview.Bad, "1 needs a correction", "%s need a correction")
		page.Lead = "Nothing is stored yet. Correct the file and choose it again, or leave the lines with a problem out."
		page.Button = "Add " + count(preview.Good, "machine", "machines") + ", leave " + count(preview.Bad, "line", "lines") + " out"
	}
	var notes []string
	if filled {
		notes = append(notes, "The key and the account were filled in where the line had none.")
	} else {
		notes = append(notes, "The account was filled in where the line had none.")
	}
	if len(preview.Ignored) > 0 {
		var names []string
		for _, x := range preview.Ignored {
			names = append(names, core.Visible(x, 40))
		}
		notes = append(notes, plural(len(names), "One column was left out: ", "%s columns were left out: ")+someNames(names, 5)+".")
	}
	page.Note = strings.Join(notes, " ")
	return s.Render(w, r, http.StatusOK, "machines-import-preview", "Preview of the import", page)
}

// importedAbout says what a line sets beside the usual: nobody reads "normal" and "not
// known" on every line.
func importedAbout(in core.NewMachine) string {
	var parts []string
	if in.Importance != "" && in.Importance != core.ImportanceNormal {
		parts = append(parts, importanceLabel(in.Importance)+" importance")
	}
	switch in.Internet {
	case core.ReachYes:
		parts = append(parts, "reachable from the internet")
	case core.ReachNo:
		parts = append(parts, "inside only")
	}
	return sentence(strings.Join(parts, ", "))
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
