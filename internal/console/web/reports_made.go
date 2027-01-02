package web

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"provaset/internal/console/core"
)

// The page of a report that was made: its pages, its files, who made it and from which scan,
// and who got it.

// madePage is the data of areas/reports/report.html.
type madePage struct {
	ID, Title, Sub string
	Operator       bool

	Work   *FirstScan // while it is being made
	Failed *Result

	Files   []madeFile
	More    []madeFile
	Facts   []Pair
	Sent    []sentLine
	Preview *previewPart
	Parts   []core.PackedFile // what is in an archive
	Keep    bool
	Change  string // the address that begins a report like this one
}

// sentLine is one message about a report.
type sentLine struct {
	To, When, With string
	State          Result
	Error          string
}

func (s *Server) reportOf(r *Request) (core.Report, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Report{}, err
	}
	return s.opts.Services.Reports.Get(r.Context(), r.Principal, id)
}

func (s *Server) reportView(w http.ResponseWriter, r *Request) error {
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	s.takeTime(w)
	d := x.Definition
	page := madePage{ID: x.ID, Title: core.Visible(d.Title, core.MaxReportTitle), Operator: r.Principal.Roles.Has(core.RoleOperator), Keep: x.Keep, Change: "/reports?again=" + x.ID}
	if who := x.OwnerLabel(); who != "" {
		page.Title += ", " + core.Visible(who, 100)
	}
	if label := core.ReportTypeLabel(d.Type); label != page.Title {
		page.Sub = label
	}
	switch x.State {
	case core.ReportQueued, core.ReportRunning:
		page.making(x)
	case core.ReportFailed:
		page.Failed = &Result{Tone: "bad", Icon: "alert", Lead: "This report was not made", Text: core.Visible(x.Error, 500)}
		page.Facts = []Pair{{Name: "Asked for", Text: day(r.Now, x.CreatedAt) + ", " + x.CreatedAt.UTC().Format("15:04") + " UTC"}, {Name: "By", Text: whoMade(x)}}
	default:
		if err := s.fillMade(r, &page, x); err != nil {
			return err
		}
	}
	return s.Render(w, r, http.StatusOK, "report", page.Title, page)
}

// making says how far a report is.
func (page *madePage) making(x core.Report) {
	steps := core.ReportSteps()
	page.Work = &FirstScan{Lead: "The report is being made", Percent: max(x.Step-1, 0) * 100 / len(steps)}
	if x.State == core.ReportQueued {
		page.Work.Lead = "The report waits for its turn"
	}
	for i, text := range steps {
		stage := ScanStage{"", "clock", text}
		if x.State == core.ReportRunning {
			if i+1 < x.Step {
				stage = ScanStage{"done", "check", text}
			} else if i+1 == x.Step {
				stage = ScanStage{"now", "again", text}
			}
		}
		page.Work.Stages = append(page.Work.Stages, stage)
	}
}

// whoMade names who asked for a report.
func whoMade(x core.Report) string {
	return core.Visible(cmp.Or(x.RequestedBy.DisplayName, x.RequestedBy.Name, "Somebody"), 60)
}

// fillMade adds what a finished report has.
func (s *Server) fillMade(r *Request, page *madePage, x core.Report) error {
	ctx, p, reports := r.Context(), r.Principal, s.opts.Services.Reports
	d, o := x.Definition, x.Outline
	to := "/reports/" + x.ID + "/files/"
	have := map[core.ReportFormat]core.ReportFile{}
	var made []core.ReportFormat
	for _, f := range x.Files {
		have[f.Format] = f
		made = append(made, f.Format)
	}
	for _, f := range sortedFormats(made) {
		page.Files = append(page.Files, madeFile{formatWord(f) + ", " + fileSize(have[f].Size), to + string(f)})
	}
	for _, f := range sortedFormats(core.ReportFormatsOf(d)) {
		if _, ok := have[f]; !ok {
			page.More = append(page.More, madeFile{formatWord(f), to + string(f)})
		}
	}
	by := Pair{Name: "Made by", Text: whoMade(x)}
	switch {
	case x.PlanID != "" && page.Operator:
		plan, err := reports.Plan(ctx, p, x.PlanID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if by.Text = "Sent regularly"; err == nil {
			by.Text, by.Href = core.Visible(plan.Name, 100), "/reports/plans/"+plan.ID
		}
	case x.PlanID != "" || x.Trigger == core.TriggerSchedule:
		by.Text = "Sent regularly"
	case x.Trigger == core.TriggerAPI:
		by.Text += ", through the API"
	}
	page.Facts = []Pair{by, {Name: "Made", Text: day(r.Now, x.CreatedAt) + ", " + x.CreatedAt.UTC().Format("15:04") + " UTC"}}
	if !x.From.IsZero() && !x.To.IsZero() {
		page.Facts = append(page.Facts, Pair{Name: "Time", Text: span(r.Now, x.From, lastDay(x.To))})
	}
	if o != nil {
		if !o.LastScanAt.IsZero() {
			page.Facts = append(page.Facts, Pair{Name: "Last scan", Text: day(r.Now, o.LastScanAt) + ", " + o.LastScanAt.UTC().Format("15:04") + " UTC", Href: "/scans"})
		} else {
			page.Facts = append(page.Facts, Pair{Name: "Last scan", Text: "No scan has read a machine", None: true})
		}
		machines := Pair{Name: "Machines", Text: num(o.Checked) + " of " + num(o.Machines) + " scanned", Late: o.Checked < o.Machines}
		page.Facts = append(page.Facts, machines)
		page.Parts = o.Contents
	}
	if x.ContentVersion > 0 {
		page.Facts = append(page.Facts, Pair{Name: "Content", Text: itoa(int(x.ContentVersion))})
	}
	kept := Pair{Name: "Kept until", Text: longDay(x.ExpiresAt)}
	if x.Keep || x.ExpiresAt.Sub(r.Now) > 50*365*24*time.Hour {
		kept.Text = "Somebody deletes it"
	}
	page.Facts = append(page.Facts, kept)

	sent, err := reports.Sent(ctx, p, core.SentFilter{ReportIDs: []string{x.ID}})
	if err != nil {
		return err
	}
	page.Sent = sentLines(r, sent)
	shown, err := reports.ShowMade(ctx, p, x.ID)
	if err != nil {
		if e := core.AsError(err); e == nil || e.Code != core.CodeConflict && e.Code != core.CodeNotFound {
			return err
		}
		return nil // the files are there without it
	}
	file := core.FormatPDF
	if len(d.Formats) == 1 {
		file = d.Formats[0]
	}
	page.Preview = newPreview(shown, file)
	if len(shown.Logo) > 0 {
		page.Preview.Logo = "/reports/pictures/" + x.ID
	}
	return nil
}

// reportPicture sends the logo that a report was made with, for its pages on the screen. The
// brand can have another one by now.
func (s *Server) reportPicture(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	shown, err := s.opts.Services.Reports.ShowMade(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return sendLogo(w, shown.Logo, shown.LogoType)
}

// reportLogo sends the picture that a template of version 1 has in place of a brand.
func (s *Server) reportLogo(w http.ResponseWriter, r *Request) error {
	id, err := r.PathID()
	if err != nil {
		return err
	}
	data, kind, err := s.opts.Services.Reports.Logo(r.Context(), r.Principal, id)
	if err != nil {
		return err
	}
	return sendLogo(w, data, kind)
}

// sendLogo sends a picture that the console has drawn again. Its type is one of two, whatever
// the store says.
func sendLogo(w http.ResponseWriter, data []byte, kind string) error {
	if kind != "image/png" && kind != "image/jpeg" {
		return core.NotFoundf("There is no such logo.")
	}
	w.Header().Set("Content-Type", kind)
	_, err := w.Write(data)
	return ignoreWrite(err)
}

// sentLines says for each message whether it arrived, and why not to who can do something
// about it: the answer of a mail server names addresses and machines of the inner network.
func sentLines(r *Request, list []core.ReportDelivery) (out []sentLine) {
	for _, d := range list {
		x := sentLine{To: core.Visible(d.DestinationName, 100), When: sentence(moment(r.Now, d.CreatedAt)) + " UTC", With: "A link", State: deliveryWord(d.State, d.Problem())}
		if r.Principal.Roles.Has(core.RoleOperator) {
			x.Error = core.Visible(d.LastError, 300)
		}
		if d.Attached {
			x.With = "The files"
		}
		out = append(out, x)
	}
	return out
}

// deliveryWord is one word for a message. Nobody has to guess whether it arrived.
func deliveryWord(state core.DeliveryState, problem bool) Result {
	switch {
	case problem && state == core.DeliveryDelivered:
		return Result{Tone: "wrong", Icon: "alert", Lead: "Not delivered to everybody"}
	case problem:
		return Result{Tone: "wrong", Icon: "alert", Lead: "Not delivered"}
	case state == core.DeliveryDelivered:
		return Result{Tone: "good", Icon: "check", Lead: "Delivered"}
	}
	return Result{Icon: "clock", Lead: "On its way"}
}

// reportFile hands a file out, for the page and for the API. It is always a
// download: a report carries its style inside, and the policy of the console
// allows no style inside of a page.
func (s *Server) reportFile(w http.ResponseWriter, r *Request) error {
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	format, err := r.PathFormat()
	if err != nil {
		return err
	}
	// The service makes a file that is not there yet and says its digest
	// afterwards. A receiver compares it with the one on the page.
	var b bytes.Buffer
	file, err := s.opts.Services.Reports.Download(r.Context(), r.Principal, x.ID, format, &b)
	if err != nil {
		return err
	}
	name := "provaset-report-" + x.ID + "." + string(format)
	if safeFile(file.Name) {
		name = file.Name
	}
	if file.SHA256 != "" {
		w.Header().Set("Provaset-SHA256", file.SHA256)
	}
	s.takeTime(w)
	file.Format = cmp.Or(file.Format, format)
	out := &lazyFile{w: w, contentType: file.ContentType(), name: name}
	out.start()
	_, err = out.Write(b.Bytes())
	return ignoreWrite(err)
}

// safeFile reports whether a file name can go into a header as it is.
func safeFile(name string) bool {
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return name != "" && len(name) <= 200 && name[0] != '.'
}

// reportChange keeps a report, lets it go, deletes it or makes it again.
func (s *Server) reportChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	x, err := s.reportOf(r)
	if err != nil {
		return err
	}
	ctx, p, reports, here := r.Context(), r.Principal, s.opts.Services.Reports, "/reports/"+x.ID
	switch form.Get("action") {
	case "keep":
		if err := reports.Keep(ctx, p, x.ID, true); err != nil {
			return err
		}
		return s.Done(w, r, here, Flash{Lead: "Kept until somebody deletes it"})
	case "release":
		if err := reports.Keep(ctx, p, x.ID, false); err != nil {
			return err
		}
		return s.Done(w, r, here, Flash{Lead: "Kept until " + longDay(x.ExpiresAt)})
	case "delete":
		if err := reports.Delete(ctx, p, x.ID); err != nil {
			return err
		}
		return s.Done(w, r, "/reports", Flash{Lead: "Deleted", Text: core.Visible(x.Definition.Title, 200)})
	case "again":
		made, err := reports.Create(ctx, p, x.Definition.Modern())
		if e := core.AsError(err); e != nil && e.Code == core.CodeInvalid {
			SeeOther(w, r, "/reports?again="+x.ID) // the form says what is not there any more
			return nil
		}
		if err != nil {
			return err
		}
		return s.reportsMade(w, r, made)
	}
	return core.Invalidf("action", "Choose what to do with the report.")
}

// waitForReport gives a small report the time to be finished, so that its page opens with
// its files. It returns after a second in any case.
func (s *Server) waitForReport(ctx context.Context, p core.Principal, id string) {
	ctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	for {
		x, err := s.opts.Services.Reports.Get(ctx, p, id)
		if err != nil || x.State == core.ReportReady || x.State == core.ReportFailed {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(80 * time.Millisecond):
		}
	}
}
