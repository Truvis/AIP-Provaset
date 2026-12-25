package web

import (
	"io"
	"net/http"
	"slices"
	"time"

	"provaset/internal/console/core"
)

// exportTime is how long an export may take to be written. The normal limit
// of an answer is shorter.
const exportTime = 15 * time.Minute

// exportTypes are the content types of an export.
var exportTypes = map[core.ExportFormat]string{
	core.ExportCSV:  "text/csv; charset=utf-8",
	core.ExportXLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	core.ExportJSON: "application/json",
}

// lazyFile writes the headers of a file with its first byte, so that an error
// before it still becomes an error page.
type lazyFile struct {
	w           http.ResponseWriter
	contentType string
	name        string
	started     bool
}

func (f *lazyFile) Write(p []byte) (int, error) {
	f.start()
	return f.w.Write(p)
}

func (f *lazyFile) start() {
	if f.started {
		return
	}
	f.started = true
	h := f.w.Header()
	h.Set("Content-Type", f.contentType)
	// The name is made here and never from outside, so it needs no quoting.
	h.Set("Content-Disposition", `attachment; filename="`+f.name+`"`)
	f.w.WriteHeader(http.StatusOK)
}

// findingExport streams every finding that a filter leaves, for the page and
// for the API. The address is that of the list with "format".
func (s *Server) findingExport(w http.ResponseWriter, r *Request) error {
	q := r.URL.Query()
	format := core.ExportFormat(q.Get("format"))
	if format == "" {
		format = core.ExportCSV
	}
	contentType := exportTypes[format]
	if contentType == "" {
		return core.Invalidf("format", "An export is csv, xlsx or json.")
	}
	columns := slices.Clone(q["columns"])
	delete(q, "format")
	f, err := core.ParseFindingFilter(q, core.PageParameters()...)
	if err != nil {
		return err
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(exportTime)); err != nil {
		s.log.Debug("the time of an export could not be extended", "error", err) // a test has no connection
	}
	out := &lazyFile{w: w, contentType: contentType, name: "provaset-findings-" + r.Now.UTC().Format(time.DateOnly) + "." + string(format)}
	if _, err := s.opts.Services.Findings.Export(r.Context(), r.Principal, f, core.ExportOptions{Format: format, Columns: columns}, io.Writer(out)); err != nil {
		return err
	}
	out.start() // an export without a row is a file too
	return nil
}
