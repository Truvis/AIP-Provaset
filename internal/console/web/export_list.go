package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// exportFile is a list as a file: which one it is, its columns and one row of
// it. The findings have an export of their own in the service, because theirs
// can have millions of rows and is read from one state of the database.
type exportFile[T any] struct {
	name, sheet string
	format      core.ExportFormat
	action      core.Action
	filter      string // for the audit log and the file
	columns     []string
	list        func(ctx context.Context, p core.Page) (core.List[T], error)
	row         func(T) []any
}

// exportQuery reads the format and leaves the query of the list, without the
// place in it.
func exportQuery(r *Request) (core.ExportFormat, url.Values, error) {
	q := r.URL.Query()
	format := core.ExportFormat(q.Get("format"))
	if format == "" {
		format = core.ExportCSV
	}
	if exportTypes[format] == "" {
		return "", nil, core.Invalidf("format", "An export is csv, xlsx or json.")
	}
	for _, name := range core.PageParameters() {
		delete(q, name)
	}
	delete(q, "format")
	return format, q, nil
}

// rowsWriter writes one format row by row.
type rowsWriter struct {
	row   func(cells []any) error
	close func(rows int) error
}

// exportList reads page after page and writes each row as it comes. Nothing
// limits the number of rows. The export is in the audit log before the first
// row leaves.
func exportList[T any](s *Server, w http.ResponseWriter, r *Request, x exportFile[T]) error {
	page := core.Page{Limit: core.MaxPageSize}
	list, err := x.list(r.Context(), page)
	if err != nil {
		return err
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(exportTime)); err != nil {
		s.log.Debug("the time of an export could not be extended", "error", err) // a test has no connection
	}
	entry := r.Principal.Entry(r.Now, x.action, core.Object{Kind: "export", Name: x.name})
	entry.Details = map[string]string{"format": string(x.format), "filter": x.filter}
	if err := s.opts.Services.Audit.Record(r.Context(), entry); err != nil {
		return err
	}
	file := &lazyFile{w: w, contentType: exportTypes[x.format], name: "provaset-" + x.name + "-" + r.Now.UTC().Format(time.DateOnly) + "." + string(x.format)}
	out, err := x.writer(file, r.Now)
	if err != nil {
		return err
	}
	rows := 0
	for {
		for _, item := range list.Items {
			if err := out.row(x.row(item)); err != nil {
				return err
			}
			rows++
		}
		if page.Cursor = list.Next; page.Cursor == "" {
			break
		}
		if list, err = x.list(r.Context(), page); err != nil {
			return err
		}
	}
	if err := out.close(rows); err != nil {
		return err
	}
	file.start() // an export without a row is a file too
	return nil
}

func (x exportFile[T]) writer(w io.Writer, now time.Time) (rowsWriter, error) {
	table := func(t core.TableWriter, err error) (rowsWriter, error) {
		if err != nil {
			return rowsWriter{}, err
		}
		return rowsWriter{row: func(cells []any) error { return t.Row(cells...) }, close: func(int) error { return t.Close() }}, nil
	}
	switch x.format {
	case core.ExportCSV:
		return table(core.NewCSV(w, x.columns))
	case core.ExportXLSX:
		book := core.NewWorkbook(w)
		out, err := table(book.Sheet(x.sheet, x.columns))
		end := out.close
		// How many rows there are is known at the end, so the sheet that says it
		// comes last.
		out.close = func(rows int) error {
			if err := end(rows); err != nil {
				return err
			}
			about, err := book.Sheet("About", []string{"what", "value"})
			if err != nil {
				return err
			}
			for _, line := range [][]any{{"rows", rows}, {"written at (UTC)", now}, {"filter", x.filter}} {
				if err := about.Row(line...); err != nil {
					return err
				}
			}
			if err := about.Close(); err != nil {
				return err
			}
			return book.Close()
		}
		return out, err
	}
	return x.json(w, now)
}

// json writes {"items": [...], "about": {...}} with one item on each line.
func (x exportFile[T]) json(w io.Writer, now time.Time) (rowsWriter, error) {
	if _, err := io.WriteString(w, `{"items": [`); err != nil {
		return rowsWriter{}, err
	}
	first := true
	return rowsWriter{
		row: func(cells []any) error {
			var line strings.Builder
			if !first {
				line.WriteByte(',')
			}
			first = false
			line.WriteString("\n{")
			for i, v := range cells {
				if t, ok := v.(time.Time); ok && t.IsZero() {
					v = nil
				}
				value, err := json.Marshal(v)
				if err != nil {
					return err
				}
				if i > 0 {
					line.WriteString(", ")
				}
				fmt.Fprintf(&line, "%q: %s", x.columns[i], value)
			}
			line.WriteByte('}')
			_, err := io.WriteString(w, line.String())
			return err
		},
		close: func(rows int) error {
			about, err := json.Marshal(map[string]any{"rows": rows, "at": now.UTC(), "filter": x.filter})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(w, "\n], \"about\": %s}\n", about)
			return err
		},
	}, nil
}
