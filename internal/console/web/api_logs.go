package web

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

func (s *Server) apiLogs(r *Request) (any, error) {
	f, err := core.ParseLogFilter(r.URL.Query(), core.PageParameters()...)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.List(r.Context(), r.Principal, f, r.Page())
}

func (s *Server) apiLogGroups(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseLogFilter(q, "group")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Groups(r.Context(), r.Principal, f, core.LogGroupBy(q.Get("group")))
}

func (s *Server) apiLogSettings(r *Request) (any, error) {
	return s.opts.Services.Logs.Settings(r.Context(), r.Principal)
}

// LogLevelBody sets the usual level of the logs.
type LogLevelBody struct {
	Level core.LogLevel `json:"level"`
}

func (s *Server) apiSetLogLevel(r *Request) (any, error) {
	var in LogLevelBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.SetLevel(r.Context(), r.Principal, in.Level)
}

// EverythingBody says for how many hours a machine writes everything down.
type EverythingBody struct {
	Hours int `json:"hours"`
}

func (s *Server) apiEverything(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	var in EverythingBody
	if err := ReadJSON(r, &in); err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Everything(r.Context(), r.Principal, id, in.Hours)
}

// LogQueryOf reads which lines of a log somebody wants. The page and the API have the
// same names.
func LogQueryOf(q url.Values) (core.LogQuery, error) {
	out := core.LogQuery{Detection: q.Get("detection"), Part: q.Get("part"), Stage: q.Get("stage"), Text: q.Get("q")}
	for name := range q {
		if !contains([]string{"lines", "detection", "part", "stage", "q", "after", "limit"}, name) {
			return out, core.Invalidf(name, "There is no parameter %q.", core.Visible(name, 40))
		}
	}
	switch q.Get("lines") {
	case "", "problems":
	case "all":
		out.All = true
	default:
		return out, core.Invalidf("lines", "The lines are problems or all.")
	}
	var err error
	if out.After, err = wholeNumber(q, "after"); err == nil {
		out.Limit, err = wholeNumber(q, "limit")
	}
	return out, err
}

// wholeNumber reads a number that is not negative, 0 without one.
func wholeNumber(q url.Values, name string) (int, error) {
	text := q.Get(name)
	if text == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 {
		return 0, core.Invalidf(name, "%s is a number from 0.", name)
	}
	return n, nil
}

// place reads the scan and the place of a machine in it from the path.
func (r *Request) place() (scanID string, position int, err error) {
	if scanID, err = r.PathID(); err != nil {
		return "", 0, err
	}
	if position, err = strconv.Atoi(r.PathValue("n")); err != nil || position < 0 {
		return "", 0, core.NotFoundf("This does not exist, or no longer.")
	}
	return scanID, position, nil
}

func (s *Server) apiLog(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	q, err := LogQueryOf(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Get(r.Context(), r.Principal, id, q)
}

func (s *Server) apiTargetLog(r *Request) (any, error) {
	scan, n, err := r.place()
	if err != nil {
		return nil, err
	}
	q, err := LogQueryOf(r.URL.Query())
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Of(r.Context(), r.Principal, scan, n, q)
}

func (s *Server) apiLogElsewhere(r *Request) (any, error) {
	scan, n, err := r.place()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "line")
	if err != nil {
		return nil, err
	}
	line, err := wholeNumber(q, "line")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Elsewhere(r.Context(), r.Principal, scan, n, line)
}

func (s *Server) apiLogCompare(r *Request) (any, error) {
	scan, n, err := r.place()
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Compare(r.Context(), r.Principal, scan, n)
}

// fileOf is the name of a file about one machine in a scan. It has the id of the scan
// and not the name of the machine: people send such files.
func fileOf(what, scan string, n int, now time.Time, ending string) string {
	return "provaset-" + what + "-" + now.UTC().Format(time.DateOnly) + "-" + scan[:6] + "-" + itoa(n) + "." + ending
}

func (s *Server) logFile(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	return s.opts.Services.Logs.Download(r.Context(), r.Principal, scan, n, &lazyFile{w: w, contentType: "application/x-ndjson", name: fileOf("log", scan, n, r.Now, "jsonl")})
}

func (s *Server) factsFile(w http.ResponseWriter, r *Request) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	return s.opts.Services.Logs.DownloadFacts(r.Context(), r.Principal, scan, n, &lazyFile{w: w, contentType: "application/json", name: fileOf("facts", scan, n, r.Now, "json")})
}

func (s *Server) apiFacts(r *Request) (any, error) {
	scan, n, err := r.place()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "group")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Facts(r.Context(), r.Principal, scan, n, q.Get("group"), r.Page())
}

func (s *Server) apiBundle(r *Request) (any, error) {
	scan, n, err := r.place()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "cve", "facts", "real_names")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Bundle(r.Context(), r.Principal, scan, n, BundleQueryOf(q))
}

// BundleQueryOf reads what a support bundle shall hold, from the address of its page or
// from the form on it: cve (repeated, or several in one field), facts and real_names.
func BundleQueryOf(q url.Values) core.BundleQuery {
	yes := func(name string) bool { v := q.Get(name); return v == "true" || v == "1" || v == "yes" }
	out := core.BundleQuery{Facts: yes("facts"), RealNames: yes("real_names")}
	for _, v := range q["cve"] {
		out.CVEs = append(out.CVEs, strings.FieldsFunc(v, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == ';' })...)
	}
	return out
}

// BundleBody says what a support bundle shall hold.
type BundleBody struct {
	CVEs      []string `json:"cves,omitempty"`
	Facts     bool     `json:"facts,omitempty"`
	RealNames bool     `json:"real_names,omitempty"`
}

func (s *Server) apiBundleFile(w http.ResponseWriter, r *Request) error {
	if err := limitOf(r); err != nil {
		return err
	}
	var in BundleBody
	if err := ReadJSON(r, &in); err != nil {
		return err
	}
	return s.writeBundle(w, r, core.BundleQuery{CVEs: in.CVEs, Facts: in.Facts, RealNames: in.RealNames})
}

// bundleFile is the button "Make and download" of the page.
func (s *Server) bundleFile(w http.ResponseWriter, r *Request) error {
	if err := r.ParseForm(); err != nil {
		return core.Invalidf("", "The form could not be read.")
	}
	return s.writeBundle(w, r, BundleQueryOf(r.PostForm))
}

func (s *Server) writeBundle(w http.ResponseWriter, r *Request, q core.BundleQuery) error {
	scan, n, err := r.place()
	if err != nil {
		return err
	}
	var out io.Writer = &lazyFile{w: w, contentType: "application/zip", name: fileOf("support", scan, n, r.Now, "zip")}
	return s.opts.Services.Logs.WriteBundle(r.Context(), r.Principal, scan, n, q, out)
}

func (s *Server) apiWhy(r *Request) (any, error) {
	id, err := r.PathID()
	if err != nil {
		return nil, err
	}
	q, err := apiQuery(r, "cve")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Why(r.Context(), r.Principal, id, q.Get("cve"))
}

func (s *Server) apiWhyAll(r *Request) (any, error) {
	q := r.URL.Query()
	f, err := core.ParseWhyFilter(q, append(core.PageParameters(), "cve")...)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.WhyAll(r.Context(), r.Principal, q.Get("cve"), f, r.Page())
}

func (s *Server) apiDetectionRuns(r *Request) (any, error) {
	f, err := core.ParseWhyFilter(r.URL.Query(), core.PageParameters()...)
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.WhyAll(r.Context(), r.Principal, r.PathValue("id"), f, r.Page())
}

func (s *Server) apiConsoleLog(r *Request) (any, error) {
	q, err := apiQuery(r, "after")
	if err != nil {
		return nil, err
	}
	after, err := wholeNumber(q, "after")
	if err != nil {
		return nil, err
	}
	return s.opts.Services.Logs.Console(r.Context(), r.Principal, after)
}
