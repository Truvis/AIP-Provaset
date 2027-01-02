package web

import (
	"net/http"
	"net/url"
	"strings"
)

// Moved is an address of the console before design A, with its new place. It
// answers GET with a 301 for one release: links in mails that were sent before, and
// what people have kept in the browser, go on working. An area has its list beside
// its routes, and TestNoAddressIsLost compares all of them with
// testdata/addresses-before.txt.
type Moved struct {
	// From is a pattern of the old table, Access who could open it.
	From   string
	Access Access
	// To is the new address. Names in braces are those of From. An address without
	// a query of its own takes over that of the request.
	To string
	// Find is for a place that has to be looked up, such as the vulnerability that
	// an old finding belongs to. It may change the query, too.
	Find func(r *Request) (string, error)
}

func (s *Server) moved(list []Moved) []Route {
	out := make([]Route, len(list))
	for i, m := range list {
		out[i] = Route{Method: get, Pattern: m.From, Access: m.Access, Handler: m.answer}
	}
	return out
}

func (m Moved) answer(w http.ResponseWriter, r *Request) error {
	to := m.To
	if m.Find != nil {
		var err error
		if to, err = m.Find(r); err != nil {
			return err
		}
	} else {
		for _, name := range names(m.From) {
			to = strings.ReplaceAll(to, "{"+name+"}", url.PathEscape(r.PathValue(name)))
		}
		if q := r.URL.RawQuery; q != "" && !strings.ContainsAny(to, "?#") {
			to += "?" + q
		}
	}
	// The link comes from this table and from ids that the router has read, so it
	// stays on this host.
	w.Header().Set("Cache-Control", "no-store") // the next release can have another page here
	http.Redirect(w, r.Request, to, http.StatusMovedPermanently)
	return nil
}

// names are those in the braces of a pattern.
func names(pattern string) []string {
	var out []string
	for part := range strings.SplitSeq(pattern, "/") {
		if name, ok := strings.CutPrefix(part, "{"); ok {
			out = append(out, strings.TrimSuffix(strings.TrimSuffix(name, "}"), "..."))
		}
	}
	return out
}
