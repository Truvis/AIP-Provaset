package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"provaset/internal/console/core"
)

// Flash is a message that a page shows once after an action: what changed, in
// one sentence, and what can be done next. It travels in a cookie from the
// answer of a form to the page that comes after it.
//
// The words belong to the console. Names of machines and other text from
// outside may be in them: it is escaped like all text, and shortened.
type Flash struct {
	// Begun is set when all it says is that work has begun. A page that shows
	// the work itself leaves the message out.
	Begun bool `json:",omitempty"`

	// Lead is the strong first sentence, Text what follows.
	Lead string `json:"l"`
	Text string `json:"t,omitempty"`
	// Stop is set when nothing was changed.
	Stop bool `json:"s,omitempty"`
	// Href and Link are an optional link to where it goes on.
	Href string `json:"h,omitempty"`
	Link string `json:"k,omitempty"`
}

const (
	flashCookie = "__Host-flash"
	maxFlash    = 500 // characters of a text
)

// Done keeps a message for the next page and goes there. It is the end of
// every form that has changed something.
func (s *Server) Done(w http.ResponseWriter, r *Request, to string, f Flash) error {
	f.Lead, f.Text = core.Visible(f.Lead, maxFlash), core.Visible(f.Text, maxFlash)
	data, err := json.Marshal(f)
	if err != nil {
		return core.Internal(err)
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: base64.RawURLEncoding.EncodeToString(data), Path: "/", MaxAge: 60,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	SeeOther(w, r, to)
	return nil
}

// readFlash takes the message out of the cookie, so that it is shown once. A
// page that is only asked for its state again leaves it where it is.
func readFlash(w http.ResponseWriter, r *Request) *Flash {
	c, err := r.Cookie(flashCookie)
	if err != nil || live(r) {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	data, err := base64.RawURLEncoding.DecodeString(c.Value)
	var f Flash
	if err != nil || len(data) > 8<<10 || json.Unmarshal(data, &f) != nil {
		return nil
	}
	// The value comes from the browser: only a page of this console is a link.
	if f.Href != "" && (SafeNext(f.Href) != f.Href || strings.TrimSpace(f.Link) == "") {
		f.Href, f.Link = "", ""
	}
	f.Lead, f.Text, f.Link = core.Visible(f.Lead, maxFlash), core.Visible(f.Text, maxFlash), core.Visible(f.Link, 100)
	return &f
}

// live reports whether a page asks for itself again. Such a request is no
// activity of the person. The header can only make a session shorter, so it
// needs no protection.
func live(r *Request) bool { return r.Method == http.MethodGet && r.Header.Get("Provaset-Live") != "" }

// beside is the message of the last action above one about work that goes on.
// It does not say the same again, and has no second button to the same page.
func beside(f *Flash, w *Working) *Flash {
	if f == nil || w == nil || !w.Running || f.Href != w.Href {
		return f
	}
	if f.Begun {
		return nil
	}
	out := *f
	out.Href, out.Link = "", ""
	return &out
}
