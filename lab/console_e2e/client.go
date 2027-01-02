package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"provaset/internal/tools/webform"
)

// client is a browser with a session, or a program with a token.
type client struct {
	base    string
	http    *http.Client
	cookies map[string]string
	token   string
	seen    *transcript
}

// transcript keeps everything that the console sent, so that the last step
// can look for secrets in it.
type transcript struct {
	mu  sync.Mutex
	all bytes.Buffer
	n   int
}

func (t *transcript) add(what string, body []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(&t.all, "\n%s\n", what)
	t.all.Write(body)
	t.n++
}

func newClient(base string, roots *tls.Config, seen *transcript) *client {
	return &client{base: base, cookies: map[string]string{}, seen: seen, http: &http.Client{
		Timeout:       2 * time.Minute,
		Transport:     &http.Transport{TLSClientConfig: roots, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type answer struct {
	c      *client
	path   string
	status int
	header http.Header
	body   []byte
	text   string // what a person reads on a page
	data   any    // of the API
}

func (c *client) try(method, path, contentType string, body io.Reader, from string) (answer, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return answer{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "text/html,application/json")
	if from != "" { // what a browser says about the page with the form
		req.Header.Set("Origin", c.base)
		req.Header.Set("Referer", c.base+from)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range c.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer resp.Body.Close()
	a := answer{c: c, path: path, status: resp.StatusCode, header: resp.Header}
	if a.body, err = io.ReadAll(resp.Body); err != nil {
		return a, err
	}
	for _, k := range resp.Cookies() {
		if k.MaxAge < 0 {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k.Value
		}
	}
	c.seen.add(method+" "+path, a.body)
	switch kind := resp.Header.Get("Content-Type"); {
	case strings.HasPrefix(kind, "application/json"):
		var v map[string]any
		if json.Unmarshal(a.body, &v) == nil {
			a.data = v
		}
	case strings.HasPrefix(kind, "text/html"):
		a.text = webform.Text(string(a.body))
	}
	return a, nil
}

func (c *client) do(method, path, contentType string, body io.Reader) answer {
	a, err := c.try(method, path, contentType, body, "")
	if err != nil {
		stop("%s %s: %v", method, path, err)
	}
	return a
}

// get reads an address of the API that has to work.
func (c *client) get(path string) any {
	a := c.do("GET", path, "", nil)
	if a.status != 200 || a.data == nil {
		stop("GET %s: status %d: %.400s", path, a.status, a.body)
	}
	return a.data
}

// call uses the API.
func (c *client) call(method, path string, body any, want int) any {
	data, err := json.Marshal(body)
	if err != nil {
		stop("%v", err)
	}
	a := c.do(method, path, "application/json", bytes.NewReader(data))
	if a.status != want {
		stop("%s %s: status %d and not %d: %.400s", method, path, a.status, want, a.body)
	}
	return a.data
}

// page opens a page that has to work and to say something.
func (c *client) page(path string, words ...string) answer {
	a := c.do("GET", path, "", nil)
	// With the race detector a page can take longer than the console allows. It says "Try again".
	for n := 1; n < 6 && patience > 1 && a.status == 503 && strings.Contains(a.text, "This takes too long"); n++ {
		a = c.do("GET", path, "", nil)
	}
	if a.status != 200 || a.text == "" {
		wrong("GET %s: status %d to %q, and it has to say %q: %s", path, a.status, a.next(), words, a.main())
		return a
	}
	return a.has(words...)
}

// has looks for words on a page. A word that is missing does not end the run:
// it changes nothing for the steps after it, and so one run shows all of them.
// The run still fails at its end.
func (a answer) has(words ...string) answer {
	for _, w := range words {
		if !strings.Contains(a.text, w) {
			wrong("%s does not say %q: %s", a.path, w, a.main())
		}
	}
	return a
}

// hasNot is for words that would be untrue there.
func (a answer) hasNot(words ...string) answer {
	for _, w := range words {
		if strings.Contains(a.text, w) {
			wrong("%s says %q: %s", a.path, w, a.main())
		}
	}
	return a
}

// main is the text in the middle of the page, for messages.
func (a answer) main() string {
	_, main, _ := strings.Cut(string(a.body), "<main")
	text := webform.Text("<main" + main)
	return text[:min(len(text), 2400)]
}

// find returns the first group of a pattern in the source of a page.
func (a answer) find(pattern string) string {
	m := regexp.MustCompile(pattern).FindSubmatch(a.body)
	if m == nil {
		stop("%s has no %s: %s", a.path, pattern, a.main())
	}
	return html.UnescapeString(string(m[1]))
}

// read does the same in the text that a person sees.
func (a answer) read(pattern string) string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(a.text)
	if m == nil {
		stop("%s does not show %s: %s", a.path, pattern, a.main())
	}
	return m[1]
}

// submit fills a form of the page and sends it as a browser does, with all
// that stands in it already. A field that the form does not have is an error.
func (a answer) submit(action string, fill url.Values, want int) answer {
	var problem error
	for _, f := range webform.Parse(string(a.body)) {
		if !f.Sends(action) {
			continue
		}
		if problem = f.Fill(fill); problem != nil {
			continue
		}
		f.Press(action)
		out, err := a.c.try("POST", action, "application/x-www-form-urlencoded", strings.NewReader(f.Values.Encode()), a.path)
		if err != nil {
			stop("POST %s: %v", action, err)
		}
		if out.status != want {
			stop("POST %s: status %d and not %d: %s", action, out.status, want, out.main())
		}
		return out
	}
	stop("%s has no form for %s with these fields: %v. %s", a.path, action, problem, a.main())
	return answer{}
}

// raw sends a form that no page offers, to see that it is refused.
func (c *client) raw(path string, fields url.Values) answer {
	a, err := c.try("POST", path, "application/x-www-form-urlencoded", strings.NewReader(fields.Encode()), "/")
	if err != nil {
		stop("POST %s: %v", path, err)
	}
	return a
}

// next is where the browser goes after a form.
func (a answer) next() string { return a.header.Get("Location") }

// at reads a value by a path such as "items.0.id".
func at(v any, path string) any {
	for _, part := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[part]
		case []any:
			i := 0
			if fmt.Sscan(part, &i); i >= len(x) {
				return nil
			}
			v = x[i]
		default:
			return nil
		}
	}
	return v
}

func text(v any, path string) string { s, _ := at(v, path).(string); return s }

func number(v any, path string) int { f, _ := at(v, path).(float64); return int(f) }

func list(v any, path string) []any { l, _ := at(v, path).([]any); return l }
