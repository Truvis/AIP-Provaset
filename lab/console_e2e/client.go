package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// pageData is the media type that asks a page for its data
// (docs/CONSOLE_API.md section 12.1).
const pageData = "application/vnd.provaset.page+json"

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
	status int
	header http.Header
	body   []byte
	data   any
	notice string
}

func (c *client) try(method, path, contentType string, body io.Reader) (answer, error) {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return answer{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", pageData)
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
	a := answer{status: resp.StatusCode, header: resp.Header}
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
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		var v map[string]any
		if json.Unmarshal(a.body, &v) == nil {
			a.data = v
			if _, page := v["page"].(string); page {
				a.data = v["data"]
				a.notice, _ = v["notice"].(string)
			}
		}
	}
	return a, nil
}

func (c *client) do(method, path, contentType string, body io.Reader) answer {
	a, err := c.try(method, path, contentType, body)
	if err != nil {
		stop("%s %s: %v", method, path, err)
	}
	return a
}

// get reads a page or an address of the API that has to work.
func (c *client) get(path string) any {
	a := c.do("GET", path, "", nil)
	if a.status != 200 {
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

// form sends a form of a page and returns where the browser goes next.
func (c *client) form(path string, fields url.Values, want int) answer {
	a := c.do("POST", path, "application/x-www-form-urlencoded", strings.NewReader(fields.Encode()))
	if a.status != want {
		stop("POST %s: status %d and not %d: %.400s", path, a.status, want, a.body)
	}
	return a
}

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
