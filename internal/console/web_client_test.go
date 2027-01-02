package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"provaset/internal/console/web"
	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/tools/webform"
)

// client is a person with a browser, or a program with a token, that uses a
// running console. It sends the forms that the pages offer: a field that a
// form does not have cannot be filled.
type client struct {
	t       *testing.T
	r       *running
	cookies map[string]string
	token   string
	tracker *tracker
}

// tracker remembers which routes were called and validates what the API
// answers.
type tracker struct {
	t       *testing.T
	mux     *http.ServeMux
	routes  map[string]web.Route
	called  map[string]bool
	schemas map[string]*jsonschema.Schema // by operation, "GET /api/v1/..."
}

func newTracker(t *testing.T, r *running) *tracker {
	k := &tracker{t: t, mux: http.NewServeMux(), routes: map[string]web.Route{}, called: map[string]bool{}, schemas: map[string]*jsonschema.Schema{}}
	for _, route := range r.web.Routes() {
		k.mux.HandleFunc(route.Method+" "+route.Pattern, func(http.ResponseWriter, *http.Request) {})
		k.routes[route.Method+" "+route.Pattern] = route
	}
	// The schemas of docs/openapi.yaml, made strict: a field that the file
	// does not describe is an error here, and only here.
	data, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, s := range doc["components"].(map[string]any)["schemas"].(map[string]any) {
		if o := s.(map[string]any); o["properties"] != nil {
			o["additionalProperties"] = false
		}
	}
	text, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("openapi.json", plain); err != nil {
		t.Fatal(err)
	}
	pointer := strings.NewReplacer("~", "~0", "/", "~1", "{", "%7B", "}", "%7D")
	for path, methods := range doc["paths"].(map[string]any) {
		for method, op := range methods.(map[string]any) {
			for code, answer := range op.(map[string]any)["responses"].(map[string]any) {
				content, _ := answer.(map[string]any)["content"].(map[string]any)
				if !strings.HasPrefix(code, "2") || content["application/json"] == nil || strings.HasSuffix(path, "/report") || strings.HasSuffix(path, "/file") {
					continue
				}
				s, err := c.Compile("openapi.json#/paths/" + pointer.Replace(path) + "/" + method + "/responses/" + code + "/content/application~1json/schema")
				if err != nil {
					t.Fatal(err)
				}
				k.schemas[strings.ToUpper(method)+" "+path] = s
			}
		}
	}
	return k
}

// answer is what the console sent.
type answer struct {
	c      *client
	path   string // of the request
	status int
	header http.Header
	body   []byte
	text   string         // what a person reads on a page
	data   map[string]any // of the API
}

// leftovers are words that no page may have: a value that nobody has turned
// into words, or a service that is not there.
var leftovers = regexp.MustCompile(`ZgotmplZ|%!|<nil>|\bNaN\b|\b0001-01-01\b|1 January 1\b|not implemented|map\[`)

func (c *client) send(method, path, contentType string, body io.Reader, headers ...string) answer {
	c.t.Helper()
	req, err := http.NewRequest(method, "https://"+c.r.addr+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Host = c.r.cfg.Server.PublicURL.Host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "text/html,application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for name, value := range c.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	_, pattern := c.tracker.mux.Handler(req)
	c.tracker.called[pattern] = true
	resp, err := c.r.client.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v. Log:\n%s", method, path, err, c.r.log)
	}
	defer resp.Body.Close()
	a := answer{c: c, path: path, status: resp.StatusCode, header: resp.Header}
	if a.body, err = io.ReadAll(resp.Body); err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	for _, k := range resp.Cookies() {
		if k.MaxAge < 0 {
			delete(c.cookies, k.Name)
		} else {
			c.cookies[k.Name] = k.Value
		}
	}
	kind := resp.Header.Get("Content-Type")
	attached := strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment")
	if a.status >= 500 {
		said := c.r.log.String()
		c.t.Errorf("%s %s: %d. The log ends with %s", method, path, a.status, said[max(0, len(said)-700):])
	}
	switch {
	case strings.HasPrefix(kind, "application/json") && json.Unmarshal(a.body, &a.data) == nil:
		if s := c.tracker.schemas[pattern]; s != nil && a.status < 300 {
			v, err := jsonschema.UnmarshalJSON(bytes.NewReader(a.body))
			if err == nil {
				err = s.Validate(v)
			}
			if err != nil {
				c.t.Errorf("%s %s does not answer as docs/openapi.yaml says: %v\n%.600s", method, path, err, a.body)
			}
		}
	case strings.HasPrefix(kind, "text/html") && !attached:
		a.text = webform.Text(string(a.body))
		if m := leftovers.FindStringIndex(a.text); m != nil {
			c.t.Errorf("%s %s shows %q", method, path, a.text[max(0, m[0]-60):min(len(a.text), m[1]+60)])
		}
	}
	return a
}

// page opens a page that has to work, and looks for words on it. An address that has moved
// leads to the new one, as in a browser.
func (c *client) page(path string, words ...string) answer {
	c.t.Helper()
	a := c.send("GET", path, "", nil)
	for range 3 {
		if a.status != 301 {
			break
		}
		to, _, _ := strings.Cut(a.header.Get("Location"), "#")
		a = c.send("GET", to, "", nil)
	}
	if a.status != 200 || a.text == "" {
		c.t.Fatalf("GET %s: %d to %q. %s", path, a.status, a.header.Get("Location"), a.main())
	}
	return a.has(words...)
}

// main is what a person reads in the middle of the page, for messages.
func (a answer) main() string {
	_, main, _ := strings.Cut(string(a.body), "<main")
	text := webform.Text("<main" + main)
	return text[:min(len(text), 5000)]
}

func (a answer) has(words ...string) answer {
	a.c.t.Helper()
	for _, w := range words {
		if !strings.Contains(a.text, w) {
			a.c.t.Errorf("%s does not say %q: %s", a.path, w, a.main())
		}
	}
	return a
}

func (a answer) hasNot(words ...string) answer {
	a.c.t.Helper()
	for _, w := range words {
		if strings.Contains(a.main(), w) {
			a.c.t.Errorf("%s says %q: %s", a.path, w, a.main())
		}
	}
	return a
}

// find returns the first group of a pattern in the source of the page.
func (a answer) find(pattern string) string {
	a.c.t.Helper()
	m := regexp.MustCompile(pattern).FindSubmatch(a.body)
	if m == nil {
		a.c.t.Fatalf("%s has no %s. %s", a.path, pattern, a.main())
	}
	return html.UnescapeString(string(m[1]))
}

// upload is what a person puts into a form.
type upload struct {
	field, name string
	data        []byte
}

// submit fills a form of the page and sends it as the browser would, with all
// that stands in it already. status 303 checks that it went to an address,
// with any query behind it.
func (a answer) submit(action string, fill url.Values, status int, to string, files ...upload) answer {
	a.c.t.Helper()
	var form *webform.Form
	var problem error
	for _, f := range webform.Parse(string(a.body)) {
		if !f.Sends(action) {
			continue
		}
		if problem = f.Fill(fill); problem == nil {
			form = &f
			break
		}
	}
	if form == nil {
		a.c.t.Fatalf("%s has no form for %s with these fields: %v. %s", a.path, action, problem, a.main())
	}
	form.Press(action)
	kind, body := "application/x-www-form-urlencoded", io.Reader(strings.NewReader(form.Values.Encode()))
	if form.Multipart {
		var b bytes.Buffer
		parts := multipart.NewWriter(&b)
		for name, values := range form.Values {
			for _, v := range values {
				parts.WriteField(name, v)
			}
		}
		for _, f := range files {
			if _, there := form.Names[f.field]; !there {
				a.c.t.Fatalf("the form %s takes no file %q", action, f.field)
			}
			w, _ := parts.CreateFormFile(f.field, f.name)
			w.Write(f.data)
		}
		parts.Close()
		kind, body = parts.FormDataContentType(), &b
	}
	// A browser sends a fragment to nobody.
	path, _, _ := strings.Cut(action, "#")
	out := a.c.send("POST", path, kind, body, "Origin", a.c.r.cfg.Server.PublicURL.String(), "Referer", a.c.r.cfg.Server.PublicURL.String()+a.path)
	if at := out.header.Get("Location"); out.status != status || !regexp.MustCompile("^"+to+`(\?[^#]*)?(#.*)?$`).MatchString(at) {
		a.c.t.Fatalf("POST %s: %d to %q, want %d to %q. %s", action, out.status, at, status, to, out.main())
	}
	return out
}

// follow opens the page to which a form has led.
func (a answer) follow(words ...string) answer {
	a.c.t.Helper()
	return a.c.page(a.header.Get("Location"), words...)
}

// id is the one in the address to which a form has led.
func (a answer) id() string {
	a.c.t.Helper()
	m := regexp.MustCompile(`[a-z2-7]{26}`).FindString(a.header.Get("Location"))
	if m == "" {
		a.c.t.Fatalf("%s leads to %q, which has no id", a.path, a.header.Get("Location"))
	}
	return m
}

const anID = "[a-z2-7]{26}"

// want gets an answer of the API that has to work.
func (c *client) want(path string) map[string]any {
	c.t.Helper()
	a := c.send("GET", path, "", nil)
	if a.status != 200 || a.data == nil {
		c.t.Fatalf("GET %s: %d %.500s", path, a.status, a.body)
	}
	return a.data
}

func (c *client) call(method, path string, body any, wantStatus int) map[string]any {
	c.t.Helper()
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			c.t.Fatal(err)
		}
	}
	a := c.send(method, path, "application/json", bytes.NewReader(data))
	if a.status != wantStatus {
		c.t.Fatalf("%s %s: %d, want %d. %.700s", method, path, a.status, wantStatus, a.body)
	}
	return a.data
}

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

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 600 {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s does not happen", what)
}

// fakeSSH shows a host key and refuses every login.
type fakeSSH struct {
	t      *testing.T
	port   string
	config atomic.Pointer[ssh.ServerConfig]
	key    ssh.Signer
}

// change gives the server a new host key.
func (f *fakeSSH) change() {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	if f.key, err = ssh.NewSignerFromKey(private); err != nil {
		f.t.Fatal(err)
	}
	config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, fmt.Errorf("no") }}
	config.AddHostKey(f.key)
	f.config.Store(config)
}

func sshServer(t *testing.T, addr string) *fakeSSH {
	f := &fakeSSH{t: t}
	f.change()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				ssh.NewServerConn(c, f.config.Load())
			}()
		}
	}()
	_, f.port, _ = net.SplitHostPort(ln.Addr().String())
	return f
}

// signSample signs the sample detections and the sample version data as a
// version of the content, with a catalogue. changed detections get one more
// line, so that their digest is another one.
func signSample(t *testing.T, dir string, key model.PrivateKey, version int64, changed ...string) {
	t.Helper()
	x := model.Index{SchemaVersion: model.SchemaVersion, ContentVersion: version, GeneratedAt: time.Now().UTC().Add(-time.Hour), ExpiresAt: time.Now().UTC().AddDate(0, 0, 14), MinEngine: "0.2.0"}
	files, _ := filepath.Glob("../../content/detections/*.json")
	if len(files) == 0 {
		t.Fatal("there are no sample detections")
	}
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "detections"), 0o755))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		must(err)
		var det model.Detection
		must(json.Unmarshal(raw, &det))
		if slices.Contains(changed, det.ID) {
			raw = append(raw, '\n')
		}
		must(os.WriteFile(filepath.Join(dir, model.EntryPath(det.ID)), raw, 0o644))
		x.Entries = append(x.Entries, model.IndexEntry{ID: det.ID, Path: model.EntryPath(det.ID), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Size: int64(len(raw)), Tier: det.Validation.Tier})
	}
	const bundles = "../../schema/testdata/bundles"
	raw, err := os.ReadFile(filepath.Join(bundles, "index.json"))
	must(err)
	var sample model.Index
	must(json.Unmarshal(raw, &sample))
	x.Bundles, x.Platforms, x.SchemaVersion, x.MinEngine = sample.Bundles, sample.Platforms, sample.SchemaVersion, sample.MinEngine
	for _, b := range x.Bundles {
		raw, err := os.ReadFile(filepath.Join(bundles, b.Path))
		must(err)
		must(os.MkdirAll(filepath.Dir(filepath.Join(dir, b.Path)), 0o755))
		must(os.WriteFile(filepath.Join(dir, b.Path), raw, 0o644))
	}
	x.Normalize()
	index, err := json.Marshal(x)
	must(err)
	sign := func(name string, raw []byte) {
		sig, err := content.SignIndex(raw, key)
		must(err)
		data, err := json.Marshal(sig)
		must(err)
		must(os.WriteFile(filepath.Join(dir, name), raw, 0o644))
		must(os.WriteFile(filepath.Join(dir, name+".sig"), data, 0o644))
	}
	sign("index.json", index)
	sign("catalogue.json", fmt.Appendf(nil, `{"format":"provaset-catalogue/1","content_version":%d,"generated_at":%q,"index_sha256":"%x","words":{
		"types":{"configuration":{"label":"Version and configuration","meaning":"A setting decides whether the flaw can be reached."},"version":{"label":"Version","meaning":"The installed version alone decides."}},
		"tags":{"code-execution":{"label":"Runs code or commands"}},"families":{"linux":"Linux"},"platforms":{"debian":{"label":"Debian","family":"linux"},"rhel":{"label":"Red Hat Enterprise Linux","family":"linux"}},
		"groups":{"remote-access":"Remote access","security":"Cryptography"},"reasons":{"wrong":"It was wrong"},
		"products":{"openssh":{"label":"OpenSSH","group":"remote-access","packages":["openssh"]},"openssl":{"label":"OpenSSL","group":"security","packages":["openssl*"]}}},
		"entries":[],"taken_back":[{"id":"CVE-2099-0077","takes_back":"id","date":"2026-12-01","reason":"wrong","note":"The number was rejected."}],"feeds":null}`,
		version, x.GeneratedAt.Format(time.RFC3339), sha256.Sum256(index)))
}

// code is the one-time code for a secret at a time (RFC 6238).
func code(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secret, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	var step [8]byte
	binary.BigEndian.PutUint64(step[:], uint64(now.Unix()/30))
	m := hmac.New(sha1.New, key)
	m.Write(step[:])
	sum := m.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[at:])&0x7fffffff%1_000_000)
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
