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
	"image"
	"image/png"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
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
)

// pagesVariable makes TestEveryRoute write the examples in
// web/testdata/pages again:
//
//	PROVASET_PAGES=write go test ./internal/console -run TestEveryRoute
const pagesVariable = "PROVASET_PAGES"

// client is a browser or a program that talks to a running console.
type client struct {
	t       *testing.T
	r       *running
	cookies map[string]string
	token   string
	tracker *tracker
}

// tracker remembers which routes were called, validates what the API answers
// and keeps the data of pages as examples.
type tracker struct {
	t       *testing.T
	mux     *http.ServeMux
	routes  map[string]web.Route
	called  map[string]bool
	schemas map[string]*jsonschema.Schema // by operation, "GET /api/v1/..."
	clean   *strings.Replacer
	pages   map[string][]byte
}

func newTracker(t *testing.T, r *running, clean *strings.Replacer) *tracker {
	k := &tracker{t: t, mux: http.NewServeMux(), routes: map[string]web.Route{}, called: map[string]bool{}, schemas: map[string]*jsonschema.Schema{}, clean: clean, pages: map[string][]byte{}}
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
				if !strings.HasPrefix(code, "2") || content["application/json"] == nil || strings.HasSuffix(path, "/report") {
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

func (k *tracker) called1(req *http.Request) string {
	_, pattern := k.mux.Handler(req)
	k.called[pattern] = true
	return pattern
}

// problems checks that every problem of a form stands at an input that the
// form has. Otherwise nobody would see it there.
func (k *tracker) problems(pattern string, a answer) {
	route := k.routes[pattern]
	fields, _ := at(a.data, "problems.fields").(map[string]any)
	if fields == nil {
		fields, _ = at(a.data, "password.fields").(map[string]any)
	}
	if a.status < 400 || route.Form == nil || len(fields) == 0 {
		return
	}
	names := map[string]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := range t.NumField() {
			if f := t.Field(i); f.Anonymous {
				walk(f.Type)
			} else {
				names[f.Tag.Get("form")] = true
			}
		}
	}
	walk(reflect.TypeOf(route.Form))
	for name := range fields {
		if !names[name] {
			k.t.Errorf("%s: a problem of the field %q, which the form does not have: %v", pattern, name, fields)
		}
	}
}

// answer is what the console sent.
type answer struct {
	status int
	header http.Header
	body   []byte
	page   web.PageData
	data   map[string]any // of a page, or of the API
}

func (c *client) send(method, path, contentType string, body io.Reader) answer {
	c.t.Helper()
	req, err := http.NewRequest(method, "https://"+c.r.addr+path, body)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Host = c.r.cfg.Server.PublicURL.Host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", web.PageDataType)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for name, value := range c.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	pattern := c.tracker.called1(req)
	resp, err := c.r.client.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v. Log:\n%s", method, path, err, c.r.log)
	}
	defer resp.Body.Close()
	a := answer{status: resp.StatusCode, header: resp.Header}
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
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") && json.Unmarshal(a.body, &a.data) == nil {
		if s := c.tracker.schemas[pattern]; s != nil && a.status < 300 {
			v, err := jsonschema.UnmarshalJSON(bytes.NewReader(a.body))
			if err == nil {
				err = s.Validate(v)
			}
			if err != nil {
				c.t.Errorf("%s %s does not answer as docs/openapi.yaml says: %v\n%.600s", method, path, err, a.body)
			}
		}
		if _, ok := a.data["page"].(string); ok && a.status < 500 {
			if err := json.Unmarshal(a.body, &a.page); err != nil {
				c.t.Fatal(err)
			}
			a.data, _ = a.page.Data.(map[string]any)
			c.tracker.problems(pattern, a)
			c.tracker.pages[a.page.Page] = a.body
		}
	}
	return a
}

func (c *client) get(path string) answer {
	c.t.Helper()
	return c.send("GET", path, "", nil)
}

// want gets a page or an answer of the API that has to work.
func (c *client) want(path string) map[string]any {
	c.t.Helper()
	a := c.get(path)
	if a.status != 200 {
		c.t.Fatalf("GET %s: %d %.500s", path, a.status, a.body)
	}
	return a.data
}

// post sends a form. wantStatus 303 checks that it went to the path to.
func (c *client) post(path string, form url.Values, wantStatus int, to string) answer {
	c.t.Helper()
	a := c.send("POST", path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if a.status != wantStatus || !regexp.MustCompile("^"+to+"$").MatchString(a.header.Get("Location")) {
		c.t.Fatalf("POST %s: %d to %q, want %d to %q. %.700s", path, a.status, a.header.Get("Location"), wantStatus, to, a.body)
	}
	return a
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

// example keeps the data of the page that was shown last under a name.
func (c *client) example(page, name string) {
	c.tracker.pages[name] = c.tracker.pages[page]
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
// version of the content, with a catalogue.
func signSample(t *testing.T, dir string, key model.PrivateKey, version int64) {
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
		must(os.WriteFile(filepath.Join(dir, model.EntryPath(det.ID)), raw, 0o644))
		x.Entries = append(x.Entries, model.IndexEntry{ID: det.ID, Path: model.EntryPath(det.ID), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Size: int64(len(raw)), Tier: det.Validation.Tier})
	}
	const bundles = "../../schema/testdata/bundles"
	raw, err := os.ReadFile(filepath.Join(bundles, "index.json"))
	must(err)
	var sample model.Index
	must(json.Unmarshal(raw, &sample))
	x.Bundles, x.Platforms, x.SchemaVersion = sample.Bundles, sample.Platforms, sample.SchemaVersion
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

// TestEveryRoute goes through the console as people and programs use it: every
// route of the table is called at least once with real services behind it, and
// every answer of the API fits docs/openapi.yaml.
func TestEveryRoute(t *testing.T) {
	dir, cfg := environment(t)
	public, private, err := content.GenerateKeyPair("test-1")
	must := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "trust", "test-1.json"), data, 0o644))
	cfg.Content.Source = filepath.Join(dir, "content")
	signSample(t, cfg.Content.Source, private, 1)
	for _, name := range []string{"debian12", "rocky9", "alpine319"} {
		must(os.CopyFS(filepath.Join(dir, "mounts", name), os.DirFS("../collect/testdata/rootfs/"+name)))
		cfg.Mounts = append(cfg.Mounts, Mount{Name: name, Path: filepath.Join(dir, "mounts", name)})
	}
	// Two packages of the version data, one of them with a fix.
	installed, err := os.OpenFile(filepath.Join(dir, "mounts", "debian12", "var/lib/dpkg/status"), os.O_APPEND|os.O_WRONLY, 0)
	must(err)
	for _, name := range []string{"libssl3", "openssl"} {
		fmt.Fprintf(installed, "\nPackage: %s\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.11-1~deb12u2\n", name)
	}
	must(installed.Close())
	cfg.ReviewDir = filepath.Join(dir, "review")
	must(os.CopyFS(cfg.ReviewDir, os.DirFS("../../content/detections")))
	here := netip.MustParsePrefix("127.91.0.0/24")
	cfg.Network.Allowed = append(cfg.Network.Allowed, here)
	cfg.Network.Discovery = []netip.Prefix{here}
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	target := sshServer(t, "127.91.0.10:0")
	port := target.port
	sshServer(t, "127.91.0.11:"+port)

	r := runWithin(t, cfg, nil, patient)
	k := newTracker(t, r, strings.NewReplacer(dir, "/data", "127.91.0.", "192.0.2.", port, "2222"))
	c := &client{t: t, r: r, cookies: map[string]string{}, tracker: k}

	// The first start.
	c.want("/setup")
	a := c.post("/setup", url.Values{"token": {"wrong"}, "name": {"anna"}, "display_name": {"Anna Example"}, "password": {"a tram to the harbour"}, "repeat": {"a tram"}}, 400, "")
	if text(a.data, "problems.fields.repeat") == "" || text(a.data, "form.name") != "anna" || strings.Contains(string(a.body), "harbour") {
		t.Errorf("the refused setup: %s", a.body)
	}
	c.example("setup", "setup.error")
	const password = "a tram to the harbour"
	c.post("/setup", url.Values{"token": {setupToken(r)}, "name": {"anna"}, "display_name": {"Anna Example"}, "password": {password}, "repeat": {password}}, 303, "/")
	c.want("/")
	c.example("overview", "overview.empty")
	eventually(t, "the first pull of the content", func() bool { return at(c.want("/api/v1/content"), "active") == true })

	// Keys and machines.
	c.want("/credentials/new")
	c.post("/credentials/import", url.Values{"name": {"old"}, "private_key": {"no key"}}, 400, "")
	c.example("credential-new", "credential-new.error")
	c.want("/credentials/new")
	a = c.post("/credentials/generate", url.Values{"name": {"fleet"}}, 303, "/credentials/[a-z2-7]{26}")
	keyID := strings.TrimPrefix(a.header.Get("Location"), "/credentials/")
	if a = c.get("/credentials/" + keyID); a.page.Notice == "" || c.get("/credentials/"+keyID).page.Notice != "" {
		t.Error("the page after a form does not say once what happened")
	}
	c.want("/credentials")
	c.want("/machines/new")
	a = c.post("/machines", url.Values{"kind": {"ssh"}, "address": {"169.254.169.254"}, "name": {"\u202e"}, "port": {"many"}}, 400, "")
	c.example("machine-new", "machine-new.error")
	if text(a.data, "problems.fields.port") == "" || text(a.data, "form.address") != "169.254.169.254" {
		t.Errorf("a refused machine: %s", a.body)
	}
	c.want("/machines/new")
	a = c.post("/machines", url.Values{"kind": {"ssh"}, "address": {"127.91.0.10"}, "port": {port}, "name": {"db-replica-03"}, "tags": {"database, production"}, "owner": {"Data"}, "importance": {"high"}, "internet": {"no"},
		"url": {"this field belongs to another kind"}}, 303, "/machines/[a-z2-7]{26}/setup")
	sshID := strings.Split(a.header.Get("Location"), "/")[2]
	if got := text(c.want("/machines/"+sshID+"/setup"), "step"); got != "credential" {
		t.Errorf("the first step is %q", got)
	}
	c.example("machine-setup", "machine-setup.key")
	c.post("/machines/"+sshID+"/key", url.Values{"credential_id": {keyID}}, 303, "/machines/"+sshID+"/setup")
	c.post("/machines/"+sshID+"/host-key/fetch", nil, 303, "/machines/"+sshID+"/setup")
	step := c.want("/machines/" + sshID + "/setup")
	if text(step, "step") != "host_key" || at(step, "setup.systems.0.commands.0.text") == nil {
		t.Errorf("the second step: %v", step)
	}
	fingerprint, waiting := text(step, "waiting.0.fingerprint"), text(step, "waiting.0.id")
	if fingerprint != ssh.FingerprintSHA256(target.key.PublicKey()) {
		t.Errorf("the page shows %q", fingerprint)
	}
	c.want("/host-keys")
	c.want("/host-keys/" + waiting)
	c.post("/host-keys/approve", url.Values{"keys": {waiting + " " + fingerprint}}, 400, "") // nobody has compared it
	c.post("/host-keys/"+waiting+"/compare", url.Values{"text": {ssh.FingerprintSHA256(must1(ssh.NewPublicKey(ed25519.PublicKey(make([]byte, 32)))))}}, 303, "/host-keys/"+waiting)
	c.post("/host-keys/"+waiting+"/approve", url.Values{"fingerprint": {fingerprint}, "by_hand": {"1"}}, 409, "") // the comparison says no
	if a = c.post("/host-keys/compare", url.Values{"text": {fingerprint}}, 200, ""); at(a.data, "compared.0") != waiting {
		t.Errorf("compared: %s", a.body)
	}
	c.post("/host-keys/"+waiting+"/approve", url.Values{"fingerprint": {fingerprint}, "next": {"/machines/" + sshID + "/setup"}}, 303, "/machines/"+sshID+"/setup")
	c.post("/machines/"+sshID+"/check", url.Values{"do": {"access"}}, 303, "/machines/"+sshID+"/access")
	eventually(t, "the access check", func() bool { return at(c.want("/machines/"+sshID+"/access"), "result.error_kind") == "login" })
	c.want("/api/v1/machines/" + sshID + "/access")
	c.want("/machines/" + sshID + "/setup")

	mounts := map[string]string{}
	for i, name := range []string{"debian12", "rocky9", "alpine319"} {
		m := c.call("POST", "/api/v1/machines", map[string]any{"kind": "rootfs", "mount": name, "name": []string{"web-01", "build-01", "edge-01"}[i], "tags": []string{"web"}, "owner": "Platform", "internet": "yes"}, 201)
		mounts[name] = text(m, "id")
	}
	c.want("/machines/import")
	if a = c.send("GET", "/machines/import/template", "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), "name,address,") {
		t.Errorf("the template: %d %s", a.status, a.body)
	}
	var form bytes.Buffer
	parts := multipart.NewWriter(&form)
	file, _ := parts.CreateFormFile("file", "machines.csv")
	list := "name,address,port,user,credential,tags,owner\nmail-01,127.91.0.77,22,provaset,fleet,mail,Platform\nmail-02,,22,,fleet,,\n"
	io.WriteString(file, list)
	parts.Close()
	if a = c.send("POST", "/machines/import", parts.FormDataContentType(), &form); a.status != 200 || at(a.data, "preview.good") != 1.0 || at(a.data, "preview.bad") != 1.0 {
		t.Errorf("the preview of an import: %d %s", a.status, a.body)
	}
	c.post("/machines/import", url.Values{"csv": {list}, "do": {"import"}, "expect": {"1"}}, 400, "") // one line is bad
	c.example("machines-import", "machines-import.preview")
	c.post("/machines/import", url.Values{"csv": {list}, "do": {"import"}, "expect": {"1"}, "skip_bad": {"1"}}, 303, "/host-keys")
	mail := text(c.want("/api/v1/machines?q=mail-01"), "items.0.id")

	// A scan, its progress and what it found.
	c.want("/scans/new")
	c.post("/scans", url.Values{"what": {"nothing"}}, 400, "")
	c.example("scan-new", "scan-new.error")
	c.want("/scans/new")
	a = c.post("/scans", url.Values{"what": {"tags"}, "tags": {"web"}}, 303, "/scans/[a-z2-7]{26}")
	scanID := strings.TrimPrefix(a.header.Get("Location"), "/scans/")
	ended := func(id string) func() bool {
		return func() bool {
			s := text(c.want("/api/v1/scans/"+id), "state")
			return s != "queued" && s != "running"
		}
	}
	c.want("/api/v1/scans/" + scanID + "/progress")
	eventually(t, "the end of the scan", ended(scanID))
	if s := c.want("/scans/" + scanID); text(s, "scan.state") != "completed" || at(s, "changes.counts.opened") == nil {
		t.Errorf("the scan: %v", s)
	}
	c.want("/api/v1/scans/" + scanID + "/targets?state=completed")
	c.want("/api/v1/scans/" + scanID + "/changes?kind=opened")
	c.want("/api/v1/scans/" + scanID + "/progress")
	c.want("/scans?state=completed")
	c.want("/api/v1/scans?kind=scan")
	for _, path := range []string{"/scans/" + scanID + "/report", "/api/v1/scans/" + scanID + "/report"} {
		if a = c.send("GET", path, "", nil); a.status != 200 || !strings.Contains(a.header.Get("Content-Disposition"), "attachment") || at(a.data, "targets.0.findings") == nil {
			t.Errorf("%s: %d %.200s", path, a.status, a.body)
		}
	}

	// Findings, from the list to the chain of checks.
	marks := map[string]string{}
	for _, m := range at(c.want("/"), "strip.machines").([]any) {
		marks[text(m, "name")] = text(m, "mark")
	}
	if marks["web-01"] != "x" || marks["edge-01"] != "u" || marks["db-replica-03"] != "n" || marks["mail-01"] != "n" {
		t.Errorf("the strip of machines: %v", marks)
	}
	// A mistyped filter never shows everything.
	for _, path := range []string{"/scans?stat=failed", "/exceptions?kin=x", "/detections?platfrom=x", "/settings/audit?out=denied", "/findings?verdit=exposed", "/machines?tga=web", "/scans?state=broken", "/findings?sort=size", "/findings?group=owner", "/findings?order=up",
		"/api/v1/scans?stat=failed", "/api/v1/trend?tga=web", "/api/v1/detections/counts?found=perhaps", "/api/v1/reports?state=ready"} {
		if a := c.get(path); a.status != 400 {
			t.Errorf("GET %s: %d", path, a.status)
		}
	}
	for _, q := range []string{"", "?group=machine", "?group=none&sort=priority&columns=verdict&columns=work", "?state=open&state=resolved&kev=false&owner="} {
		if f := c.want("/findings" + q); at(f, "filter.state") == nil {
			t.Errorf("/findings%s does not say which states it shows: %v", q, at(f, "filter"))
		}
	}
	c.example("findings", "findings.machine")
	c.want("/findings")
	found := c.want("/api/v1/findings?detection=CVE-2024-6387&machine=" + mounts["debian12"])
	id := text(found, "items.0.id")
	page := c.want("/findings/" + id + "?list=" + url.QueryEscape("state=open&sort=urgency&order=desc"))
	if text(page, "finding.verdict") != "exposed" || text(page, "chain.links.0.kind") != "version" || text(page, "chain.links.1.outcome") != "holds" || at(page, "chain.links.1.quotes.0") == nil || at(page, "chain.links.1.reads.0.value") == nil ||
		at(page, "neighbours.next") == nil && at(page, "neighbours.previous") == nil {
		t.Errorf("the chain of checks: %v\n%v", at(page, "chain"), at(page, "neighbours"))
	}
	alpine := text(c.want("/api/v1/findings?detection=CVE-2024-6387&machine="+mounts["alpine319"]), "items.0.id")
	if u := c.want("/findings/" + alpine); text(u, "chain.links.1.outcome") != "unknown" && text(u, "chain.links.2.outcome") != "unknown" {
		t.Errorf("an unknown link: %v", at(u, "chain"))
	}
	c.example("finding", "finding.unknown")
	c.want("/findings/" + id)
	c.want("/api/v1/findings/" + id)
	c.want("/api/v1/findings/" + id + "/history")
	c.want("/api/v1/findings/counts?state=open")
	c.want("/api/v1/findings?sort=due&order=asc&limit=2")
	if a = c.get("/api/v1/findings?verdit=exposed"); a.status != 400 || text(a.data, "error.field") != "verdit" {
		t.Errorf("a mistyped filter: %d %s", a.status, a.body)
	}
	if a = c.get("/api/v1/findings?limit=100000"); a.status != 400 {
		t.Errorf("a limit that is too large: %d", a.status)
	}
	fixes := c.want("/fixes")
	key := ""
	for _, f := range at(fixes, "fixes").([]any) {
		if text(f, "package") == "openssh" && text(f, "kind") == "update" {
			key = text(f, "key")
		}
	}
	if fix := c.want("/fixes/" + key); text(fix, "machines.0.worst.id") == "" || text(fix, "selection") == "" {
		t.Errorf("a fix: %v", fix)
	}
	c.want("/api/v1/fixes?kev=false")
	c.want("/api/v1/fixes/" + key)
	c.want("/search?q=openssh")
	c.want("/api/v1/search?q=CVE-2024")
	c.want("/api/v1/trend?tag=web")
	for _, path := range []string{"/findings/export?state=open", "/findings/export?format=json", "/api/v1/findings/export?format=xlsx&columns=machine,verdict"} {
		if a = c.send("GET", path, "", nil); a.status != 200 || a.header.Get("Provaset-Rows") == "" || !strings.Contains(a.header.Get("Content-Disposition"), "-rows.") {
			t.Errorf("%s: %d %v %.200s", path, a.status, a.header, a.body)
		}
	}

	// Work on findings.
	c.post("/findings/"+id, url.Values{"owner": {"Data"}, "due": {"2027-02-31"}, "ticket_url": {"http://tickets.example.com/1"}}, 400, "")
	c.example("finding", "finding.error")
	c.post("/findings/"+id, url.Values{"work": {"in_progress"}, "owner": {"Data"}, "due": {"2027-03-01"}, "ticket_url": {"https://tickets.example.com/1"}, "note": {"waits for the window"}}, 303, "/findings/"+id)
	if f := c.want("/findings/" + id); text(f, "finding.work.due_at") != "2027-03-01T23:59:59Z" || text(f, "form.due") != "2027-03-01" {
		t.Errorf("the due date: %v, %v", at(f, "finding.work"), at(f, "form"))
	}
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "2027-04-01", "work": "none"}, 200)
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"due_at": "soon"}, 400)
	if n := c.call("PATCH", "/api/v1/findings", map[string]any{"filter": "state=open&machine=" + mounts["rocky9"], "owner": "Build"}, 200); at(n, "changed") != 5.0 {
		t.Errorf("changed: %v", n)
	}
	c.call("PATCH", "/api/v1/findings", map[string]any{"owner": "Build"}, 400) // nothing is named: never "all"
	c.post("/findings/selection", url.Values{"ids": {id, alpine}, "do": {"owner"}, "next": {"/findings?group=machine"}}, 200, "")
	c.post("/findings/change", url.Values{"ids": {id, alpine}, "do": {"due"}, "due": {"tomorrow"}}, 400, "")
	c.example("findings-confirm", "findings-confirm.error")
	if a = c.post("/findings/selection", url.Values{"all": {"1"}, "filter": {"state=open"}, "do": {"owner"}, "next": {"//evil.example.com/"}}, 200, ""); text(a.data, "form.next") != "/findings" || at(a.data, "preview.findings") == 0.0 {
		t.Errorf("the page before a change of everything: %s", a.body)
	}
	c.post("/findings/change", url.Values{"ids": {id, alpine}, "do": {"owner"}, "owner": {"Platform"}, "next": {"/findings?group=machine"}}, 303, regexp.QuoteMeta("/findings?group=machine"))
	c.want("/findings/save-filter?page=findings&query=" + url.QueryEscape("kev=true"))
	c.post("/filters", url.Values{"page": {"findings"}, "query": {"kev=true&sort=due"}}, 400, "")
	c.post("/filters", url.Values{"page": {"findings"}, "query": {"verdict=exposed"}, "name": {"Exposed"}, "dashboard": {"1"}}, 303, "/findings.*")
	filter := text(c.want("/findings"), "choices.saved.0.id")
	c.post("/filters/"+filter+"/delete", nil, 303, "/findings")

	// Exceptions.
	c.want("/exceptions/new?finding=" + id)
	c.post("/findings/selection", url.Values{"ids": {id, alpine}, "do": {"exception"}}, 200, "")
	soon := time.Now().AddDate(0, 0, 30).Format(time.DateOnly)
	c.post("/exceptions", url.Values{"kind": {"accepted_risk"}, "scope": {"finding"}, "ids": {id}, "expires_at": {"2099-01-01"}}, 400, "")
	c.example("exception-new", "exception-new.error")
	c.want("/exceptions/new?finding=" + id)
	c.post("/exceptions", url.Values{"kind": {"accepted_risk"}, "scope": {"finding"}, "ids": {id}, "reason": {"No way in from outside"}, "expires_at": {soon}, "next": {"/findings/" + id}}, 303, "/findings/"+id)
	exceptions := c.want("/exceptions")
	exception := text(exceptions, "exceptions.0.id")
	if at(exceptions, "accepted") != 1.0 {
		t.Errorf("exceptions: %v", exceptions)
	}
	c.want("/exceptions/" + exception)
	c.post("/exceptions/extend", url.Values{"ids": {exception}, "expires_at": {soon}}, 400, "")
	c.example("exception", "exception.error")
	c.post("/exceptions/extend", url.Values{"ids": {exception}, "reason": {"The window has moved"}, "expires_at": {time.Now().AddDate(0, 0, 60).Format(time.DateOnly)}}, 303, "/exceptions")
	c.want("/exceptions/" + exception)
	c.want("/api/v1/exceptions?state=active")
	c.want("/api/v1/exceptions/" + exception)
	c.want("/api/v1/exceptions/" + exception + "/findings")
	c.post("/exceptions/revoke", url.Values{"ids": {exception}}, 303, "/exceptions")
	made := c.call("POST", "/api/v1/exceptions", map[string]any{"kind": "false_alarm", "scope": "tag", "tag": "web", "detection_id": "CVE-2023-4911", "reason": "A test", "expires_at": soon}, 201)
	second := text(made, "exceptions.0.id")
	c.call("POST", "/api/v1/exceptions/extend", map[string]any{"ids": []string{second}, "reason": "Still", "expires_at": time.Now().AddDate(0, 0, 90).Format(time.DateOnly)}, 200)
	c.call("POST", "/api/v1/exceptions/revoke", map[string]any{"ids": []string{second}}, 200)

	// Due dates.
	c.want("/settings/due-dates")
	c.example("settings-due-dates", "settings-due-dates.first")
	c.post("/settings/due-dates", url.Values{"do": {"save"}, "critical_all": {"soon"}}, 400, "")
	if a = c.post("/settings/due-dates", url.Values{"do": {"preview"}, "kev_all": {"14"}, "high_all": {"30"}, "high_internet": {"7"}}, 200, ""); at(a.data, "preview.added") == 0.0 {
		t.Errorf("the preview: %s", a.body)
	}
	c.example("settings-due-dates", "settings-due-dates.preview")
	c.post("/settings/due-dates", url.Values{"do": {"save"}, "kev_all": {"14"}, "high_all": {"30"}, "high_internet": {"7"}}, 303, "/settings/due-dates")
	c.want("/api/v1/targets")
	rules := map[string]any{"rules": []any{map[string]any{"name": "Exposed by version", "days": 90, "verdicts": []string{"exposed_by_version"}}}}
	c.call("POST", "/api/v1/targets/preview", rules, 200)
	c.call("POST", "/api/v1/targets", rules, 200)
	if d := c.want("/settings/due-dates"); at(d, "custom") != true {
		t.Errorf("a policy that the table cannot show: %v", d)
	}

	// A machine is repaired: the finding is resolved.
	status := filepath.Join(dir, "mounts", "debian12", "var/lib/dpkg/status")
	packages, err := os.ReadFile(status)
	must(err)
	must(os.WriteFile(status, bytes.ReplaceAll(packages, []byte("1:9.2p1-2+deb12u2"), []byte("1:9.2p1-2+deb12u7")), 0o644))
	c.post("/findings/"+id+"/check", nil, 303, "/findings/"+id)
	eventually(t, "the finding to be resolved", func() bool { return text(c.want("/api/v1/findings/"+id), "finding.state") == "resolved" })
	c.want("/findings/" + id)
	c.example("finding", "finding.resolved")
	if closed := c.want("/findings/closed"); at(closed, "resolved") == 0.0 {
		t.Errorf("closed findings: %v", closed)
	}
	c.call("PATCH", "/api/v1/findings/"+id, map[string]any{"note": "too late"}, 409)
	a = c.post("/findings/check", url.Values{"ids": {alpine}, "do": {"check"}}, 303, "/scans/[a-z2-7]{26}")
	eventually(t, "the second scan", ended(strings.TrimPrefix(a.header.Get("Location"), "/scans/")))
	eventually(t, "a third scan", ended(text(c.call("POST", "/api/v1/findings/check", map[string]any{"ids": []string{alpine}}, 201), "id")))

	// Machines, one and many.
	c.want("/machines?tag=web&sort=last_scan")
	c.want("/machines")
	c.want("/machines/" + mounts["debian12"])
	c.want("/machines/" + mounts["debian12"] + "/scans")
	c.want("/machines/" + mounts["debian12"] + "/edit")
	c.post("/machines/"+mounts["debian12"], url.Values{"name": {""}, "importance": {"high"}, "internet": {"yes"}, "enabled": {"1"}}, 400, "")
	c.example("machine-settings", "machine-settings.error")
	c.post("/machines/"+mounts["debian12"], url.Values{"name": {"web-01"}, "tags": {"web, production"}, "owner": {"Platform"}, "importance": {"high"}, "internet": {"yes"}, "notes": {"in the first rack"}, "enabled": {"1"}}, 303, ".*/edit")
	c.want("/machines/" + mounts["debian12"] + "/edit")
	c.want("/api/v1/machines/" + mounts["debian12"])
	c.call("PATCH", "/api/v1/machines/"+mounts["debian12"], map[string]any{"owner": "Web"}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"filter": "tag=web", "add_tags": []string{"linux"}}, 200)
	c.call("PATCH", "/api/v1/machines", map[string]any{"ids": []string{sshID}, "filter": "", "add_tags": []string{"linux"}}, 400)
	c.post("/machines/selection", url.Values{"ids": {sshID, mail}, "do": {"delete"}}, 200, "")
	c.post("/machines/change", url.Values{"ids": {sshID, mail}, "do": {"tag"}, "add_tags": {"ssh"}}, 303, "/machines")
	a = c.post("/machines/change", url.Values{"all": {"1"}, "filter": {"tag=web"}, "do": {"check"}}, 303, "/scans/[a-z2-7]{26}")
	eventually(t, "a scan of a selection", ended(strings.TrimPrefix(a.header.Get("Location"), "/scans/")))
	c.want("/access")
	c.want("/api/v1/access")
	a = c.post("/access/check", url.Values{"ids": {sshID}}, 303, "/scans/[a-z2-7]{26}")
	eventually(t, "an access check", ended(strings.TrimPrefix(a.header.Get("Location"), "/scans/")))
	c.post("/access/acknowledge", url.Values{"ids": {sshID}}, 303, "/access")
	eventually(t, "an access check", ended(text(c.call("POST", "/api/v1/access/check", map[string]any{"ids": []string{sshID}}, 201), "id")))
	c.call("POST", "/api/v1/access/acknowledge", map[string]any{"ids": []string{sshID}}, 200)
	c.want("/api/v1/credentials")
	c.post("/credentials/"+keyID+"/delete", nil, 409, "") // machines use it
	c.example("credential", "credential.error")
	c.want("/credentials/" + keyID)
	c.want("/machines/" + mail + "/delete")
	c.post("/machines/"+mail+"/delete", url.Values{"reason": {"It is gone"}}, 303, "/machines")
	if a = c.send("DELETE", "/api/v1/machines/"+mounts["rocky9"]+"?reason=gone", "", nil); a.status != 204 {
		t.Errorf("deleting a machine: %d %s", a.status, a.body)
	}
	if a = c.get("/machines/" + mounts["rocky9"]); a.status != 404 {
		t.Errorf("a deleted machine: %d", a.status)
	}

	// The machine shows another host key: an admin decides.
	changedHostKey(t, c, target, sshID)

	// Schedules.
	c.want("/schedules/new")
	c.example("schedule", "schedule.new")
	daily := url.Values{"name": {"Nightly"}, "what": {"tags"}, "tags": {"web"}, "cadence": {"weekly"}, "weekdays": {"1", "4"}, "time": {"02:30"}, "zone": {"Europe/Berlin"}, "latest_start": {"06:00"}, "enabled": {"1"}}
	bad := url.Values{"what": {"tags"}, "cadence": {"weekly"}, "time": {"25:99"}, "zone": {"Moon/Crater"}}
	c.post("/schedules", bad, 400, "")
	c.example("schedule", "schedule.error")
	preview := url.Values{"do": {"preview"}}
	for name, v := range daily {
		preview[name] = v
	}
	if a = c.post("/schedules", preview, 200, ""); len(at(a.data, "runs").([]any)) != 5 {
		t.Errorf("the next runs: %s", a.body)
	}
	c.post("/schedules", daily, 303, "/schedules")
	schedule := text(c.want("/schedules"), "schedules.0.id")
	c.want("/schedules/" + schedule)
	c.post("/schedules/"+schedule, daily, 303, "/schedules")
	a = c.post("/schedules/"+schedule+"/run", nil, 303, "/scans/[a-z2-7]{26}")
	eventually(t, "the run of the schedule", ended(strings.TrimPrefix(a.header.Get("Location"), "/scans/")))
	c.want("/api/v1/schedules")
	x := c.call("PATCH", "/api/v1/schedules/"+schedule, map[string]any{"cadence": map[string]any{"kind": "daily", "hour": 3, "zone": "UTC"}}, 200)
	if text(x, "name") != "Nightly" || at(x, "cadence.weekdays") != nil || at(x, "enabled") != true {
		t.Errorf("a schedule after a change of its cadence: %v", x)
	}
	c.want("/api/v1/schedules/" + schedule)
	eventually(t, "the run of the schedule", ended(text(c.call("POST", "/api/v1/schedules/"+schedule+"/run", nil, 201), "id")))
	other := text(c.call("POST", "/api/v1/schedules", map[string]any{"name": "Monthly", "all": true, "cadence": map[string]any{"kind": "monthly", "day": -1, "zone": "UTC"}}, 201), "id")
	if a = c.send("DELETE", "/api/v1/schedules/"+other, "", nil); a.status != 204 {
		t.Errorf("deleting a schedule: %d", a.status)
	}
	big := c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201)
	c.want("/scans/" + text(big, "id"))
	c.send("POST", "/scans/"+text(big, "id")+"/cancel", "application/x-www-form-urlencoded", nil)
	eventually(t, "the end of the cancelled scan", ended(text(big, "id")))
	big = c.call("POST", "/api/v1/scans", map[string]any{"all": true}, 201)
	c.send("POST", "/api/v1/scans/"+text(big, "id")+"/cancel", "", nil)
	eventually(t, "the end of the cancelled scan", ended(text(big, "id")))

	// Discovery.
	c.want("/discovery")
	c.post("/discovery", url.Values{"network": {"8.8.8.0/24"}, "ports": {"22"}}, 400, "")
	c.example("discovery", "discovery.error")
	a = c.post("/discovery", url.Values{"network": {"127.91.0.8/29"}, "other": {port}}, 303, "/discovery/[a-z2-7]{26}")
	search := strings.TrimPrefix(a.header.Get("Location"), "/discovery/")
	eventually(t, "the search", func() bool { return text(c.want("/api/v1/discoveries/"+search), "state") == "completed" })
	if d := c.want("/discovery/" + search); text(d, "new.0.address") != "127.91.0.11" || text(d, "known.0.machine.id") == "" {
		t.Errorf("found: %v", d)
	}
	c.post("/discovery/"+search+"/add", url.Values{"hosts": {"127.91.0.200"}}, 400, "") // was not found
	c.example("discovery-run", "discovery-run.error")
	c.want("/discovery/" + search)
	c.post("/discovery/"+search+"/add", url.Values{"hosts": {"127.91.0.11"}, "names": {"cache-01"}, "credential_id": {keyID}, "tags": {"cache"}}, 303, "/host-keys")
	a = c.post("/discovery", url.Values{"network": {"127.91.0.0/24"}, "ports": {"1"}}, 303, "/discovery/[a-z2-7]{26}")
	c.post("/discovery/"+strings.TrimPrefix(a.header.Get("Location"), "/discovery/")+"/cancel", nil, 303, ".*")
	c.want("/discovery")

	reportsAndMessages(t, c, mounts["debian12"], schedule)
	settingsAndPeople(t, c, password)
	c.post("/schedules/"+schedule+"/delete", nil, 303, "/schedules")

	for path, want := range map[string]string{"/static/app.css": "/*", "/healthz": "ok"} {
		if a := c.send("GET", path, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), want) {
			t.Errorf("%s: %d %.100s", path, a.status, a.body)
		}
	}

	// Every route was called.
	for name, route := range k.routes {
		if !k.called[name] {
			t.Errorf("no test calls %s (%s)", name, route.Access)
		}
	}
	if strings.Contains(r.log.String(), "panic") || strings.Contains(r.log.String(), "level=ERROR") {
		for _, line := range strings.Split(r.log.String(), "\n") {
			if strings.Contains(line, "panic") || strings.Contains(line, "level=ERROR") {
				t.Errorf("the log has %.600s", line)
			}
		}
	}
	k.write()

	r.stop()
	if err := r.wait(t); err != nil {
		t.Errorf("the console does not end cleanly: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
	r.client.CloseIdleConnections()
	var left []string
	for range 50 {
		if left = goroutines(ofTheConsole...); len(left) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(left) > 0 {
		t.Errorf("%d goroutines are left behind, the first one:\n%s", len(left), left[0])
	}
}

// ofTheConsole are the goroutines that run code of the console or that its
// database and its web server have started.
var ofTheConsole = []string{"provaset/internal/", "database/sql.", "net/http.(*Server)"}

// goroutines returns the stacks that have one of the names in them. Those of
// the tests are left out.
func goroutines(names ...string) []string {
	buf := make([]byte, 8<<20)
	var out []string
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if !strings.Contains(g, "_test.go") && !strings.Contains(g, "httptest.") && slices.ContainsFunc(names, func(name string) bool { return strings.Contains(g, name) }) {
			out = append(out, g)
		}
	}
	return out
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// changedHostKey: the machine shows another key. An operator compares, an admin
// decides, and the machine starts again without its history.
func changedHostKey(t *testing.T, c *client, target *fakeSSH, machine string) {
	t.Helper()
	target.change()
	c.post("/machines/"+machine+"/check", url.Values{"do": {"access"}, "next": {"/machines/" + machine}}, 303, "/machines/"+machine)
	eventually(t, "the refused login", func() bool { return text(c.want("/machines/"+machine), "machine.access.error_kind") == "host_key" })
	if s := c.want("/scans/" + text(c.want("/api/v1/scans?machine="+machine), "items.0.id")); text(s, "not_checked.0.error_kind") != "host_key" || len(at(s, "checked").([]any)) != 0 || at(s, "changes") != nil {
		t.Errorf("the page of a refused access check: %v", s)
	}
	c.want("/access")
	c.want("/")
	page := c.want("/host-keys")
	id, fingerprint := text(page, "changed.0.id"), text(page, "changed.0.fingerprint")
	if fingerprint != ssh.FingerprintSHA256(target.key.PublicKey()) {
		t.Fatalf("the changed key: %v", page)
	}
	if k := c.want("/host-keys/" + id); at(k, "changed") != true || text(k, "trusted.0.fingerprint") == "" {
		t.Errorf("the page of a changed key: %v", k)
	}
	c.post("/host-keys/"+id+"/approve", url.Values{"fingerprint": {fingerprint}, "by_hand": {"1"}}, 409, "") // not in the way of a first key
	c.want("/host-keys")
	c.post("/host-keys/"+id+"/approve-changed", url.Values{"fingerprint": {fingerprint}, "history": {"new"}}, 400, "")
	c.example("host-key", "host-key.error")
	c.want("/host-keys/" + id)
	a := c.post("/host-keys/"+id+"/approve-changed", url.Values{"fingerprint": {fingerprint}, "history": {"new"}, "reason": {"It was rebuilt"}}, 303, "/machines/[a-z2-7]{26}")
	rebuilt := strings.TrimPrefix(a.header.Get("Location"), "/machines/")
	if rebuilt == machine {
		t.Error("a machine that starts new keeps its id")
	}
	// Another key once more, and this time nobody wants it.
	target.change()
	c.post("/machines/"+rebuilt+"/check", url.Values{"do": {"scan"}}, 303, "/machines/"+rebuilt)
	eventually(t, "the refused scan", func() bool { return text(c.want("/host-keys"), "changed.0.machine.id") == rebuilt })
	c.post("/host-keys/"+text(c.want("/host-keys"), "changed.0.id")+"/reject", nil, 303, "/host-keys")
}

// customReport collects a basket in the lists, puts a report together without a
// script, looks at its size, makes it, saves it, copies it and plans it.
func customReport(t *testing.T, c *client, machine, technical string, ready func(id string)) {
	t.Helper()
	finding := text(c.want("/findings"), "findings.items.0.id")
	if finding == "" {
		finding = text(c.want("/api/v1/findings?limit=1"), "items.0.id")
	}
	c.post("/reports/basket", url.Values{"do": {"add finding"}, "ids": {finding}}, 303, "/reports/basket")
	c.post("/reports/basket", url.Values{"do": {"add finding"}, "all": {"1"}, "filter": {"state=open"}, "next": {"/findings"}}, 303, "/findings")
	c.post("/reports/basket", url.Values{"do": {"add machine"}, "ids": {machine}}, 303, "/reports/basket")
	c.post("/reports/basket", url.Values{"do": {"add detection"}, "ids": {"CVE-2024-6387"}}, 303, "/reports/basket")
	c.post("/reports/basket", url.Values{"do": {"add"}, "ids": {machine}}, 400, "")
	if n := len(at(c.want("/reports/basket"), "basket.items").([]any)); n < 3 {
		t.Errorf("%d entries in the basket", n)
	}
	c.want("/api/v1/report-basket")
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "machine", "filter": "tag=nowhere"}, 200)
	c.call("POST", "/api/v1/report-basket", map[string]any{"kind": "update", "ids": []string{"x"}}, 400)
	if a := c.send("DELETE", "/api/v1/report-basket?kind=detection&id=CVE-2024-6387", "", nil); a.status != 200 {
		t.Errorf("taking an entry out: %d %s", a.status, a.body)
	}
	c.want("/api/v1/report-catalogue")

	// The page works with forms alone: one more section, one place up.
	c.want("/reports/builder")
	c.want("/reports/builder?starter=engineer&basket=1")
	c.want("/reports/builder?report=" + technical)
	page := c.want("/reports/builder?starter=it_team")
	form := url.Values{"report_zone": {"UTC"}, "page_size": {"letter"}, "covers": {"all"}, "title": {"Only what we chose"}, "cover_note": {"For Monday"}, "formats": {"pdf", "docx", "pptx", "md", "xlsx"}, "from_basket": {"1"}, "period": {"last_days"}, "days": {"30"}}
	for _, x := range []string{"part", "part_heading", "part_text", "part_sort", "part_group", "part_rows", "part_detail", "part_charts"} {
		for _, v := range at(page, "form."+x).([]any) {
			form.Add(x, fmt.Sprint(v))
		}
	}
	for _, v := range at(page, "form.part_columns").([]any) {
		form.Add("part_columns", v.(string))
	}
	with := func(name string, values ...string) url.Values {
		out := url.Values{}
		for k, v := range form {
			out[k] = v
		}
		out[name] = values
		return out
	}
	parts := len(form["part"])
	add := with("do", "add")
	add.Set("add", "text")
	a := c.post("/reports/builder", add, 200, "")
	if n := len(at(a.data, "parts").([]any)); n != parts+1 || at(a.data, fmt.Sprintf("parts.%d.text", parts)) != true {
		t.Errorf("after adding a text: %d parts", n)
	}
	a = c.post("/reports/builder", with("do", "down 0"), 200, "")
	if text(a.data, "form.part.1") != form["part"][0] || !strings.HasPrefix(text(a.data, "form.part_columns.0"), "0 ") {
		t.Errorf("after moving a part: %v %v", at(a.data, "form.part"), at(a.data, "form.part_columns"))
	}
	c.post("/reports/builder", with("do", "remove 0"), 200, "")
	c.post("/reports/builder", with("do", "remove 99"), 400, "")
	c.post("/reports/builder", with("part_heading", "one"), 400, "")
	bad := with("part_rows", "7", "-1", "7", "7", "0", "0", "0", "0")
	bad["part_sort"][2] = "nope"
	bad["title"], bad["do"] = []string{""}, []string{"create"}
	a = c.post("/reports/builder", bad, 400, "")
	if text(a.data, "parts.2.problems.sort") == "" || text(a.data, "parts.1.problems.rows") == "" || text(a.data, "problems.fields.title") == "" {
		t.Errorf("not every problem of the form is there: %v", at(a.data, "problems"))
	}
	c.example("report-builder", "report-builder.error")
	bad["part_sort"][2] = ""
	a = c.post("/reports/builder", with("do", "preview"), 200, "")
	if at(a.data, "preview.exact") != true || at(a.data, "preview.pages") == 0.0 || len(at(a.data, "preview.sections").([]any)) != parts+2 {
		t.Errorf("the preview: %v", at(a.data, "preview"))
	}
	c.example("report-builder", "report-builder.preview")
	a = c.post("/reports/builder", with("do", "create"), 303, "/reports/[a-z2-7]{26}")
	id := strings.TrimPrefix(a.header.Get("Location"), "/reports/")
	ready(id)
	c.want("/reports/" + id)
	for format, begins := range map[string]string{"docx": "PK", "pptx": "PK", "md": "# Only what we chose"} {
		if a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil); a.status != 200 || !strings.HasPrefix(string(a.body), begins) {
			t.Errorf("%s: %d %.60q", format, a.status, a.body)
		}
	}
	named := with("do", "save")
	named.Set("name", "For Monday")
	c.post("/reports/builder", named, 303, "/reports/templates")
	template := text(c.want("/reports/templates"), "templates.0.id")
	c.want("/reports/builder?template=" + template)
	for _, path := range []string{"/reports/templates/", "/reports/new?template="} { // the page of the nine types leads to the other one
		if a := c.get(path + template); a.status != 303 {
			t.Errorf("%s%s: %d", path, template, a.status)
		}
	}
	c.post("/reports/templates/"+template+"/copy", url.Values{"name": {""}}, 303, "/reports/builder\\?template=[a-z2-7]{26}")
	c.want("/reports/plans/new?template=" + template)

	// The same through the API.
	definition := map[string]any{"type": "custom", "title": "By a program", "formats": []string{"md"}, "items": []any{map[string]any{"section": "technical.findings", "group": "owner", "detail": "summary"}, map[string]any{"section": "text", "text": "Hello"}}}
	c.call("POST", "/api/v1/reports/preview", definition, 200)
	c.call("POST", "/api/v1/reports/preview", map[string]any{"type": "custom"}, 400)
	ready(text(c.call("POST", "/api/v1/reports", definition, 201), "reports.0.id"))
	made := text(c.call("POST", "/api/v1/report-templates", map[string]any{"name": "Nightly", "definition": definition}, 201), "id")
	c.want("/api/v1/report-templates/" + made)
	c.call("PATCH", "/api/v1/report-templates/"+made, map[string]any{"name": "Every night"}, 200)
	copied := text(c.call("POST", "/api/v1/report-templates/"+made+"/copy", map[string]any{}, 201), "id")
	plan := text(c.call("POST", "/api/v1/report-plans", map[string]any{"name": "By a program", "template_id": made, "by_hand": true}, 201), "id")
	c.want("/api/v1/report-plans/" + plan)
	c.call("PATCH", "/api/v1/report-plans/"+plan, map[string]any{"definition": definition}, 200)
	// The page of a plan does not know the parts, and does not lose them.
	c.post("/reports/plans/"+plan, url.Values{"name": {"By a program"}, "when": {"hand"}, "type": {"custom"}, "title": {"Another title"}, "formats": {"md"}}, 303, "/reports/plans")
	if n := len(at(c.want("/api/v1/report-plans/"+plan), "definition.items").([]any)); n != 2 {
		t.Errorf("the plan has %d parts after its page was saved", n)
	}
	var logo bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	picture := text(c.call("POST", "/api/v1/report-logos", map[string]any{"data": logo.Bytes()}, 201), "id")
	if a := c.send("GET", "/reports/logos/"+picture, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo of a report: %d %v", a.status, a.header)
	}
	c.call("POST", "/api/v1/report-logos", map[string]any{"data": []byte("GIF89a")}, 400)
	for _, path := range []string{"/api/v1/report-plans/" + plan, "/api/v1/report-templates/" + made, "/api/v1/report-templates/" + copied} {
		if a := c.send("DELETE", path, "", nil); a.status != 204 {
			t.Errorf("deleting %s: %d %s", path, a.status, a.body)
		}
	}
	c.want("/reports/basket")
	c.post("/reports/basket", url.Values{"do": {"clear"}}, 303, "/reports/basket")
}

// reportsAndMessages makes reports in every format, plans one, and sends
// messages to a server whose certificate nobody knows.
func reportsAndMessages(t *testing.T, c *client, machine, schedule string) {
	t.Helper()
	ready := func(id string) {
		t.Helper()
		eventually(t, "the report", func() bool {
			r := c.want("/api/v1/reports/" + id)
			if text(r, "state") == "failed" {
				t.Fatalf("the report failed: %v", r)
			}
			return text(r, "state") == "ready"
		})
	}
	if n := len(at(c.want("/reports/new?type=technical&machine="+machine), "choices.types").([]any)); n != 9 {
		t.Errorf("%d types of reports", n)
	}
	c.post("/reports", url.Values{"type": {"changes"}, "covers": {"tags"}}, 400, "")
	c.example("report-new", "report-new.error")
	c.post("/reports", url.Values{"type": {"technical"}, "title": {"x"}, "covers": {"machines"}, "machine_ids": {"nope"}, "report_zone": {"Moon/Crater"}, "page_size": {"a9"}, "formats": {"docx"}, "sections": {"nope"}, "columns": {"nope"}, "verdicts": {"nope"}, "priorities": {"nope"}}, 400, "")
	c.want("/reports/new?type=technical&machine=" + machine)
	a := c.post("/reports", url.Values{"type": {"technical"}, "title": {"Machine web-01"}, "covers": {"machines"}, "machine_ids": {machine}, "formats": {"pdf", "html"}, "report_zone": {"UTC"}, "page_size": {"a4"}}, 303, "/reports/[a-z2-7]{26}")
	id := strings.TrimPrefix(a.header.Get("Location"), "/reports/")
	ready(id)
	c.want("/reports/" + id)
	for format, begins := range map[string]string{"pdf": "%PDF-", "html": "<!doctype html>", "csv": "report_id,", "xlsx": "PK", "json": "{"} {
		a := c.send("GET", "/reports/"+id+"/files/"+format, "", nil)
		if a.status != 200 || !strings.HasPrefix(strings.ToLower(string(a.body)), strings.ToLower(begins)) || a.header.Get("Provaset-SHA256") != fmt.Sprintf("%x", sha256.Sum256(a.body)) ||
			!strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %v %.60q", format, a.status, a.header, a.body)
		}
	}
	c.post("/reports/"+id, url.Values{"do": {"keep"}}, 303, "/reports/"+id)
	c.want("/reports")
	c.want("/api/v1/reports")
	one := text(c.call("POST", "/api/v1/reports", map[string]any{"type": "executive", "title": "Summary", "formats": []string{"html"}}, 201), "reports.0.id")
	ready(one)
	if a := c.send("GET", "/api/v1/reports/"+one+"/files/html", "", nil); a.status != 200 {
		t.Errorf("a file through the API: %d", a.status)
	}
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{"keep": true}, 200)
	c.call("PATCH", "/api/v1/reports/"+one, map[string]any{}, 400)
	c.post("/reports/change", url.Values{"ids": {one}, "do": {"release"}}, 303, "/reports")
	if a := c.send("DELETE", "/api/v1/reports/"+one, "", nil); a.status != 204 {
		t.Errorf("deleting a report: %d %s", a.status, a.body)
	}

	// A brand with a logo, a template with the brand, a plan with the template.
	c.want("/reports/brands/new")
	c.post("/reports/brands", url.Values{"name": {"Fennmark"}, "accent": {"yellow"}}, 400, "")
	c.example("report-brand", "report-brand.error")
	var logo, form bytes.Buffer
	if err := png.Encode(&logo, image.NewGray(image.Rect(0, 0, 60, 20))); err != nil {
		t.Fatal(err)
	}
	parts := multipart.NewWriter(&form)
	parts.WriteField("name", "Fennmark")
	parts.WriteField("accent", "#1f4e79")
	file, _ := parts.CreateFormFile("logo", "logo.png")
	file.Write(logo.Bytes())
	parts.Close()
	if a := c.send("POST", "/reports/brands", parts.FormDataContentType(), &form); a.status != 303 {
		t.Fatalf("a brand: %d %s", a.status, a.body)
	}
	brand := text(c.want("/reports/brands"), "brands.0.id")
	c.want("/reports/brands/" + brand)
	if a := c.send("GET", "/reports/brands/logo/"+brand, "", nil); a.status != 200 || a.header.Get("Content-Type") != "image/png" {
		t.Errorf("the logo: %d %v", a.status, a.header)
	}
	c.post("/reports/brands/"+brand, url.Values{"name": {"Fennmark"}, "footer": {"Internal"}, "no_logo": {"1"}}, 303, "/reports/brands")
	if a := c.send("GET", "/reports/brands/logo/"+brand, "", nil); a.status != 404 {
		t.Errorf("a removed logo: %d", a.status)
	}
	c.want("/reports/templates/new")
	c.post("/reports/templates", url.Values{"type": {"remediation"}}, 400, "")
	c.example("report-template", "report-template.error")
	definition := url.Values{"name": {"Fixes for an owner"}, "type": {"remediation"}, "title": {"What to install"}, "covers": {"all"}, "per_owner": {"1"}, "formats": {"pdf", "csv"}, "brand_id": {brand}}
	c.post("/reports/templates", definition, 303, "/reports/templates")
	template := text(c.want("/reports/templates"), "templates.0.id")
	c.want("/reports/templates/" + template)
	c.post("/reports/templates/"+template, definition, 303, "/reports/templates")
	c.want("/api/v1/report-templates")
	c.want("/reports/new?template=" + template)
	c.post("/reports/brands/"+brand+"/delete", nil, 409, "") // the template uses it

	c.want("/reports/plans/new")
	c.post("/reports/plans", url.Values{"when": {"cadence"}, "cadence": {"monthly"}, "day": {"31"}, "time": {"07:00"}, "zone": {"UTC"}, "type": {"executive"}}, 400, "")
	c.example("report-plan", "report-plan.error")
	c.post("/reports/plans", url.Values{"name": {"After the nightly scan"}, "when": {"schedule"}, "after_schedule_id": {schedule}, "use_template": {"1"}, "template_id": {template}, "enabled": {"1"}}, 303, "/reports/plans")
	monthly := url.Values{"name": {"Every month"}, "when": {"cadence"}, "cadence": {"monthly"}, "day": {"1"}, "time": {"07:00"}, "zone": {"UTC"}, "type": {"executive"}, "title": {"Month"}, "formats": {"html"},
		"period": {"previous_month"}, "enabled": {"1"}}
	c.post("/reports/plans", monthly, 303, "/reports/plans")
	plan := ""
	for _, p := range at(c.want("/reports/plans"), "plans").([]any) {
		if text(p, "name") == "Every month" {
			plan = text(p, "id")
		}
	}
	if p := c.want("/reports/plans/" + plan); len(at(p, "runs").([]any)) != 5 || text(p, "form.period") != "previous_month" {
		t.Errorf("a plan: %v", p)
	}
	c.post("/reports/plans/"+plan, monthly, 303, "/reports/plans")
	c.post("/reports/plans/"+plan+"/run", nil, 303, "/reports")
	c.want("/api/v1/report-plans")
	ready(text(c.call("POST", "/api/v1/report-plans/"+plan+"/run", nil, 201), "reports.0.id"))
	c.post("/reports/plans/"+plan+"/delete", nil, 303, "/reports/plans")
	c.post("/reports/templates/"+template+"/delete", nil, 409, "") // the other plan uses it
	for _, p := range at(c.want("/reports/plans"), "plans").([]any) {
		c.post("/reports/plans/"+text(p, "id")+"/delete", nil, 303, "/reports/plans")
	}
	c.post("/reports/templates/"+template+"/delete", nil, 303, "/reports/templates")
	customReport(t, c, machine, id, ready)
	c.want("/settings/reports")
	c.post("/settings/reports", url.Values{"attachment_domains": {"not a domain"}}, 400, "")
	c.example("settings-reports", "settings-reports.error")
	c.post("/settings/reports", url.Values{"attachment_domains": {"example.com\nexample.org"}}, 303, "/settings/reports")
	c.want("/settings/reports")

	// Messages.
	hook := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(hook.Close)
	hook.Config.ErrorLog = log.New(io.Discard, "", 0)
	c.want("/settings/notifications/new?kind=webhook")
	c.post("/settings/notifications", url.Values{"kind": {"webhook"}, "name": {"Chat"}, "url": {"http://127.0.0.1/"}, "events": {"scan.failed"}}, 400, "")
	c.example("settings-destination", "settings-destination.error")
	c.post("/settings/notifications", url.Values{"kind": {"smtp"}, "name": {"Mail"}, "host": {"mail example"}, "port": {"0"}, "from": {"nobody"}, "recipients": {"x"}, "daily": {"scan.failed"}, "daily_at": {"07:00"}, "zone": {"Moon/Crater"}, "tls": {"starttls"}}, 400, "")
	send := url.Values{"kind": {"webhook"}, "name": {"Chat"}, "url": {hook.URL + "/hook"}, "secret": {"a shared key of enough letters"}, "events": {"scan.failed", "report.ready"}, "daily": {"finding.exposed"}, "daily_at": {"07:00"}, "zone": {"UTC"}, "enabled": {"1"}}
	a = c.post("/settings/notifications", send, 303, "/settings/notifications/[a-z2-7]{26}")
	to := a.header.Get("Location")
	send.Del("secret") // an empty one keeps what is stored
	c.post(to, send, 303, to)
	c.post(to+"/test", nil, 303, to)
	page := c.want(to)
	if at(page, "destination.has_secret") != true || text(page, "deliveries.0.last_error") == "" {
		t.Errorf("a server with a certificate that nobody knows: %v", page)
	}
	c.want("/settings/notifications")
	c.post("/settings/notifications/deliveries/"+text(page, "deliveries.0.id")+"/resend", nil, 303, to)
	c.post(to+"/delete", nil, 303, "/settings/notifications")
}

// settingsAndPeople: users, tokens, one-time codes, the review workspace, the
// content and the audit log.
func settingsAndPeople(t *testing.T, c *client, password string) {
	t.Helper()
	// Detections, content, review.
	c.want("/detections?conditions=true")
	c.want("/detections")
	c.want("/detections/CVE-2024-6387")
	c.want("/api/v1/detections?severity=high")
	c.want("/api/v1/detections/counts")
	if words := c.want("/api/v1/detections/words"); at(words, "groups.0.label") != "Cryptography" {
		t.Errorf("the words of the catalogue: %v", words)
	}
	c.want("/api/v1/detections/coverage")
	c.want("/detections?origin=feed&platform=debian+12&group=security&product=openssl&type=version")
	c.example("detections", "detections.feed")
	c.want("/detections/CVE-2099-0002")
	c.example("detection", "detection.feed")
	if a := c.get("/api/v1/detections/CVE-2099-0077"); a.status != 404 || !strings.Contains(string(a.body), "The number was rejected") {
		t.Errorf("a detection that was taken back: %d %s", a.status, a.body)
	}
	c.want("/api/v1/detections/CVE-2024-6387")
	c.want("/settings/content")
	c.post("/settings/content/pull", nil, 303, "/settings/content")
	c.call("POST", "/api/v1/content/pull", nil, 200)
	c.want("/api/v1/content/versions")
	if a := c.get("/review"); a.status != 403 { // an admin is no reviewer (decision C6)
		t.Errorf("an admin opens the review workspace: %d", a.status)
	}

	// Another person, who signs in with a one-time password.
	c.want("/settings/users/new")
	c.post("/settings/users", url.Values{"name": {"a b"}, "roles": {"viewer"}}, 400, "")
	c.example("settings-user-new", "settings-user-new.error")
	c.want("/settings/users/new")
	a := c.post("/settings/users", url.Values{"name": {"rob"}, "display_name": {"R. Hale"}, "roles": {"viewer", "reviewer"}}, 200, "")
	rob, first := text(a.data, "user.id"), text(a.data, "password")
	c.want("/settings/users")
	c.want("/settings/users/" + rob)
	other := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	other.want("/login?next=" + url.QueryEscape("/review"))
	other.post("/login", url.Values{"name": {"rob"}, "password": {"wrong"}, "next": {"/review"}}, 400, "")
	c.example("login", "login.error")
	time.Sleep(1100 * time.Millisecond) // the wait after a wrong password
	other.want("/login?next=" + url.QueryEscape("/review"))
	other.post("/login", url.Values{"name": {"rob"}, "password": {first}}, 303, "/account")
	if a := other.get("/review"); a.status != 403 || text(a.data, "error.code") != "account_incomplete" {
		t.Errorf("before the new password: %d %s", a.status, a.body)
	}
	other.want("/account")
	c.example("account", "account.password")
	other.post("/account/password", url.Values{"new": {"short"}, "repeat": {"short"}}, 400, "")
	c.example("account", "account.error")
	other.post("/account/password", url.Values{"new": {"seven grey herons"}, "repeat": {"seven grey herons"}}, 303, "/account")

	review := other.want("/review")
	item := ""
	for _, i := range at(review, "items").([]any) {
		if at(i, "ready") == true {
			item = text(i, "detection_id")
		}
	}
	if item == "" { // the sample detections have a name already: take it out of one
		file := filepath.Join(c.r.cfg.ReviewDir, "CVE-2024-6387.json")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		data = regexp.MustCompile(`("reviewed_by":\s*)\[[^\]]*\]`).ReplaceAll(data, []byte("${1}[]"))
		if err := os.WriteFile(file, data, 0o644); err != nil {
			t.Fatal(err)
		}
		item = "CVE-2024-6387"
		other.want("/review")
	}
	page := other.want("/review/" + item)
	digest, questions := text(page, "item.sha256"), len(at(page, "checklist").([]any))
	machine := text(page, "machines.0.id")
	for _, m := range at(page, "machines").([]any) {
		if text(m, "name") == "edge-01" {
			machine = text(m, "id")
		}
	}
	if a := other.post("/review/"+item+"/evaluate", url.Values{"machine_id": {machine}}, 200, ""); at(a.data, "tried") != true {
		t.Errorf("a try on a machine: %s", a.body)
	}
	c.example("review-item", "review-item.tried")
	other.post("/review/"+item, url.Values{"sha256": {digest}, "decision": {"rejected"}}, 400, "") // without a comment
	c.example("review-item", "review-item.error")
	other.post("/review/"+item, url.Values{"sha256": {digest}, "decision": {"approved"}, "yes": {"0"}}, 400, "") // eleven questions are open
	other.want("/review/" + item)
	yes := url.Values{"sha256": {digest}, "decision": {"approved"}, "yes": {}}
	for i := range questions {
		yes.Add("yes", fmt.Sprint(i))
	}
	other.post("/review/"+item, yes, 303, "/review")
	other.want("/review")

	// One-time codes.
	a = other.post("/account/totp", nil, 200, "")
	secret := text(a.data, "secret")
	other.post("/account/totp/confirm", url.Values{"code": {"000000"}}, 400, "")
	c.example("account-code", "account-code.error")
	other.post("/account/totp", nil, 200, "")
	time.Sleep(1100 * time.Millisecond)
	a = other.post("/account/totp/confirm", url.Values{"code": {code(t, secret, time.Now())}}, 200, "")
	codes := at(a.data, "codes").([]any)
	if len(codes) != 10 {
		t.Errorf("%d recovery codes", len(codes))
	}
	other.post("/logout", nil, 303, "/login")
	if n := other.get("/login").page.Notice; n != "You are signed out." {
		t.Errorf("after signing out: %q", n)
	}
	other.want("/login")
	other.post("/login", url.Values{"name": {"rob"}, "password": {"seven grey herons"}, "next": {"/findings"}}, 303, regexp.QuoteMeta("/login/code?next=%2Ffindings"))
	other.want("/login/code?next=%2Ffindings")
	other.post("/login/code", url.Values{"code": {"nonsense"}}, 400, "")
	c.example("login-code", "login-code.error")
	time.Sleep(1100 * time.Millisecond)
	other.want("/login/code?next=%2Ffindings")
	other.post("/login/code", url.Values{"code": {codes[0].(string)}, "next": {"/findings"}}, 303, "/findings")
	other.want("/reauth?next=%2Faccount")
	other.post("/reauth", url.Values{"password": {"wrong"}}, 400, "")
	c.example("reauth", "reauth.error")
	time.Sleep(1100 * time.Millisecond)
	other.want("/reauth?next=%2Faccount")
	other.post("/reauth", url.Values{"password": {"seven grey herons"}, "next": {"/account"}}, 303, "/account")
	a = other.post("/account/totp/recovery-codes", nil, 200, "")
	if at(a.data, "replaced") != true {
		t.Errorf("new codes: %s", a.body)
	}
	other.want("/account")
	mine := text(c.post("/account/totp", nil, 200, "").data, "secret")
	c.post("/account/totp/confirm", url.Values{"code": {code(t, mine, time.Now())}}, 200, "")
	c.post("/account/totp/disable", nil, 303, "/account")

	// An admin takes care of the account.
	user := "/settings/users/" + rob
	c.post(user, url.Values{"display_name": {"rob"}, "roles": {"viewer"}, "enabled": {"1"}}, 400, "")
	c.example("settings-user", "settings-user.error")
	c.post(user, url.Values{"display_name": {"R. Hale"}, "roles": {"viewer"}, "enabled": {"1"}}, 303, user)
	if a := other.get("/api/v1/machines"); a.status != 401 {
		t.Errorf("a session after a change of the roles: %d", a.status)
	}
	c.post(user+"/reset-totp", nil, 303, user)
	c.post(user+"/sessions/end", nil, 303, user)
	c.post(user+"/reset-password", nil, 200, "")
	c.want(user)
	own := text(c.want("/account"), "account.user.id")
	c.post("/settings/users/"+own, url.Values{"display_name": {"Anna Example"}, "roles": {"viewer"}, "enabled": {"1"}}, 409, "") // the last admin
	c.post(user+"/delete", nil, 303, "/settings/users")

	// Tokens.
	c.want("/settings/tokens")
	c.post("/settings/tokens", url.Values{"name": {"Pipeline"}, "roles": {"reviewer"}, "expires_at": {time.Now().AddDate(0, 0, 9).Format(time.DateOnly)}}, 400, "")
	c.example("settings-tokens", "settings-tokens.error")
	a = c.post("/settings/tokens", url.Values{"name": {"Pipeline"}, "roles": {"operator"}, "expires_at": {time.Now().AddDate(0, 0, 9).Format(time.DateOnly)}}, 200, "")
	program := &client{t: t, r: c.r, cookies: map[string]string{}, token: text(a.data, "text"), tracker: c.tracker}
	program.want("/api/v1/machines")
	program.call("POST", "/api/v1/targets", map[string]any{"off": true}, 403)
	if a := program.get("/machines"); a.status != 401 {
		t.Errorf("a token on a page: %d", a.status)
	}
	c.want("/settings/tokens")
	c.post("/settings/tokens/"+text(a.data, "token.id")+"/revoke", nil, 303, "/settings/tokens")
	if a := program.get("/api/v1/machines"); a.status != 401 {
		t.Errorf("a revoked token: %d", a.status)
	}

	// The audit log knows about it, and has no secret.
	if l := c.want("/settings/audit?area=settings&outcome=ok&from=2026-01-01"); at(l, "entries.0") == nil {
		t.Errorf("the audit log: %v", l)
	}
	today := time.Now().UTC().Format(time.DateOnly)
	if l := c.want("/settings/audit?from=" + today + "&to=" + today); at(l, "total") == 0.0 {
		t.Error("the last day of the filter is not part of it")
	}
	c.want("/settings/audit?q=nothing-like-this")
	c.example("settings-audit", "settings-audit.empty")
	c.want("/settings/audit")
	a = c.send("GET", "/settings/audit/export", "", nil)
	if a.status != 200 || bytes.Count(a.body, []byte("\n")) < 50 {
		t.Errorf("the export of the audit log: %d %.200s", a.status, a.body)
	}
	for _, never := range []string{password, secret, first, codes[0].(string), program.token, "a shared key", "PRIVATE KEY"} {
		if bytes.Contains(a.body, []byte(never)) || strings.Contains(c.r.log.String(), never) {
			t.Errorf("the audit log or the log has %q", never)
		}
	}

	c.post("/account/password", url.Values{"current": {password}, "new": {"a ferry to the island"}, "repeat": {"a ferry to the island"}}, 303, "/account")
	again := &client{t: t, r: c.r, cookies: map[string]string{}, tracker: c.tracker}
	again.post("/login", url.Values{"name": {"anna"}, "password": {"a ferry to the island"}}, 303, "/")
	for _, s := range at(c.want("/account"), "sessions").([]any) {
		if at(s, "current") == false {
			c.post("/account/sessions/end", url.Values{"id": {text(s, "id")}}, 303, "/account")
		}
	}
	if a := again.get("/"); a.status != 401 {
		t.Errorf("an ended session: %d", a.status)
	}
	c.want("/account")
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

// write stores the data of every page as an example. What was a secret in the
// console of this test is replaced by a text that shows what stands there.
func (k *tracker) write() {
	if os.Getenv(pagesVariable) == "" {
		return
	}
	dir := filepath.Join("web", "testdata", "pages")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		k.t.Fatal(err)
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, file := range old {
		os.Remove(file)
	}
	for name, body := range k.pages {
		var page map[string]any
		if err := json.Unmarshal(body, &page); err != nil {
			k.t.Fatal(err)
		}
		data, _ := page["data"].(map[string]any)
		replace := func(field string, v any) {
			if data[field] != nil {
				data[field] = v
			}
		}
		switch page["page"] {
		case "settings-token":
			replace("text", "provaset_EXAMPLE")
		case "settings-password":
			replace("password", "EXAMPLE")
		case "account-recovery":
			replace("codes", []string{"EXAMPLE-01", "EXAMPLE-02", "EXAMPLE-03", "EXAMPLE-04", "EXAMPLE-05", "EXAMPLE-06", "EXAMPLE-07", "EXAMPLE-08", "EXAMPLE-09", "EXAMPLE-10"})
		case "account-code":
			replace("secret", "EXAMPLE")
			replace("url", "otpauth://totp/EXAMPLE")
			replace("picture", "")
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(page); err != nil {
			k.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(k.clean.Replace(b.String())), 0o644); err != nil {
			k.t.Fatal(err)
		}
	}
}
