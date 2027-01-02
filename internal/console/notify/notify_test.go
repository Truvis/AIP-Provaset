package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"provaset/internal/console/core"
)

func TestRolesOfEveryMethod(t *testing.T) {
	b := newBench(t)
	id := core.NewID()
	for name, do := range map[string]func(p core.Principal) error{
		"List":       func(p core.Principal) error { _, err := b.svc.List(ctx, p, core.Page{}); return err },
		"Get":        func(p core.Principal) error { _, err := b.svc.Get(ctx, p, id); return err },
		"Save":       func(p core.Principal) error { _, err := b.svc.Save(ctx, p, core.DestinationInput{}); return err },
		"Delete":     func(p core.Principal) error { return b.svc.Delete(ctx, p, id) },
		"Test":       func(p core.Principal) error { _, err := b.svc.Test(ctx, p, id); return err },
		"Resend":     func(p core.Principal) error { _, err := b.svc.Resend(ctx, p, id); return err },
		"Deliveries": func(p core.Principal) error { _, err := b.svc.Deliveries(ctx, p, "", core.Page{}); return err },
	} {
		for _, role := range core.AllRoles() {
			denied := errors.Is(do(as(role)), core.ErrForbidden)
			if denied == (role == core.RoleAdmin) {
				t.Errorf("%s as %s: denied %v", name, role, denied)
			}
		}
	}
}

func TestFormsAreChecked(t *testing.T) {
	b := newBench(t)
	good := mailTo("127.0.0.1:587")
	hook := core.Destination{Name: "Hook", Kind: core.DestinationWebhook, Address: "https://127.0.0.1/hook", Enabled: true}
	const key = "a secret of enough letters"
	for name, tc := range map[string]struct {
		field, secret string
		from          core.Destination
		edit          func(d *core.Destination)
	}{
		"kind":                {"kind", "", good, func(d *core.Destination) { d.Kind = "sms" }},
		"no name":             {"name", "", good, func(d *core.Destination) { d.Name = " " }},
		"name with a break":   {"name", "", good, func(d *core.Destination) { d.Name = "a\r\nBcc: x@example.com" }},
		"no port":             {"address", "", good, func(d *core.Destination) { d.Address = "mail.example.com" }},
		"port 0":              {"address", "", good, func(d *core.Destination) { d.Address = "127.0.0.1:0" }},
		"host with a break":   {"address", "", good, func(d *core.Destination) { d.Address = "mail\r\n.example.com:25" }},
		"not allowed":         {"address", "", good, func(d *core.Destination) { d.Address = "127.0.0.2:25" }},
		"from":                {"from", "", good, func(d *core.Destination) { d.From = "nobody" }},
		"from with a break":   {"from", "", good, func(d *core.Destination) { d.From = "a@example.com\r\nBcc: b@example.com" }},
		"from hides":          {"from", "", good, func(d *core.Destination) { d.From = "\"a\u202eb\" <a@example.com>" }},
		"no recipient":        {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{" "} }},
		"recipient with a ,":  {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{"a@example.com,b@example.com"} }},
		"recipient with a >":  {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{"a@example.com> SIZE=1"} }},
		"recipient break":     {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{"a@example.com\r\nDATA"} }},
		"recipient with name": {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{"A <a@example.com>"} }},
		"recipient, no ascii": {"recipients", "", good, func(d *core.Destination) { d.Recipients = []string{"\u0430dmin@example.com"} }},
		"51 recipients":       {"recipients", "", good, func(d *core.Destination) { d.Recipients = many(51) }},
		"user, no password":   {"secret", "", good, func(d *core.Destination) { d.Username = "u" }},
		"password, no user":   {"username", "pw", good, func(d *core.Destination) {}},
		"user with a zero":    {"username", "pw", good, func(d *core.Destination) { d.Username = "a\x00b" }},
		"event":               {"events", "", good, func(d *core.Destination) { d.Events = []core.NoticeKind{"machine.sold"} }},
		"test as an event":    {"events", "", good, func(d *core.Destination) { d.Events = []core.NoticeKind{core.NoticeDestinationTest} }},
		"at once and daily": {"daily", "", good, func(d *core.Destination) {
			d.Zone = "UTC"
			d.Events, d.Daily = one(core.NoticeScanFailed), one(core.NoticeScanFailed)
		}},
		"daily without a zone": {"zone", "", good, func(d *core.Destination) { d.Daily = one(core.NoticeScanFailed) }},
		"time":                 {"daily_at", "", good, func(d *core.Destination) { d.DailyAt.Hour = 24 }},
		"http":                 {"address", key, hook, func(d *core.Destination) { d.Address = "http://127.0.0.1/hook" }},
		"user in the address":  {"address", key, hook, func(d *core.Destination) { d.Address = "https://a:b@127.0.0.1/" }},
		"hook not allowed":     {"address", key, hook, func(d *core.Destination) { d.Address = "https://169.254.169.254/latest" }},
		"no key":               {"secret", "", hook, func(d *core.Destination) {}},
		"short key":            {"secret", "short", hook, func(d *core.Destination) {}},
	} {
		d := tc.from
		d.Recipients = slices.Clone(d.Recipients)
		tc.edit(&d)
		_, err := b.svc.Save(ctx, admin, core.DestinationInput{Destination: d, Secret: []byte(tc.secret)})
		if e := core.AsError(err); e == nil || e.Code != core.CodeInvalid || e.Field != tc.field {
			t.Errorf("%s: %v, want a problem with %s", name, err, tc.field)
		}
	}
	d := b.save(t, good, "")
	if d.CreatedBy.Name != admin.Name || !d.Enabled || d.HasSecret {
		t.Errorf("stored as %+v", d)
	}
	b.save(t, hook, key)
}

func one(k core.NoticeKind) []core.NoticeKind { return []core.NoticeKind{k} }

func many(n int) (out []string) {
	for i := range n {
		out = append(out, fmt.Sprintf("a%d@example.com", i))
	}
	return out
}

// The stored password never goes to another server or for another user than
// the one it was typed for.
func TestTheSecretBelongsToTheServer(t *testing.T) {
	b := newBench(t)
	d := mailTo("127.0.0.1:587")
	d.Username = "provaset"
	d = b.save(t, d, "the password")
	if !d.HasSecret {
		t.Fatal("no secret is stored")
	}
	d.Name = "Another name"
	if d = b.save(t, d, ""); !d.HasSecret {
		t.Error("an edit without a password lost it")
	}
	moved := d
	moved.Address = "127.0.0.1:2587"
	_, err := b.svc.Save(ctx, admin, core.DestinationInput{Destination: moved})
	if e := wantCode(t, err, core.CodeInvalid); e.Field != "secret" {
		t.Errorf("another server: %v", err)
	}
	other := d
	other.Username = "root"
	if _, err := b.svc.Save(ctx, admin, core.DestinationInput{Destination: other}); err == nil {
		t.Error("another user got the stored password")
	}
	b.save(t, moved, "typed again")
	data, _ := json.Marshal(b.must(b.svc.List(ctx, admin, core.Page{})))
	if strings.Contains(string(data), "password") || strings.Contains(string(data), "typed again") {
		t.Errorf("a list has the secret: %s", data)
	}
	b.view(t, func(r core.Reader) error {
		sealed, err := r.DestinationSecret(ctx, d.ID)
		if bytes.Contains(sealed, []byte("typed")) || len(sealed) == 0 {
			t.Error("the secret is not sealed")
		}
		return err
	})
}

func (b *bench) must(l core.List[core.Destination], err error) core.List[core.Destination] {
	if err != nil {
		panic(err)
	}
	return l
}

func (b *bench) view(t testing.TB, f func(r core.Reader) error) {
	t.Helper()
	if err := b.store.View(ctx, f); err != nil {
		t.Fatal(err)
	}
}

// Who gets a notice, when, and with which files.
func TestWhoGetsWhat(t *testing.T) {
	b := newBench(t)
	add := func(name string, on bool, events, daily []core.NoticeKind) core.Destination {
		d := mailTo("127.0.0.1:587", events...)
		d.Name, d.Daily, d.Enabled, d.Zone, d.DailyAt = name, daily, on, "Europe/Berlin", core.TimeOfDay{Hour: 7}
		return b.save(t, d, "")
	}
	ready := one(core.NoticeReportReady)
	now, daily, other, off := add("now", true, ready, nil), add("daily", true, nil, ready), add("other", true, one(core.NoticeScanFailed), nil), add("off", false, ready, nil)
	n := core.Notice{Kind: core.NoticeReportReady, At: testNow, Subject: "s", ReportID: "r", Path: "/reports/r", Attach: []core.ReportFormat{core.FormatPDF}, Destinations: []string{daily.ID, other.ID, off.ID, core.NewID()}}
	b.notify(t, n)
	for _, tc := range []struct {
		d      core.Destination
		n      int
		digest bool
		files  int
		at     time.Time
	}{
		{now, 1, false, 0, testNow},
		{daily, 1, false, 1, testNow}, // it is named, so it does not wait for the summary
		{other, 1, false, 1, testNow},
		{off, 0, false, 0, time.Time{}},
	} {
		l := b.deliveries(t, tc.d.ID)
		if len(l) != tc.n {
			t.Errorf("%s: %d deliveries, want %d", tc.d.Name, len(l), tc.n)
			continue
		}
		if tc.n > 0 && (l[0].Digest != tc.digest || len(l[0].Notice.Attach) != tc.files || !l[0].NextAttemptAt.Equal(tc.at) || l[0].Notice.Destinations != nil) {
			t.Errorf("%s: %+v", tc.d.Name, l[0])
		}
	}
	n.Destinations = nil
	b.notify(t, n)
	l := b.deliveries(t, daily.ID)
	if want := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC); len(l) != 2 || !l[0].Digest && !l[1].Digest || !slices.ContainsFunc(l, func(x core.Delivery) bool { return x.Digest && x.NextAttemptAt.Equal(want) }) {
		t.Errorf("the daily summary: %+v", l)
	}
	// A change that is rolled back tells nobody.
	before := len(b.deliveries(t, ""))
	b.store.Update(ctx, func(tx core.Tx) error {
		if err := b.svc.Notify(ctx, tx, n); err != nil {
			t.Fatal(err)
		}
		return errors.New("the change failed")
	})
	if after := len(b.deliveries(t, "")); after != before {
		t.Errorf("%d deliveries of a change that never was", after-before)
	}
}

func TestSwitchedOff(t *testing.T) {
	b := newBench(t)
	d := b.save(t, mailTo("127.0.0.1:587", core.NoticeScanFailed), "")
	b.svc.on = false
	b.notify(t, failedScan())
	if n := len(b.deliveries(t, "")); n != 0 {
		t.Errorf("%d deliveries although notifications are off", n)
	}
	for _, err := range []error{
		func() error { _, err := b.svc.Save(ctx, admin, core.DestinationInput{Destination: d}); return err }(), func() error { _, err := b.svc.Test(ctx, admin, d.ID); return err }(),
	} {
		if e := wantCode(t, err, core.CodeNotImplemented); !strings.Contains(e.Message, "network.notification_networks") {
			t.Errorf("the message does not name the setting: %s", e.Message)
		}
	}
	// What waits for a destination that is switched off does not come later.
	b.svc.on = true
	b.notify(t, failedScan())
	d.Enabled = false
	b.save(t, d, "")
	if l := b.deliveries(t, d.ID); len(l) != 1 || l[0].State != core.DeliveryFailed || l[0].LastError != "The destination was switched off." {
		t.Errorf("%+v", l)
	}
}

// parts reads a mail: its headers and its parts by content type.
func parts(t testing.TB, data string) (mail.Header, map[string]string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatalf("%v in %s", err, data)
	}
	out := map[string]string{}
	var walk func(kind string, r io.Reader)
	walk = func(kind string, r io.Reader) {
		typ, params, err := mime.ParseMediaType(kind)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(typ, "multipart/") {
			t.Fatalf("no multipart: %s", kind)
		}
		mr := multipart.NewReader(r, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			kind := p.Header.Get("Content-Type")
			if strings.HasPrefix(kind, "multipart/") {
				walk(kind, p)
				continue
			}
			var body io.Reader = p
			if p.Header.Get("Content-Transfer-Encoding") == "quoted-printable" {
				body = quotedprintable.NewReader(p)
			}
			text, err := io.ReadAll(body)
			if err != nil {
				t.Fatal(err)
			}
			typ, _, _ := mime.ParseMediaType(kind)
			out[typ] = strings.ReplaceAll(string(text), "\r\n", "\n")
			if d := p.Header.Get("Content-Disposition"); d != "" {
				out["file "+typ] = d
			}
		}
	}
	walk(m.Header.Get("Content-Type"), m.Body)
	return m.Header, out
}

func TestMail(t *testing.T) {
	for name, server := range map[string]*mailServer{
		"STARTTLS and PLAIN":     {auth: "PLAIN LOGIN", login: "provaset:top secret"},
		"TLS at once and LOGIN":  {implicit: true, auth: "LOGIN", login: "provaset:top secret"},
		"STARTTLS without login": {},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			server.config = b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")
			d := mailTo(server.start(t), core.NoticeScanFailed)
			d.ImplicitTLS, d.Recipients = server.implicit, []string{"ops@example.com", "boss@example.org"}
			secret := ""
			if server.auth != "" {
				d.Username, secret = "provaset", "top secret"
			}
			d = b.save(t, d, secret)
			b.notify(t, failedScan())
			b.round(t)
			got := server.got()
			if len(got) != 1 {
				t.Fatalf("%d mails, deliveries %+v", len(got), b.deliveries(t, d.ID))
			}
			m := got[0]
			if m.from != "provaset@example.com" || !slices.Equal(m.to, d.Recipients) || !m.tls || m.password != secret {
				t.Errorf("got %+v", m)
			}
			for _, line := range server.plain {
				if !strings.HasPrefix(line, "EHLO ") && line != "STARTTLS" {
					t.Errorf("the client said %q without TLS", line)
				}
			}
			h, body := parts(t, m.data)
			for k, want := range map[string]string{"From": `"Provaset" <provaset@example.com>`, "To": "ops@example.com, boss@example.org", "Subject": "Provaset: The scan Nightly failed on 3 machines", "Auto-Submitted": "auto-generated", "Mime-Version": "1.0"} {
				if h.Get(k) != want {
					t.Errorf("%s is %q, want %q", k, h.Get(k), want)
				}
			}
			if at, err := h.Date(); err != nil || !at.Equal(testNow) {
				t.Errorf("date %v %v", at, err)
			}
			for _, kind := range []string{"text/plain", "text/html"} {
				for _, want := range []string{"The scan Nightly failed on 3 machines", "web-01: no connection", "https://scanner.example.com/scans/abc", "25 December 2026, 07:00 UTC", "Mail to operations"} {
					if !strings.Contains(body[kind], want) {
						t.Errorf("%s lacks %q:\n%s", kind, want, body[kind])
					}
				}
			}
			if strings.Contains(body["text/html"], "src=") || strings.Contains(body["text/html"], "url(") {
				t.Error("the mail loads something")
			}
			for _, line := range strings.Split(m.data, "\r\n") {
				if len(line) > 998 || strings.Contains(line, "\n") {
					t.Errorf("a line is too long or ends without a carriage return: %.80q", line)
				}
			}
			l := b.deliveries(t, d.ID)
			if l[0].State != core.DeliveryDelivered || l[0].Attempts != 1 || !l[0].DeliveredAt.Equal(testNow) || l[0].LastError != "" {
				t.Errorf("%+v", l[0])
			}
			b.round(t)
			if len(server.got()) != 1 {
				t.Error("the mail was sent twice")
			}
			if secret != "" && strings.Contains(b.log.String(), secret) {
				t.Error("the log has the password")
			}
		})
	}
}

// Without TLS that can be trusted nothing is sent, and the page says why.
func TestMailNeedsTLS(t *testing.T) {
	b := newBench(t)
	stranger := newAuthority(t)
	soon := time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		server *mailServer
		want   string
	}{
		"no STARTTLS":   {&mailServer{noTLS: true, auth: "PLAIN"}, "does not offer STARTTLS"},
		"unknown":       {&mailServer{config: stranger.server(t, soon, "127.0.0.1"), auth: "PLAIN"}, "signed by nobody"},
		"other name":    {&mailServer{config: b.auth.server(t, soon, "mail.example.com"), auth: "PLAIN"}, "for another name"},
		"expired":       {&mailServer{config: b.auth.server(t, time.Now().Add(-time.Minute), "127.0.0.1"), auth: "PLAIN"}, "has expired"},
		"unknown, now":  {&mailServer{implicit: true, config: stranger.server(t, soon, "127.0.0.1"), auth: "PLAIN"}, "signed by nobody"},
		"wrong login":   {&mailServer{config: b.auth.server(t, soon, "127.0.0.1"), auth: "PLAIN", login: "a:b"}, "The login failed: 535 5.7.8 wrong user or password"},
		"other methods": {&mailServer{config: b.auth.server(t, soon, "127.0.0.1"), auth: "CRAM-MD5"}, "neither PLAIN nor LOGIN"},
	} {
		d := mailTo(tc.server.start(t))
		d.Name, d.ImplicitTLS, d.Username = name, tc.server.implicit, "provaset"
		d = b.save(t, d, "top secret")
		x, err := b.svc.Test(ctx, admin, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if x.State != core.DeliveryFailed || !strings.Contains(x.LastError, tc.want) {
			t.Errorf("%s: %s %q, want %q", name, x.State, x.LastError, tc.want)
		}
		if len(tc.server.got()) != 0 {
			t.Errorf("%s: a mail was sent", name)
		}
		for _, l := range tc.server.plain {
			if strings.Contains(l, "AUTH") || strings.Contains(l, "MAIL") {
				t.Errorf("%s: %q was sent without TLS", name, l)
			}
		}
	}
}

// Text of machines and people cannot add a header, end the mail or start a
// second one.
func TestHeaderInjection(t *testing.T) {
	b := newBench(t)
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")}
	b.save(t, mailTo(server.start(t), core.NoticeScanFailed, core.NoticeReportReady), "")
	evil := []string{"x\r\nBcc: victim@example.com", "x\nSubject: other\n\nbody", "a\r\n.\r\nMAIL FROM:<evil@example.com>\r\nRCPT TO:<victim@example.com>\r\nDATA", ".", "=?utf-8?q?x?=\r\n y", "\u202efdp.exe", "<script>alert(1)</script>", `"><img src=x>`, "日本語 \U0001F600 " + strings.Repeat("ä", 400), "\xff\x00"}
	for _, e := range evil {
		b.notify(t, core.Notice{Kind: core.NoticeScanFailed, At: testNow, Subject: e, Lines: []string{e, "."}, Path: "/x\r\nBcc: v@example.com\"><script>"})
		b.round(t)
	}
	got := server.got()
	if len(got) != len(evil) {
		t.Fatalf("%d mails, want %d", len(got), len(evil))
	}
	allowed := []string{"From", "To", "Subject", "Date", "Message-Id", "Auto-Submitted", "Mime-Version", "Content-Type"}
	for i, m := range got {
		if !slices.Equal(m.to, []string{"ops@example.com"}) || m.from != "provaset@example.com" {
			t.Errorf("%q changed the envelope: %+v", evil[i], m)
		}
		h, body := parts(t, m.data)
		for k, v := range h {
			if !slices.Contains(allowed, k) || len(v) != 1 {
				t.Errorf("%q made the header %s: %q", evil[i], k, v)
			}
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(h.Get("Subject"))
		if want := strings.ReplaceAll(core.Visible(strings.ToValidUTF8(evil[i], "\uFFFD"), 200), "=?", "= ?"); err != nil || !strings.HasPrefix(want, strings.TrimPrefix(subject, "Provaset: ")) && !strings.Contains(subject, "[...]") {
			t.Errorf("subject %q, want %q", subject, want)
		}
		if strings.Contains(body["text/html"], "<script") || strings.Contains(body["text/html"], "<img") {
			t.Errorf("%q is in the HTML as it is", evil[i])
		}
		if !strings.Contains(body["text/plain"], "\n.\n") {
			t.Errorf("a line with a dot is lost in\n%s", body["text/plain"])
		}
	}
}

// hook is a receiver of webhooks that checks the signature as the
// documentation tells it.
type hook struct {
	key    string
	mu     sync.Mutex
	status int
	bodies []string
	bad    []string
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	mac := hmac.New(sha256.New, []byte(h.key))
	mac.Write([]byte(r.Header.Get("Provaset-Timestamp") + "." + string(body)))
	if r.Header.Get("Provaset-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		h.bad = append(h.bad, fmt.Sprint(r.Header))
	}
	h.bodies = append(h.bodies, r.Header.Get("Provaset-Timestamp")+" "+string(body))
	if h.status != 0 {
		w.Header().Set("Location", "https://127.0.0.1:1/other")
		w.WriteHeader(h.status)
	}
	w.Write([]byte("hostile text\r\n"))
}

func (b *bench) hook(t testing.TB, h *hook, events ...core.NoticeKind) core.Destination {
	t.Helper()
	server := httptest.NewUnstartedServer(h)
	server.TLS = b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")
	server.StartTLS()
	t.Cleanup(server.Close)
	h.key = "a shared key of enough letters"
	return b.save(t, core.Destination{Name: "Hook", Kind: core.DestinationWebhook, Address: server.URL + "/in/token-in-the-path", Events: events, Enabled: true}, h.key)
}

func TestWebhook(t *testing.T) {
	b := newBench(t)
	h := &hook{}
	d := b.hook(t, h, core.NoticeScanFailed)
	b.notify(t, failedScan())
	b.round(t)
	if len(h.bodies) != 1 || len(h.bad) != 0 {
		t.Fatalf("%d messages, wrong ones: %v, %+v", len(h.bodies), h.bad, b.deliveries(t, d.ID))
	}
	stamp, body, _ := strings.Cut(h.bodies[0], " ")
	if stamp != strconv.FormatInt(testNow.Unix(), 10) {
		t.Errorf("timestamp %s", stamp)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	x := b.deliveries(t, d.ID)[0]
	e := got["events"].([]any)[0].(map[string]any)
	if got["console"] != "https://scanner.example.com/" || got["summary"] != false || e["id"] != x.ID || e["kind"] != "scan.failed" || e["name"] != "Scan failed" || e["url"] != "https://scanner.example.com/scans/abc" ||
		e["at"] != "2026-12-25T07:00:00Z" || e["subject"] != "The scan Nightly failed on 3 machines" || len(e["lines"].([]any)) != 2 {
		t.Errorf("got %s", body)
	}
	if x.State != core.DeliveryDelivered {
		t.Errorf("%+v", x)
	}
	// Answers that are none of success.
	for status, want := range map[int]string{403: "403 Forbidden", 500: "500 Internal Server Error", 302: "302 Found. Provaset follows no redirect. Write the final address"} {
		h.status = status
		x, err := b.svc.Test(ctx, admin, d.ID)
		if err != nil || x.State != core.DeliveryFailed || x.LastError != want {
			t.Errorf("%d: %+v, %v", status, x, err)
		}
	}
	// Nobody listens there any more. The address holds a secret of the other
	// side, so no message repeats it.
	d.Address = "https://127.0.0.1:1/in/token-in-the-path"
	d = b.save(t, d, "")
	x, err := b.svc.Test(ctx, admin, d.ID)
	if err != nil || x.State != core.DeliveryFailed || x.LastError == "" || strings.Contains(x.LastError, "token-in-the-path") {
		t.Errorf("%+v, %v", x, err)
	}
	b.notify(t, failedScan())
	b.round(t)
	if strings.Contains(b.log.String(), "token-in-the-path") || strings.Contains(b.log.String(), h.key) {
		t.Errorf("the log has a secret: %s", b.log)
	}
}

// A receiver that sends without end, or not at all, ends nothing but its own
// message.
// A message leads to a list with its filter: the question mark is none of the path.
func TestALinkKeepsItsFilter(t *testing.T) {
	b := newBench(t)
	for path, want := range map[string]string{
		"/vulnerabilities?more=attacked&st=open": "https://scanner.example.com/vulnerabilities?more=attacked&st=open", "/scans/abc": "https://scanner.example.com/scans/abc",
		"//evil.example/x": "", "https://evil.example": "", "": "",
	} {
		if got := b.svc.link(path); got != want {
			t.Errorf("%q leads to %q, want %q", path, got, want)
		}
	}
}

func TestHostileReceivers(t *testing.T) {
	b := newBench(t)
	flood := &mailServer{implicit: true, config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1"), answer: func(line string) string {
		if strings.HasPrefix(line, "EHLO") {
			return strings.Repeat("250-"+strings.Repeat("x", 1000)+"\r\n", 3000)
		}
		return ""
	}}
	d := mailTo(flood.start(t))
	d.ImplicitTLS = true
	d = b.save(t, d, "")
	started := time.Now()
	x, err := b.svc.Test(ctx, admin, d.ID)
	if err != nil || x.State != core.DeliveryFailed || time.Since(started) > 15*time.Second {
		t.Errorf("%+v %v after %v", x, err, time.Since(started))
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 64<<10)); err != nil {
				return
			}
		}
	}))
	server.TLS = b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")
	server.StartTLS()
	defer server.Close()
	w := b.save(t, core.Destination{Name: "Flood", Kind: core.DestinationWebhook, Address: server.URL, Enabled: true}, "a shared key of enough letters")
	if x, err := b.svc.Test(ctx, admin, w.ID); err != nil || x.State != core.DeliveryDelivered {
		t.Errorf("%+v %v", x, err)
	}
}

// Tries grow apart, the twelfth is after 24 hours and the last. The other
// messages for the same destination wait with the first.
func TestTriesAndGivingUp(t *testing.T) {
	b := newBench(t)
	h := &hook{status: 503}
	d := b.hook(t, h, core.NoticeScanFailed)
	b.notify(t, failedScan())
	var pauses []time.Duration
	last := testNow
	for range 20 {
		b.round(t)
		x := b.deliveries(t, d.ID)[0]
		if x.State == core.DeliveryFailed {
			if x.Attempts != 12 || !b.now().Equal(testNow.Add(24*time.Hour)) || x.LastError != "503 Service Unavailable" || !x.NextAttemptAt.IsZero() {
				t.Errorf("given up at %v: %+v", b.now(), x)
			}
			break
		}
		if x.State != core.DeliveryPending {
			t.Fatalf("%+v", x)
		}
		pauses = append(pauses, x.NextAttemptAt.Sub(last))
		last = x.NextAttemptAt
		b.set(x.NextAttemptAt.Add(-time.Millisecond))
		n := len(h.bodies)
		b.round(t)
		if len(h.bodies) != n {
			t.Error("a try before its time")
		}
		b.set(x.NextAttemptAt)
	}
	if len(pauses) != 11 || pauses[0] < 30*time.Second || pauses[0] > 34*time.Second {
		t.Errorf("pauses %v", pauses)
	}
	for i := 1; i < len(pauses); i++ {
		if pauses[i] <= pauses[i-1] {
			t.Errorf("the pauses do not grow: %v", pauses)
		}
	}
	// It can be sent again by hand, once.
	h.status = 0
	x := b.deliveries(t, d.ID)[0]
	if _, err := b.svc.Resend(ctx, admin, x.ID); err != nil {
		t.Fatal(err)
	}
	b.round(t)
	if x = b.deliveries(t, d.ID)[0]; x.State != core.DeliveryDelivered || x.Attempts != 13 {
		t.Errorf("%+v", x)
	}
	_, err := b.svc.Resend(ctx, admin, x.ID)
	wantCode(t, err, core.CodeConflict)
}

func TestNoConnection(t *testing.T) {
	b := newBench(t)
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")}
	address := server.start(t)
	d := b.save(t, mailTo(address, core.NoticeScanFailed), "")
	broken := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1"), answer: func(string) string { return "421 no" }}
	d.Address = broken.start(t)
	d = b.save(t, d, "")
	for range 3 {
		b.notify(t, failedScan())
	}
	b.round(t)
	l := b.deliveries(t, d.ID)
	tries := 0
	for _, x := range l {
		tries += x.Attempts
		if x.State != core.DeliveryPending || !x.NextAttemptAt.After(testNow) || x.LastError == "" {
			t.Errorf("%+v", x)
		}
	}
	if tries != 1 || broken.conns != 1 {
		t.Errorf("%d tries on %d connections for a server that does not answer, want 1", tries, broken.conns)
	}
	// A test that works sends what waited.
	d.Address = address
	d = b.save(t, d, "")
	x, err := b.svc.Test(ctx, admin, d.ID)
	if err != nil || x.State != core.DeliveryDelivered || !strings.HasPrefix(x.Answer, "Accepted by the mail server after 0.") {
		t.Fatalf("%+v %v", x, err)
	}
	b.round(t)
	b.set(testNow.Add(2 * time.Minute))
	b.round(t)
	if n := len(server.got()); n != 4 {
		t.Errorf("%d mails, want the test and 3 that waited", n)
	}
}

// One address that does not exist does not keep the mail from the others, and
// none of them gets it twice.
func TestSomeAddressesAreRefused(t *testing.T) {
	b := newBench(t)
	code := "550 5.1.1 User unknown"
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1"), answer: func(line string) string {
		if strings.Contains(line, "gone@") {
			return code
		}
		return ""
	}}
	d := mailTo(server.start(t), core.NoticeScanFailed)
	d.Recipients = []string{"gone@example.com", "ops@example.com"}
	d = b.save(t, d, "")
	b.notify(t, failedScan())
	b.round(t)
	x := b.deliveries(t, d.ID)[0]
	if x.State != core.DeliveryDelivered || x.LastError != "The server refused the address gone@example.com: 550 5.1.1 User unknown" || len(server.got()) != 1 {
		t.Errorf("%+v", x)
	}
	// "Not now" is worth waiting for, for an hour.
	code = "451 4.7.1 try later"
	b.notify(t, failedScan())
	for at := testNow; at.Before(testNow.Add(3 * time.Hour)); at = at.Add(5 * time.Minute) {
		b.set(at)
		b.round(t)
		l := b.deliveries(t, d.ID)
		if done := l[0].State == core.DeliveryDelivered && l[1].State == core.DeliveryDelivered; done != (len(server.got()) == 2) || done && at.Before(testNow.Add(time.Hour)) {
			t.Fatalf("after %v: %d mails, %+v", at.Sub(testNow), len(server.got()), l)
		}
	}
	if n := len(server.got()); n != 2 {
		t.Errorf("%d mails, want 2", n)
	}
}

func TestDailySummary(t *testing.T) {
	b := newBench(t)
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")}
	d := mailTo(server.start(t), core.NoticeNewKEV)
	d.Daily, d.DailyAt, d.Zone = []core.NoticeKind{core.NoticeNewExposed, core.NoticeMachineUnheard}, core.TimeOfDay{Hour: 7, Minute: 30}, "Europe/Berlin"
	d = b.save(t, d, "")
	for i := range 3 {
		b.set(testNow.Add(time.Duration(i) * time.Hour))
		b.notify(t, core.Notice{Kind: core.NoticeMachineUnheard, At: b.now(), Subject: fmt.Sprintf("web-%02d does not answer", i), Path: "/machines/x"})
	}
	b.notify(t, core.Notice{Kind: core.NoticeNewExposed, At: b.now(), Subject: "2 new exposed findings on db-01"})
	b.set(time.Date(2026, 12, 26, 6, 29, 59, 0, time.UTC))
	b.round(t)
	if len(server.got()) != 0 {
		t.Fatal("the summary came before its time")
	}
	b.set(time.Date(2026, 12, 26, 6, 30, 0, 0, time.UTC))
	b.round(t)
	got := server.got()
	if len(got) != 1 {
		t.Fatalf("%d mails for one day", len(got))
	}
	h, body := parts(t, got[0].data)
	if h.Get("Subject") != "Provaset: Daily summary: 4 events" {
		t.Errorf("subject %q", h.Get("Subject"))
	}
	text := body["text/plain"]
	if a, z := strings.Index(text, "New exposed finding (1)"), strings.Index(text, "Machine not reachable (3)"); a < 0 || z < a || strings.Count(text, "does not answer") != 3 || !strings.Contains(text, "25 December 2026, 08:00 Europe/Berlin") {
		t.Errorf("got\n%s", text)
	}
	// A day on which nothing happened has no mail.
	b.set(b.now().Add(24 * time.Hour))
	b.round(t)
	if len(server.got()) != 1 {
		t.Error("an empty summary was sent")
	}
	// The 24 hours of a summary begin when it is due, not when something
	// happened.
	x := core.Delivery{Digest: true, CreatedAt: testNow, Attempts: 3}
	if _, ok := nextTry(d, x, time.Date(2026, 12, 27, 5, 0, 0, 0, time.UTC)); !ok {
		t.Error("a summary was given up after less than 24 hours")
	}
}

// When a network goes down, a mailbox gets one mail and not hundreds.
func TestFlood(t *testing.T) {
	b := newBench(t)
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")}
	d := b.save(t, mailTo(server.start(t), core.NoticeMachineUnheard), "")
	h := &hook{}
	b.hook(t, h, core.NoticeMachineUnheard)
	b.update(t, func(tx core.Tx) error {
		for i := range 300 {
			if err := b.svc.Notify(ctx, tx, core.Notice{Kind: core.NoticeMachineUnheard, At: testNow, Subject: fmt.Sprintf("machine-%03d does not answer", i)}); err != nil {
				return err
			}
		}
		return nil
	})
	b.round(t)
	got := server.got()
	if len(got) != 1 || len(h.bodies) != 1 {
		t.Fatalf("%d mails and %d webhooks for one event", len(got), len(h.bodies))
	}
	_, body := parts(t, got[0].data)
	if text := body["text/plain"]; !strings.HasPrefix(text, "300 events\n") || strings.Count(text, "does not answer") != 200 || !strings.Contains(text, "And 100 more events.") {
		t.Errorf("got\n%.500s", text)
	}
	if !strings.Contains(h.bodies[0], `"more":100`) || strings.Count(h.bodies[0], `"kind"`) != 200 {
		t.Errorf("got %.300s", h.bodies[0])
	}
	for _, x := range b.deliveries(t, d.ID) {
		if x.State != core.DeliveryDelivered {
			t.Fatalf("%+v", x)
		}
	}
}

func TestAttachments(t *testing.T) {
	b := newBench(t)
	server := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1")}
	d := mailTo(server.start(t))
	d.Recipients = []string{"boss@example.com", "audit@example.org"}
	d = b.save(t, d, "")
	h := &hook{}
	hooked := b.hook(t, h)
	report := func(size int) string {
		id := core.NewID()
		data := bytes.Repeat([]byte("PDF "), size/4)
		b.update(t, func(tx core.Tx) error {
			def := core.ReportDefinition{Type: core.ReportExecutive, Title: "x", Formats: []core.ReportFormat{core.FormatPDF}}
			if err := tx.InsertReport(ctx, core.Report{ID: id, Definition: def, State: core.ReportQueued, RequestedBy: admin.Actor(), CreatedAt: testNow, ExpiresAt: testNow.Add(24 * time.Hour)}); err != nil {
				return err
			}
			if _, _, err := tx.ClaimReport(ctx); err != nil {
				return err
			}
			return tx.FinishReport(ctx, id, core.ReportData{Document: []byte("{}"), AsOf: testNow, Files: []core.RenderedFile{{ReportFile: core.ReportFile{Format: core.FormatPDF, Name: "report-x.pdf"}, Contents: data}}}, testNow)
		})
		return id
	}
	send := func(id string) map[string]string {
		t.Helper()
		n := len(server.got())
		b.notify(t, core.Notice{Kind: core.NoticeReportReady, At: testNow, Subject: "Ready", ReportID: id, Path: "/reports/" + id, Attach: []core.ReportFormat{core.FormatPDF}, Destinations: []string{d.ID, hooked.ID}})
		b.round(t)
		got := server.got()
		if len(got) != n+1 {
			t.Fatalf("no mail: %+v", b.deliveries(t, d.ID)[0])
		}
		_, body := parts(t, got[n].data)
		return body
	}
	allow := func(domains ...string) {
		value, _ := json.Marshal(core.ReportSettings{AttachmentDomains: domains})
		b.update(t, func(tx core.Tx) error {
			return tx.SetSetting(ctx, core.Setting{Key: core.SettingReports, Value: value, UpdatedAt: testNow, UpdatedBy: admin.Actor()})
		})
	}
	id := report(1000)
	none := func(body map[string]string, why string) {
		t.Helper()
		if body["application/pdf"] != "" || !strings.Contains(body["text/plain"], why) || !strings.Contains(body["text/html"], why) || !strings.Contains(body["text/plain"], "https://scanner.example.com/reports/") {
			t.Errorf("want no file because %q, got %v", why, body["text/plain"])
		}
	}
	none(send(id), "An admin has not allowed files")
	allow("example.com")
	none(send(id), "An admin has not allowed files for the domain of audit@example.org")
	allow("example.com", "example.org")
	body := send(id)
	if len(body["application/pdf"]) < 1300 || body["file application/pdf"] != `attachment; filename=report-x.pdf` || strings.Contains(body["text/plain"], "not attached") {
		t.Errorf("the file is missing: %v", body["file application/pdf"])
	}
	none(send(report(core.MaxAttachment+4)), "larger than 10 MB")
	none(send(core.NewID()), "It was deleted")
	for _, x := range h.bodies {
		if strings.Contains(x, "PDF PDF") {
			t.Error("a webhook has a file")
		}
	}
}

// A server that hangs does not hold another destination up, and the console
// ends in spite of it.
func TestASlowServerIsAlone(t *testing.T) {
	b := newBench(t)
	hang := make(chan struct{})
	defer close(hang)
	slow := &mailServer{config: b.auth.server(t, time.Now().Add(time.Hour), "127.0.0.1"), answer: func(string) string { <-hang; return "" }}
	d := mailTo(slow.start(t), core.NoticeScanFailed)
	d.Name = "A slow one"
	d = b.save(t, d, "")
	h := &hook{}
	b.hook(t, h, core.NoticeScanFailed)
	run, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.svc.Worker().Run(run) }()
	received := func() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.bodies) }
	for i := range 3 {
		b.notify(t, failedScan())
		b.svc.wakeUp()
		for range 200 {
			if received() > i {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if received() != i+1 {
			t.Fatalf("the hook has %d messages, want %d", received(), i+1)
		}
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the worker does not end")
	}
	for _, x := range b.deliveries(t, d.ID) {
		if x.State != core.DeliveryPending || x.Attempts != 0 {
			t.Errorf("a try that the end of the console cut counts: %+v", x)
		}
	}
}

func TestOldMessagesAreDeleted(t *testing.T) {
	b := newBench(t)
	h := &hook{}
	d := b.hook(t, h, core.NoticeScanFailed)
	b.notify(t, failedScan())
	b.round(t)
	b.set(testNow.Add(time.Minute))
	b.notify(t, failedScan())
	b.round(t)
	b.set(testNow.Add(29 * 24 * time.Hour))
	b.round(t)
	if len(b.deliveries(t, d.ID)) != 2 {
		t.Error("deleted too early")
	}
	b.set(testNow.Add(31 * 24 * time.Hour))
	b.round(t)
	if len(b.deliveries(t, d.ID)) != 2 {
		t.Error("deleted by a clock that nobody has looked at for three days")
	}
	b.set(testNow.Add(31*24*time.Hour + 2*time.Hour))
	if err := b.store.Update(context.Background(), func(tx core.Tx) error {
		for day := 27; day <= 31; day++ { // the console has run evenly
			if err := core.NoteClock(context.Background(), tx, testNow.Add(time.Duration(day)*24*time.Hour)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.round(t)
	// The last one that arrived stays: it says since when no other one did.
	if list := b.deliveries(t, d.ID); len(list) != 1 || !list[0].CreatedAt.Equal(testNow.Add(time.Minute)) {
		t.Errorf("of two old messages %d are still there", len(list))
	}
}

func TestChangesAreInTheAuditLog(t *testing.T) {
	b := newBench(t)
	h := &hook{}
	d := b.hook(t, h)
	if _, err := b.svc.Test(ctx, admin, d.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.svc.Delete(ctx, admin, d.ID); err != nil {
		t.Fatal(err)
	}
	var seen []core.Action
	b.view(t, func(r core.Reader) error {
		l, err := r.AuditEntries(ctx, core.AuditFilter{ObjectID: d.ID}, core.Page{})
		for _, e := range l.Items {
			seen = append(seen, e.Action)
			if text := fmt.Sprint(e); strings.Contains(text, h.key) || strings.Contains(text, "token-in-the-path") {
				t.Errorf("the audit log has a secret: %s", text)
			}
		}
		return err
	})
	if want := []core.Action{actionDelete, actionTest, actionSave}; !slices.Equal(seen, want) {
		t.Errorf("got %v, want %v", seen, want)
	}
}
