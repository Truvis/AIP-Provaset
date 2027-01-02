package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// maxShown is how many events one message lists. The rest is a number and a
// link.
const maxShown = 200

// message is what a destination gets: one event, or several in one.
type message struct {
	subject string
	title   string
	groups  []group
	// more counts events that are not listed.
	more  int
	notes []string // why a file is missing
	files []file
	home  string // the address of the console
	to    string // the name of the destination
	kinds string // why this destination gets it
}

type group struct {
	Name   string // empty when the message is about one event
	Events []event
}

type event struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	At       time.Time `json:"at"`
	Subject  string    `json:"subject"`
	Lines    []string  `json:"lines"`
	URL      string    `json:"url,omitempty"`
	ReportID string    `json:"report_id,omitempty"`

	When string `json:"-"`
}

type file struct {
	name, contentType string
	data              []byte
}

// link is the address of a page. A path that is none gives no link.
func (s *Service) link(path string) string {
	if s.public.Host == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	u := *s.public
	u.Path, u.RawQuery, _ = strings.Cut(path, "?") // a list with its filter
	return u.String()
}

// event cleans a notice for the outside. Names come from machines and from
// people, so nothing in them can end a line or hide a letter.
func (s *Service) event(d core.Destination, x core.Delivery) event {
	n := x.Notice
	e := event{ID: x.ID, Kind: string(n.Kind), Name: core.NoticeKindLabel(n.Kind), At: n.At.UTC().Truncate(time.Second), Subject: core.Visible(n.Subject, 200), Lines: []string{}, URL: s.link(n.Path), ReportID: n.ReportID}
	for i, l := range n.Lines {
		if i == 50 {
			e.Lines = append(e.Lines, fmt.Sprintf("And %d more lines.", len(n.Lines)-i))
			break
		}
		e.Lines = append(e.Lines, core.Visible(l, 300))
	}
	loc, name := time.UTC, "UTC"
	if d.Zone != "" {
		if l, err := time.LoadLocation(d.Zone); err == nil {
			loc, name = l, d.Zone
		}
	}
	e.When = n.At.In(loc).Format("2 January 2006, 15:04 ") + name
	return e
}

// compose makes the message for one or more deliveries of a destination.
func (s *Service) compose(d core.Destination, list []core.Delivery) *message {
	m := &message{home: s.link("/"), to: core.Visible(d.Name, 100)}
	if len(list) == 1 && !list[0].Digest {
		e := s.event(d, list[0])
		m.subject, m.title, m.groups = e.Subject, e.Subject, []group{{Events: []event{e}}}
		m.kinds = "\u201c" + e.Name + "\u201d"
		return m
	}
	if m.more = len(list) - maxShown; m.more < 0 {
		m.more = 0
	}
	counts := map[core.NoticeKind]int{}
	for _, x := range list {
		counts[x.Notice.Kind]++
	}
	events := fmt.Sprintf("%d events", len(list))
	if len(list) == 1 {
		events = "1 event"
	}
	m.title = events
	if list[0].Digest {
		m.title = "Daily summary: " + events
	}
	m.subject = m.title
	left := maxShown
	for _, k := range append(core.NoticeKinds(), core.NoticeDestinationTest) { // the most urgent kinds first
		g := group{Name: fmt.Sprintf("%s (%d)", core.NoticeKindLabel(k), counts[k])}
		for _, x := range list {
			if x.Notice.Kind == k && left > 0 {
				g.Events = append(g.Events, s.event(d, x))
				left--
			}
		}
		if len(g.Events) > 0 {
			m.groups = append(m.groups, g)
		}
	}
	m.kinds = "the daily summary"
	if !list[0].Digest {
		m.kinds = "these events"
	}
	return m
}

// attach reads the files of a report, when an admin allowed every recipient to
// get them.
func (s *Service) attach(ctx context.Context, d core.Destination, n core.Notice, m *message) error {
	if d.Kind != core.DestinationSMTP || n.ReportID == "" || len(n.Attach) == 0 {
		return nil
	}
	return s.store.View(ctx, func(r core.Reader) error {
		var allowed core.ReportSettings
		x, err := r.Setting(ctx, core.SettingReports)
		if err == nil {
			err = json.Unmarshal(x.Value, &allowed)
		}
		if err != nil && core.AsError(err).Code != core.CodeNotFound {
			return err
		}
		for _, to := range d.Recipients {
			if !allowed.AllowsAttachment(to) {
				m.notes = append(m.notes, "The report is not attached. An admin has not allowed files for the domain of "+core.Visible(to, 100)+".")
				return nil
			}
		}
		size := 0
		for _, f := range n.Attach {
			info, data, err := r.ReportFile(ctx, n.ReportID, f)
			if err != nil {
				if core.AsError(err).Code == core.CodeNotFound {
					m.files = nil
					m.notes = append(m.notes, "The report is not attached. It was deleted.")
					return nil
				}
				return err
			}
			if size += len(data); size > core.MaxAttachment {
				m.files = nil
				m.notes = append(m.notes, "The report is not attached. Its files are larger than 10 MB. Open it in the console.")
				return nil
			}
			m.files = append(m.files, file{info.Name, info.ContentType(), data})
		}
		return nil
	})
}

// text is the message as plain text.
func (m *message) text() string {
	var b strings.Builder
	b.WriteString(m.title + "\n")
	for _, g := range m.groups {
		if g.Name != "" {
			fmt.Fprintf(&b, "\n%s\n%s\n", g.Name, strings.Repeat("-", len([]rune(g.Name))))
		}
		for _, e := range g.Events {
			if g.Name != "" {
				b.WriteString("\n" + e.Subject + "\n")
			} else {
				b.WriteString("\n")
			}
			for _, l := range e.Lines {
				b.WriteString(l + "\n")
			}
			b.WriteString(e.When + "\n")
			if e.URL != "" {
				b.WriteString(e.URL + "\n")
			}
		}
	}
	if m.more > 0 {
		fmt.Fprintf(&b, "\nAnd %d more events. The console has all of them.\n", m.more)
	}
	for _, n := range m.notes {
		b.WriteString("\n" + n + "\n")
	}
	fmt.Fprintf(&b, "\n%s\n%s\n", m.why(), m.home)
	return b.String()
}

func (m *message) why() string {
	return fmt.Sprintf("Sent by %s, because the destination \u201c%s\u201d gets %s. An admin can change that under Settings, Notifications.", brand.Name, m.to, m.kinds)
}

// The same message with a layout. It loads nothing: no picture, no font, no
// counter that tells who read it.
var layout = template.Must(template.New("mail").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{{.Title}}</title></head>
<body style="margin:0;padding:24px 16px;background:#ffffff;color:#12191a;font:15px/1.5 -apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif">
<div style="max-width:600px;margin:0 auto">
<p style="margin:0 0 16px;font-size:13px;font-weight:600;color:#4c5958">{{.Brand}}</p>
<h1 style="margin:0 0 12px;padding-top:14px;border-top:2px solid #12191a;font-size:21px;line-height:1.25;font-weight:600">{{.Title}}</h1>
{{range .Groups}}{{if .Name}}<h2 style="margin:24px 0 4px;padding-bottom:6px;border-bottom:1px solid #c9d0ce;font-size:14px;font-weight:600;color:#4c5958">{{.Name}}</h2>
{{end}}{{$group := .Name}}{{range .Events}}<div style="margin:0;padding:10px 0;{{if $group}}border-bottom:1px solid #e3e7e6{{end}}">
{{if $group}}<p style="margin:0 0 2px;font-weight:600">{{.Subject}}</p>
{{end}}{{range .Lines}}<p style="margin:0 0 2px">{{.}}</p>
{{end}}<p style="margin:4px 0 0;font-size:13px;color:#4c5958">{{.When}}</p>
{{if .URL}}{{if $group}}<p style="margin:2px 0 0;font-size:13px"><a href="{{.URL}}" style="color:#12191a">Open in the console</a></p>{{else}}<p style="margin:18px 0 6px"><a href="{{.URL}}" style="display:inline-block;padding:9px 16px;border-radius:6px;background:#12191a;color:#ffffff;text-decoration:none;font-weight:600">Open in the console</a></p>{{end}}
{{end}}</div>
{{end}}{{end}}{{if .More}}<p style="margin:16px 0 0">And {{.More}} more events. The console has all of them.</p>
{{end}}{{range .Notes}}<p style="margin:16px 0 0">{{.}}</p>
{{end}}<p style="margin:28px 0 0;padding-top:12px;border-top:1px solid #c9d0ce;font-size:12px;color:#4c5958">{{.Why}}{{if .Home}} <a href="{{.Home}}" style="color:#4c5958">{{.Home}}</a>{{end}}</p>
</div></body></html>
`))

func (m *message) html() (string, error) {
	var b strings.Builder
	err := layout.Execute(&b, map[string]any{"Title": m.title, "Brand": brand.Name, "Groups": m.groups, "More": m.more, "Notes": m.notes, "Why": m.why(), "Home": m.home})
	return b.String(), err
}

// mail writes the message in the form of RFC 5322. Every value in a header is
// encoded or was checked when the destination was saved, so that no name can
// begin a header of its own.
func (m *message) mail(w io.Writer, d core.Destination, id string, now time.Time) error {
	html, err := m.html()
	if err != nil {
		return err
	}
	host := d.From[strings.LastIndexByte(d.From, '@')+1:]
	head := [][2]string{
		{"From", d.From}, {"To", strings.Join(d.Recipients, ",\r\n ")}, {"Subject", subject(brand.Name + ": " + m.subject)}, {"Date", now.UTC().Format("Mon, 02 Jan 2006 15:04:05 +0000")},
		{"Message-ID", "<" + id + "@" + strings.Trim(host, "> ") + ">"}, {"Auto-Submitted", "auto-generated"}, {"MIME-Version", "1.0"},
	}
	for _, h := range head {
		if strings.ContainsAny(strings.ReplaceAll(h[1], ",\r\n ", ""), "\r\n") && h[0] != "Subject" {
			return fmt.Errorf("the header %s has a line break", h[0])
		}
		if _, err := io.WriteString(w, h[0]+": "+h[1]+"\r\n"); err != nil {
			return err
		}
	}
	body := multipart.NewWriter(w)
	kind := "alternative"
	if len(m.files) > 0 {
		kind = "mixed"
	}
	if _, err := fmt.Fprintf(w, "Content-Type: multipart/%s; boundary=%s\r\n\r\n", kind, body.Boundary()); err != nil {
		return err
	}
	texts := body
	if len(m.files) > 0 {
		var inner bytes.Buffer
		texts = multipart.NewWriter(&inner)
		if err := writeTexts(texts, m.text(), html); err != nil {
			return err
		}
		p, err := body.CreatePart(textproto.MIMEHeader{"Content-Type": {"multipart/alternative; boundary=" + texts.Boundary()}})
		if err != nil {
			return err
		}
		if _, err := inner.WriteTo(p); err != nil {
			return err
		}
	} else if err := writeTexts(body, m.text(), html); err != nil {
		return err
	}
	for _, f := range m.files {
		p, err := body.CreatePart(textproto.MIMEHeader{
			"Content-Type": {f.contentType}, "Content-Transfer-Encoding": {"base64"},
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": core.Visible(f.name, 150)})},
		})
		if err != nil {
			return err
		}
		if err := writeBase64(p, f.data); err != nil {
			return err
		}
	}
	if len(m.files) == 0 {
		return nil // writeTexts closed it
	}
	return body.Close()
}

// subject encodes a subject and folds it after each word that is encoded.
func subject(s string) string {
	// A mail program would decode a name that looks like an encoded word.
	s = strings.ReplaceAll(core.Visible(s, 250), "=?", "= ?")
	return strings.ReplaceAll(mime.QEncoding.Encode("utf-8", s), "?= =?", "?=\r\n =?")
}

func writeTexts(w *multipart.Writer, plain, html string) error {
	for _, x := range [][2]string{{"text/plain; charset=utf-8", plain}, {"text/html; charset=utf-8", html}} {
		p, err := w.CreatePart(textproto.MIMEHeader{"Content-Type": {x[0]}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return err
		}
		q := quotedprintable.NewWriter(p)
		if _, err := io.WriteString(q, x[1]); err != nil {
			return err
		}
		if err := q.Close(); err != nil {
			return err
		}
	}
	return w.Close()
}

// writeBase64 writes lines of 76 characters.
func writeBase64(w io.Writer, data []byte) error {
	const line = 57
	buf := make([]byte, base64.StdEncoding.EncodedLen(line)+2)
	for part := range slices.Chunk(data, line) {
		n := base64.StdEncoding.EncodedLen(len(part))
		base64.StdEncoding.Encode(buf, part)
		copy(buf[n:], "\r\n")
		if _, err := w.Write(buf[:n+2]); err != nil {
			return err
		}
	}
	return nil
}

// payload is the body of a webhook. It has a list also for one event, so that
// a receiver needs to know one form only.
func (s *Service) payload(d core.Destination, list []core.Delivery, now time.Time) ([]byte, error) {
	x := struct {
		Console string    `json:"console,omitempty"`
		SentAt  time.Time `json:"sent_at"`
		Summary bool      `json:"summary"`
		More    int       `json:"more"`
		Events  []event   `json:"events"`
	}{Console: s.link("/"), SentAt: now, Summary: list[0].Digest, More: max(len(list)-maxShown, 0), Events: []event{}}
	for _, y := range list[:min(len(list), maxShown)] {
		x.Events = append(x.Events, s.event(d, y))
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(x)
	return bytes.TrimSpace(b.Bytes()), err
}
