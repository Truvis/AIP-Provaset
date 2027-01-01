package web

import (
	"cmp"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Settings, Notifications: where messages go, what each destination gets, and what became of
// the last ones.

// noticeWords are the events as people call them. That something is at an end is not that it
// is fixed: only a scan says that (MUST-HOLD 12).
var noticeWords = map[core.NoticeKind]string{core.NoticeNewExposed: "Something new applies here", core.NoticeNewKEV: "New and used in attacks", core.NoticeRansomware: "Ransomware uses it", core.NoticeScanFailed: "A scan has failed",
	core.NoticeMachineUnheard: "A machine does not answer", core.NoticeLoginFailed: "A machine refuses the login", core.NoticeAccessReduced: "A machine is read less than before", core.NoticeHostKeyChanged: "A machine shows another host key",
	core.NoticeExceptionEnds: "An accepted risk ends soon", core.NoticeScheduleCut: "Not all machines were scanned in time", core.NoticeContentStale: "The detection content is old", core.NoticeReportReady: "A report is ready", core.NoticeReportFailed: "A report could not be made",
	core.NoticeTask: "Something is assigned to a team", core.NoticeTaskBack: "A scan says it is not fixed", core.NoticeTaskDone: "Something assigned has ended", core.NoticeMention: "Somebody writes the name of a team", core.NoticeAsked: "Somebody asks for a date or an owner", core.NoticeDestinationTest: "Test message"}

func noticeText(k core.NoticeKind) string { return cmp.Or(noticeWords[k], core.NoticeKindLabel(k)) }

// noticeKinds are the events in the order of the page: findings, the work on
// them, then what goes wrong.
func noticeKinds() []core.NoticeKind {
	first := []core.NoticeKind{core.NoticeNewExposed, core.NoticeNewKEV, core.NoticeTask, core.NoticeTaskBack, core.NoticeTaskDone, core.NoticeMention, core.NoticeAsked}
	for _, k := range core.NoticeKinds() {
		if !slices.Contains(first, k) {
			first = append(first, k)
		}
	}
	return first
}

// notificationsPage is the data of settings-notify.html.
type notificationsPage struct {
	Off   bool // the configuration names no network for messages
	Start *Empty
	Rows  []targetRow
	Sends []sendRow
	Daily *dailyForm
}

// targetRow is a destination with the last thing that became of a message to it.
type targetRow struct {
	Href, Name, Kind, Where, Last string
	Bad                           bool
}

// sendRow is one event with who gets it.
type sendRow struct{ Text, AtOnce, Daily string }

type dailyForm struct {
	Form   *Form
	Fields map[string]Field
	Note   string
}

const (
	weekAgo   = -7
	mostSent  = 500 // messages of one destination that a page reads
	onceText  = "At once"
	dailyText = "In the daily summary"
)

// health says how the last messages to a destination went.
type health struct {
	Last time.Time // the last one that arrived
	// Failing is when the trouble began, zero without any. Error is what the
	// other side said last, Waiting how many messages wait, Next the next try.
	Failing time.Time
	Error   string
	Waiting int
	Next    time.Time
	Sent    bool // there was a message at all
}

func healthOf(list []core.Delivery) health { // the newest first
	var h health
	over := false // a message that arrived ends the trouble
	for _, d := range list {
		switch {
		case d.State == core.DeliveryDelivered:
			if h.Last.IsZero() {
				h.Last = d.DeliveredAt
			}
			over = true
		case d.State == core.DeliveryPending && d.Attempts == 0:
			// It waits for its first try, or for the daily summary.
		default:
			if !over {
				h.Failing = d.CreatedAt
				h.Error = cmp.Or(h.Error, d.LastError)
			}
			if d.State == core.DeliveryPending {
				h.Waiting++
				if h.Next.IsZero() || d.NextAttemptAt.Before(h.Next) {
					h.Next = d.NextAttemptAt
				}
			}
		}
	}
	return h
}

func (s *Server) deliveriesOf(r *Request, id string, since time.Time) ([]core.Delivery, error) {
	list, err := everyPage(r.Context(), mostSent, func(pg core.Page) (core.List[core.Delivery], error) {
		return s.opts.Services.Destinations.Deliveries(r.Context(), r.Principal, id, pg)
	})
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(d core.Delivery) bool { return d.CreatedAt.Before(since) })
	if i < 0 {
		return list, nil
	}
	return list[:i], nil
}

func (s *Server) allDestinations(r *Request) ([]core.Destination, error) {
	return everyPage(r.Context(), shortList, func(pg core.Page) (core.List[core.Destination], error) {
		return s.opts.Services.Destinations.List(r.Context(), r.Principal, pg)
	})
}

func whereOf(d core.Destination) string {
	if d.Kind == core.DestinationSMTP {
		return core.Visible(strings.Join(d.Recipients, ", "), 200)
	}
	return core.Visible(d.Address, 200)
}

func kindText(k core.DestinationKind) string {
	if k == core.DestinationSMTP {
		return "Mail"
	}
	return "Web address"
}

func (s *Server) notificationList(w http.ResponseWriter, r *Request) error {
	return s.notificationsForm(w, r, http.StatusOK, nil, "")
}

// notificationsForm shows the page. form is the one that was refused: "daily"
// is the only one that this page shows again.
func (s *Server) notificationsForm(w http.ResponseWriter, r *Request, status int, form *Form, which string) error {
	list, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	page := notificationsPage{Off: s.opts.NotificationsOff}
	if len(list) == 0 {
		page.Start = &Empty{Icon: "inbox", Head: "Nobody gets a message yet", Actions: []Button{{Href: "/settings/notifications/new?kind=smtp", Text: "Add a mail server", Icon: "plus", Main: true}, {Href: "/settings/notifications/new?kind=webhook", Text: "Add a web address"}}}
	}
	for _, d := range list {
		h, err := s.healthNow(r, d)
		if err != nil {
			return err
		}
		x := targetRow{Href: "/settings/notifications/" + d.ID, Name: core.Visible(d.Name, 100), Kind: kindText(d.Kind), Where: whereOf(d), Last: "None in 7 days"}
		switch {
		case !d.Enabled:
			x.Last = "Switched off"
		case !h.Failing.IsZero():
			x.Bad, x.Last = true, "Refused since "+moment(r.Now, h.Failing)
		case !h.Last.IsZero():
			x.Last = sentence(moment(r.Now, h.Last))
		case h.Sent:
			x.Last = "On its way"
		}
		page.Rows = append(page.Rows, x)
	}
	for _, k := range noticeKinds() {
		var once, daily []string
		for _, d := range list {
			name := core.Visible(d.Name, 60)
			switch {
			case !d.Enabled:
			case slices.Contains(d.Events, k):
				once = append(once, name)
			case slices.Contains(d.Daily, k):
				daily = append(daily, name)
			}
		}
		page.Sends = append(page.Sends, sendRow{noticeText(k), someNames(once, 3), someNames(daily, 3)})
	}
	page.Daily = newDailyForm(list, form)
	title := "Notifications"
	if form != nil {
		title = titleOf(form, title)
	}
	return s.Render(w, r, status, "settings-notify", title, page)
}

// healthNow is how the messages of the last days to a destination went.
func (s *Server) healthNow(r *Request, d core.Destination) (health, error) {
	sent, err := s.deliveriesOf(r, d.ID, r.Now.AddDate(0, 0, weekAgo))
	h := healthOf(sent)
	h.Sent = len(sent) > 0
	return h, err
}

// newDailyForm is the time of the daily summary. Every destination that gets
// one has a time of its own in the data. The page sets them together.
func newDailyForm(list []core.Destination, form *Form) *dailyForm {
	out := &dailyForm{Form: form}
	first := firstDaily(list)
	if first == nil {
		return nil
	}
	if form == nil {
		out.Form = NewForm(dailyValues(first)).Stored(dailyValues(first), dailyShared)
	}
	for _, d := range list {
		if len(d.Daily) > 0 && (d.DailyAt != first.DailyAt || d.Zone != first.Zone) {
			out.Note = core.Visible(d.Name, 60) + " has another time now: " + timeText(d.DailyAt) + ", " + core.Visible(d.Zone, 60)
		}
	}
	out.Form.Name("at", "daily_at", "the time")
	out.Form.Name("zone", "zone", "the time zone")
	out.Fields = fieldsOf(out.Form, timeField("at", "Time", ""), zoneField("zone", "Time zone", ""))
	return out
}

func dailyValues(d *core.Destination) url.Values {
	return url.Values{"at": {timeText(d.DailyAt)}, "zone": {d.Zone}}
}

var dailyShared = []Shared{{Key: "at", Words: "the time"}, {Key: "zone", Words: "the time zone"}}

func firstDaily(list []core.Destination) *core.Destination {
	i := slices.IndexFunc(list, func(d core.Destination) bool { return len(d.Daily) > 0 })
	if i < 0 {
		return nil
	}
	return &list[i]
}

func timeText(t core.TimeOfDay) string {
	return time.Date(2000, 1, 1, t.Hour, t.Minute, 0, 0, time.UTC).Format("15:04")
}

// readTime reads "07:30". Anything else is a problem of the field.
func readTime(form *Form, id, service string, problems *core.Problems) core.TimeOfDay {
	t, err := time.Parse("15:04", form.Get(id))
	if err != nil {
		problems.Addf(service, "Give a time with 24 hours, for example 07:30.")
	}
	return core.TimeOfDay{Hour: t.Hour(), Minute: t.Minute()}
}

func timeField(id, label, hint string) Field {
	return Field{InputClass: "mono short", ID: id, Label: label, Hint: hint, InputMode: "numeric", MaxLength: 5}
}

// zones are proposed for a time zone. The field takes every IANA name.
var zones = []string{"UTC", "Africa/Cairo", "Africa/Johannesburg", "Africa/Lagos", "Africa/Nairobi", "America/Argentina/Buenos_Aires", "America/Bogota", "America/Chicago", "America/Denver", "America/Halifax", "America/Lima", "America/Los_Angeles",
	"America/Mexico_City", "America/New_York", "America/Phoenix", "America/Santiago", "America/Sao_Paulo", "America/Toronto", "America/Vancouver", "Asia/Bangkok", "Asia/Dhaka", "Asia/Dubai", "Asia/Hong_Kong", "Asia/Jakarta", "Asia/Jerusalem", "Asia/Karachi",
	"Asia/Kolkata", "Asia/Manila", "Asia/Riyadh", "Asia/Seoul", "Asia/Shanghai", "Asia/Singapore", "Asia/Taipei", "Asia/Tokyo", "Australia/Brisbane", "Australia/Melbourne", "Australia/Perth", "Australia/Sydney", "Europe/Amsterdam", "Europe/Athens",
	"Europe/Berlin", "Europe/Brussels", "Europe/Bucharest", "Europe/Copenhagen", "Europe/Dublin", "Europe/Helsinki", "Europe/Istanbul", "Europe/Kyiv", "Europe/Lisbon", "Europe/London", "Europe/Madrid", "Europe/Oslo", "Europe/Paris", "Europe/Prague",
	"Europe/Rome", "Europe/Stockholm", "Europe/Vienna", "Europe/Warsaw", "Europe/Zurich", "Pacific/Auckland", "Pacific/Honolulu"}

func zoneField(id, label, hint string) Field {
	return Field{ID: id, Label: label, Hint: hint, Suggest: zones, Plain: true, Autocomplete: "off", MaxLength: 60}
}

// saveDaily gives one time to every destination that sends a summary.
func (s *Server) saveDaily(w http.ResponseWriter, r *Request, form *Form) error {
	list, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	if first := firstDaily(list); first != nil && !form.Rebase(dailyValues(first), dailyShared) {
		return s.notificationsForm(w, r, http.StatusConflict, form, "daily")
	}
	var problems core.Problems
	at, zone := readTime(form, "at", "daily_at", &problems), form.Get("zone")
	_, err = at.NextAfter(r.Now, zone)
	problems.Add(err)
	if err := problems.Err(); err != nil {
		form.Refuse(err)
		return s.notificationsForm(w, r, http.StatusBadRequest, form, "daily")
	}
	for _, d := range list {
		if len(d.Daily) == 0 {
			continue
		}
		d.DailyAt, d.Zone = at, zone
		if _, err := s.opts.Services.Destinations.Save(r.Context(), r.Principal, core.DestinationInput{Destination: d}); err != nil {
			return err
		}
	}
	return s.Done(w, r, "/settings/notifications", Flash{Lead: "Saved", Text: "The daily summary goes out at " + timeText(at) + ", " + zone + "."})
}

// ---------- one destination ----------

// destinationPage is the data of settings-target.html.
type destinationPage struct {
	Form      *Form
	Fields    map[string]Field
	ID, Title string
	New, Mail bool
	Kind      string
	Off       bool
	Events    []Field
	// Failing says since when it takes no message, and what it said.
	Failing *Result
	Sent    []sentRow
	SentAll int
	Example Command
}

func (destinationPage) Place() string { return "/settings/notifications" }
func (destinationPage) Alone() bool   { return true }

type sentRow struct {
	ID, Event, About, When, State, Error string
	Bad, Again                           bool
}

func eventID(k core.NoticeKind) string { return "event-" + strings.ReplaceAll(string(k), ".", "-") }

func (s *Server) destinationNew(w http.ResponseWriter, r *Request) error {
	kind := core.DestinationKind(cmp.Or(r.URL.Query().Get("kind"), string(core.DestinationWebhook)))
	if kind != core.DestinationWebhook && kind != core.DestinationSMTP {
		return core.Invalidf("kind", "Choose mail or a web address.")
	}
	d := core.Destination{Kind: kind, ImplicitTLS: true, Events: []core.NoticeKind{core.NoticeNewKEV, core.NoticeScanFailed, core.NoticeLoginFailed, core.NoticeHostKeyChanged, core.NoticeContentStale}}
	form := destinationForm(d)
	if kind == core.DestinationSMTP {
		form.Values.Set("port", "465")
	}
	return s.destinationForm(w, r, http.StatusOK, form, d)
}

func destinationForm(d core.Destination) *Form {
	host, port, err := net.SplitHostPort(d.Address)
	if err != nil {
		host = d.Address
	}
	v := url.Values{"kind": {string(d.Kind)}, "name": {d.Name}, "url": {d.Address}, "srv": {host}, "port": {port}, "from": {d.From}, "to": {strings.Join(d.Recipients, ", ")}, "usr": {d.Username}, "tls": {"start"}}
	if !d.ImplicitTLS {
		v.Set("tls", "starttls")
	}
	for _, k := range d.Events {
		v.Set(eventID(k), "now")
	}
	for _, k := range d.Daily {
		v.Set(eventID(k), "daily")
	}
	return NewForm(v)
}

func (s *Server) destinationPage(w http.ResponseWriter, r *Request) error {
	d, err := s.destinationOf(r)
	if err != nil {
		return err
	}
	form := destinationForm(d)
	return s.destinationForm(w, r, http.StatusOK, form.Stored(form.Values, destinationShared(d)), d)
}

// destinationShared are the fields of a destination that two people can change. The
// secret is none: no page shows it, and an empty field keeps it.
func destinationShared(d core.Destination) []Shared {
	out := []Shared{{Key: "name", Words: "the name"}}
	if d.Kind == core.DestinationSMTP {
		out = append(out, Shared{Key: "srv", Words: "the mail server"}, Shared{Key: "port", Words: "the port"}, Shared{Key: "from", Words: "the sender"}, Shared{Key: "to", Words: "the recipients"}, Shared{Key: "usr", Words: "the user name"},
			Shared{Key: "tls", Words: "the connection", Now: map[bool]string{true: "TLS from the start", false: "STARTTLS"}[d.ImplicitTLS]})
	} else {
		out = append(out, Shared{Key: "url", Words: "the address"})
	}
	for _, k := range core.NoticeKinds() {
		now := "never"
		if slices.Contains(d.Events, k) {
			now = "at once"
		} else if slices.Contains(d.Daily, k) {
			now = "in the daily summary"
		}
		out = append(out, Shared{Key: eventID(k), Words: "when “" + noticeText(k) + "” is sent", Now: now})
	}
	return out
}

func (s *Server) destinationOf(r *Request) (core.Destination, error) {
	id, err := r.PathID()
	if err != nil {
		return core.Destination{}, err
	}
	return s.opts.Services.Destinations.Get(r.Context(), r.Principal, id)
}

func (s *Server) destinationForm(w http.ResponseWriter, r *Request, status int, form *Form, d core.Destination) error {
	page := destinationPage{Form: form, ID: d.ID, New: d.ID == "", Kind: string(d.Kind), Mail: d.Kind == core.DestinationSMTP, Off: !d.Enabled}
	form.Name("name", "name", "the name")
	secret := ""
	if d.HasSecret {
		secret = "There is one. Empty keeps it"
	}
	if page.Mail {
		form.Name("srv", "address", "the mail server")
		form.Name("port", "port", "the port")
		form.Name("from", "from", "the sender")
		form.Name("to", "recipients", "the recipients")
		form.Name("usr", "username", "the user name")
		form.Name("pw", "secret", "the password")
	} else {
		form.Name("url", "address", "the address")
		form.Name("sec", "secret", "the secret")
	}
	page.Fields = fieldsOf(form, Field{ID: "name", Label: "Name", MaxLength: 100, Required: true, Autocomplete: "off"},
		Field{ID: "url", Label: "Address", Type: "url", InputClass: "mono", Placeholder: "https://", MaxLength: 2000, Plain: true, Required: true},
		Field{ID: "sec", Label: "Secret", Type: "password", Hint: secret, Autocomplete: "new-password"},
		Field{ID: "srv", Label: "Mail server", Plain: true, Required: true, MaxLength: 253, Placeholder: "mail.example.org"}, Field{ID: "port", Label: "Port", Type: "number", Min: "1", Max: "65535", Required: true},
		Field{ID: "from", Label: "From", Type: "email", MaxLength: 254, Required: true}, Field{ID: "to", Label: "To", Hint: "With a comma between them", Required: true, Plain: true},
		Field{ID: "usr", Label: "User name", Plain: true, Autocomplete: "off", MaxLength: 200}, Field{ID: "pw", Label: "Password", Type: "password", Hint: secret, Autocomplete: "new-password"},
		Field{ID: "tls", Label: "Connection", Type: "select", Options: []Option{{Value: "start", Text: "TLS from the start"}, {Value: "starttls", Text: "STARTTLS"}}})
	for _, k := range noticeKinds() {
		page.Events = append(page.Events, form.Field(Field{ID: eventID(k), Label: noticeText(k), Type: "select", Options: []Option{{Value: "", Text: "Not"}, {Value: "now", Text: onceText}, {Value: "daily", Text: dailyText}}}))
	}
	page.Title = map[bool]string{true: "Add a mail server", false: "Add a web address"}[page.Mail]
	if !page.New {
		page.Title = core.Visible(d.Name, 100)
		if err := s.addMessages(r, d, &page); err != nil {
			return err
		}
	}
	page.Example = newCommand("Provaset-Timestamp: 1798182780\nProvaset-Signature: sha256=9f2c41d0b7e85a63f1c49e0db2a7756c8e13f094d2ab6e7705c1d38fa94be260")
	return s.Render(w, r, status, "settings-target", titleOf(form, page.Title), page)
}

const sentRows = 10 // messages on the page of a destination

// addMessages fills in what became of the last messages.
func (s *Server) addMessages(r *Request, d core.Destination, page *destinationPage) error {
	h, err := s.healthNow(r, d)
	if err != nil {
		return err
	}
	if d.Enabled && !h.Failing.IsZero() {
		out := &Result{Tone: "bad", Icon: "alert", Lead: "It takes no message since " + moment(r.Now, h.Failing), Text: core.Visible(strings.TrimRight(h.Error, ". "), 300)}
		if h.Waiting > 0 {
			next := "soon"
			if h.Next.After(r.Now) {
				next = moment(r.Now, h.Next)
			}
			out.Text = strings.TrimPrefix(out.Text+". "+sentence(plural(h.Waiting, "1 message waits", "%s messages wait"))+", the next try is "+next, ". ")
		}
		page.Failing = out
	}
	sent, err := s.deliveriesOf(r, d.ID, time.Time{})
	if err != nil {
		return err
	}
	page.SentAll = len(sent)
	most := sentRows
	if r.URL.Query().Get("all") != "" {
		most = mostSent
	}
	for _, x := range sent[:min(len(sent), most)] {
		page.Sent = append(page.Sent, newSentRow(r.Now, x))
	}
	return nil
}

func newSentRow(now time.Time, x core.Delivery) sentRow {
	row := sentRow{ID: x.ID, Event: noticeText(x.Notice.Kind), About: core.Visible(x.Notice.Subject, 200), When: sentence(moment(now, x.CreatedAt)), State: "Delivered", Error: core.Visible(x.LastError, 300)}
	if x.Notice.Kind == core.NoticeDestinationTest {
		row.About = ""
	}
	switch {
	case x.State == core.DeliveryFailed:
		row.State, row.Bad, row.Again = "Given up after "+count(x.Attempts, "try", "tries"), true, x.Notice.Kind != core.NoticeDestinationTest
	case x.State == core.DeliveryPending && x.Digest && x.Attempts == 0:
		row.State = "Waits for the daily summary"
	case x.State == core.DeliveryPending && x.Attempts == 0 && x.LastError != "":
		// Nobody has tried it: one before it did not get through, and the answer was for that
		// one.
		row.State, row.Error = "Waits behind another one", ""
	case x.State == core.DeliveryPending && x.Attempts == 0:
		row.State = "On its way"
	case x.State == core.DeliveryPending:
		row.State, row.Bad, row.Again = "Waits for the next try", true, true
	case x.LastError != "":
		row.State, row.Bad = "Delivered in part", true
	}
	return row
}

// destinationInput reads the form. old is empty for a new destination.
func destinationInput(form *Form, old core.Destination) (core.DestinationInput, error) {
	d := old
	var problems core.Problems
	d.Kind = cmp.Or(old.Kind, core.DestinationKind(form.Get("kind")))
	d.Name = form.Get("name")
	secret := form.Values.Get("sec")
	if d.Kind == core.DestinationSMTP {
		secret = form.Values.Get("pw")
		port := form.Get("port")
		if number(port, 0, 65536) < 1 || number(port, 0, 65536) > 65535 {
			problems.Addf("port", "The port is a number from 1 to 65535.")
			port = "587"
			// The service is not asked now. What is empty is said all the same.
			for _, x := range []struct{ field, name, text string }{{"name", "name", "Give the destination a name."}, {"srv", "address", "Name the mail server."}, {"from", "from", "Give the address that the mails come from."}, {"to", "recipients", "Give at least one address."}} {
				if !form.Has(x.field) {
					problems.Addf(x.name, "%s", x.text)
				}
			}
		}
		d.Address = form.Get("srv")
		if d.Address != "" {
			d.Address = net.JoinHostPort(d.Address, port)
		}
		d.From, d.Username, d.ImplicitTLS = form.Get("from"), form.Get("usr"), !form.Is("tls", "starttls")
		d.Recipients = strings.FieldsFunc(form.Get("to"), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
	} else {
		d.Address = form.Get("url")
	}
	d.Events, d.Daily = []core.NoticeKind{}, []core.NoticeKind{}
	for _, k := range core.NoticeKinds() {
		switch form.Get(eventID(k)) {
		case "now":
			d.Events = append(d.Events, k)
		case "daily":
			d.Daily = append(d.Daily, k)
		}
	}
	in := core.DestinationInput{Destination: d}
	if secret != "" {
		in.Secret = []byte(secret)
	}
	return in, problems.Err()
}

// notificationSave sets the time of the daily summary.
func (s *Server) notificationSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if form.Is("do", "daily") {
		return s.saveDaily(w, r, form)
	}
	return core.Invalidf("do", "There is no such action.")
}

// destinationCreate makes a destination.
func (s *Server) destinationCreate(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	kind := core.DestinationKind(form.Get("kind"))
	if kind != core.DestinationWebhook && kind != core.DestinationSMTP {
		return core.Invalidf("kind", "Choose mail or a web address.")
	}
	return s.saveDestination(w, r, form, core.Destination{Kind: kind, Enabled: true})
}

// saveDestination stores the form and shows it again when it was refused.
func (s *Server) saveDestination(w http.ResponseWriter, r *Request, form *Form, old core.Destination) error {
	if form.Lead = "Nothing was saved."; old.ID != "" && !form.Rebase(destinationForm(old).Values, destinationShared(old)) {
		return s.destinationForm(w, r, http.StatusConflict, form, old)
	}
	in, wrong := destinationInput(form, old)
	d := &in.Destination
	if len(d.Daily) > 0 && d.Zone == "" { // the time that the others have
		d.DailyAt, d.Zone = core.TimeOfDay{Hour: 7}, "UTC"
		list, err := s.allDestinations(r)
		if err != nil {
			return err
		}
		if x := firstDaily(list); x != nil {
			d.DailyAt, d.Zone = x.DailyAt, x.Zone
		}
	}
	made, err := *d, wrong
	if wrong == nil {
		made, err = s.opts.Services.Destinations.Save(r.Context(), r.Principal, in)
	}
	if e := core.AsError(err); e != nil && e.Code == core.CodeNotImplemented { // switched off in the configuration
		err = core.Invalidf("", "%s", e.Message)
	}
	if form.Refuse(taken(err, "name")) {
		return s.destinationForm(w, r, statusOf(err), form, old)
	}
	if err != nil {
		return err
	}
	f := Flash{Lead: "Saved"}
	if old.ID == "" {
		f = Flash{Lead: core.Visible(made.Name, 100) + " is added", Text: "Send a test to see whether it arrives."}
	}
	return s.Done(w, r, "/settings/notifications/"+made.ID, f)
}

func (s *Server) destinationChange(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	d, err := s.destinationOf(r)
	if err != nil {
		return err
	}
	switch form.Get("do") {
	case "delete":
		return s.destinationDelete(w, r)
	case "off", "on":
		d.Enabled = form.Is("do", "on")
		if _, err := s.opts.Services.Destinations.Save(r.Context(), r.Principal, core.DestinationInput{Destination: d}); err != nil {
			return err
		}
		f := Flash{Lead: core.Visible(d.Name, 100) + " is switched on"}
		if !d.Enabled {
			f = Flash{Lead: core.Visible(d.Name, 100) + " is switched off", Text: "What waited for it is given up."}
		}
		return s.Done(w, r, "/settings/notifications/"+d.ID, f)
	}
	return s.saveDestination(w, r, form, d)
}

func (s *Server) destinationDelete(w http.ResponseWriter, r *Request) error {
	d, err := s.destinationOf(r)
	if err != nil {
		return err
	}
	if err := s.opts.Services.Destinations.Delete(r.Context(), r.Principal, d.ID); err != nil {
		return err
	}
	return s.Done(w, r, "/settings/notifications", Flash{Lead: core.Visible(d.Name, 100) + " is deleted", Text: "Planned reports send it nothing any more."})
}

func (s *Server) destinationTest(w http.ResponseWriter, r *Request) error {
	d, err := s.destinationOf(r)
	if err != nil {
		return err
	}
	before, err := s.deliveriesOf(r, d.ID, time.Time{})
	if err != nil {
		return err
	}
	x, err := s.opts.Services.Destinations.Test(r.Context(), r.Principal, d.ID)
	f := Flash{Lead: "The test has arrived", Text: "The answer was " + x.Answer + "."}
	switch e := core.AsError(err); {
	case e != nil && e.Code == core.CodeNotImplemented:
		f = Flash{Lead: "Nothing was sent", Text: e.Message, Stop: true}
	case e != nil:
		return err
	case x.State != core.DeliveryDelivered:
		f = Flash{Lead: "The test did not arrive", Text: x.LastError, Stop: true}
	default:
		if x.Answer == "" {
			f.Text = ""
		}
		if x.LastError != "" {
			f.Text += " " + x.LastError
		}
		if n := healthOf(before).Waiting; n > 0 {
			f.Text += " " + map[bool]string{true: "The message that waited is sent now too.", false: "The " + num(n) + " messages that waited are sent now too."}[n == 1]
		}
	}
	return s.Done(w, r, "/settings/notifications/"+d.ID, f)
}

func (s *Server) destinationResend(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	d, err := s.destinationOf(r)
	if err != nil {
		return err
	}
	to := "/settings/notifications/" + d.ID
	_, err = s.opts.Services.Destinations.Resend(r.Context(), r.Principal, form.Get("delivery"))
	if e := core.AsError(err); e != nil {
		if e.Code != core.CodeConflict && e.Code != core.CodeNotImplemented {
			return err
		}
		return s.Done(w, r, to, Flash{Lead: "Nothing was sent", Text: e.Message, Stop: true})
	}
	return s.Done(w, r, to, Flash{Lead: "The message is sent again"})
}
