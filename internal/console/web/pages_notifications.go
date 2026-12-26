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

// Settings, Notifications: where messages go, what each destination gets, and
// what became of the last ones. And the domains that can get a report as a
// file, which stand on the same page.

// noticeText is the name of an event on a page.
func noticeText(k core.NoticeKind) string {
	if text := map[core.NoticeKind]string{core.NoticeNewKEV: "New finding that attackers use", core.NoticeAccessReduced: "Access reduced", core.NoticeScheduleCut: "Not all machines were started in time", core.NoticeContentStale: "Detection content is old",
		core.NoticeTask: "A task for your team", core.NoticeTaskBack: "A scan refused a repair", core.NoticeTaskDone: "A task is done", core.NoticeMention: "Somebody writes your name", core.NoticeAsked: "Asked for a date"}[k]; text != "" {
		return text
	}
	return core.NoticeKindLabel(k)
}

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

// notificationsPage is the data of pages/notifications.html.
type notificationsPage struct {
	Off   bool // the configuration names no network for messages
	Lead  string
	Rows  []destinationRow
	Names []string
	Who   []noticeRow
	Daily *dailyForm
	None  *Empty
}

type destinationRow struct {
	core.Destination
	Href, KindText, Where string
	Last                  time.Time
	Week                  int
	State                 Mark
}

// noticeRow is one event with what each destination does about it.
type noticeRow struct {
	Text string
	How  []noticeHow
}

type noticeHow struct{ Name, Text string }

type dailyForm struct {
	Form   *Form
	Fields map[string]Field
	Note   string
}

const (
	weekAgo    = -7
	mostSent   = 500 // messages of one destination that a page reads
	onceText   = "At once"
	dailyText  = "In the daily summary"
	dailyShort = "Daily" // the same in a narrow column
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
	return "Webhook"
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
		page.None = &Empty{Icon: "inbox", Head: "Nobody gets a message", Text: "When a scan fails or a machine shows a new exposed finding, you see it only when you open the console. Mail and webhooks can be sent to addresses in the networks that the configuration lists under notification_networks.",
			Actions: []Button{{Href: "/settings/notifications/new?kind=smtp", Text: "Add a mail server", Icon: "plus", Main: true}, {Href: "/settings/notifications/new?kind=webhook", Text: "Add a webhook", Icon: "plus"}}}
	}
	failing := 0
	for _, d := range list {
		sent, err := s.deliveriesOf(r, d.ID, r.Now.AddDate(0, 0, weekAgo))
		if err != nil {
			return err
		}
		h := healthOf(sent)
		row := destinationRow{Destination: d, Href: "/settings/notifications/" + d.ID, KindText: kindText(d.Kind), Where: whereOf(d), Last: h.Last, Week: len(sent), State: Mark{Text: "Works", Icon: "check", Kind: "good"}}
		switch {
		case !d.Enabled:
			row.State = Mark{Text: "Switched off", Icon: "wait", Kind: "off"}
		case !h.Failing.IsZero():
			failing++
			row.State = Mark{Text: "Failing since " + moment(r.Now, h.Failing), Icon: "alert", Kind: "attend"}
		case h.Last.IsZero() && len(sent) > 0:
			row.State = Mark{Text: "Nothing delivered yet", Icon: "clock", Kind: "off"}
		case h.Last.IsZero():
			row.State = Mark{Text: "No message in 7 days", Icon: "clock", Kind: "off"}
		}
		page.Rows = append(page.Rows, row)
		page.Names = append(page.Names, core.Visible(d.Name, 60))
	}
	page.Lead = sentence(map[bool]string{true: "one destination", false: inWords(len(list)) + " destinations"}[len(list) == 1]) + "."
	switch {
	case failing == 0:
	case failing == 1 && len(list) == 1:
		page.Lead += " It does not accept messages now."
	case failing == 1:
		page.Lead += " One of them does not accept messages now."
	default:
		page.Lead += " " + sentence(inWords(failing)) + " of them do not accept messages now."
	}
	for _, k := range noticeKinds() {
		row := noticeRow{Text: noticeText(k)}
		for i, d := range list {
			how := noticeHow{Name: page.Names[i]}
			if slices.Contains(d.Events, k) {
				how.Text = onceText
			} else if slices.Contains(d.Daily, k) {
				how.Text = dailyShort
			}
			row.How = append(row.How, how)
		}
		page.Who = append(page.Who, row)
	}
	page.Daily = newDailyForm(list, form)
	title := "Notifications"
	if form != nil {
		title = titleOf(form, title)
	}
	return s.Render(w, r, status, "notifications", title, page)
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
			out.Note = "The destinations have different times now. " + core.Visible(d.Name, 60) + " sends at " + timeText(d.DailyAt) + ", " + core.Visible(d.Zone, 60) + ". Saving gives all of them one time."
		}
	}
	out.Form.Name("at", "daily_at", "the time")
	out.Form.Name("zone", "zone", "the time zone")
	out.Fields = fieldsOf(out.Form, timeField("at", "Sent at", "24 hours"), zoneField("zone", "Time zone", ""))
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
	return s.Done(w, r, "/settings/notifications", Flash{Lead: "The changes are saved.", Text: "The daily summary goes out at " + timeText(at) + ", " + zone + "."})
}

// ---------- one destination ----------

// destinationPage is the data of pages/destination.html.
type destinationPage struct {
	Form     *Form
	Fields   map[string]Field
	Bar      Bar
	New      bool
	To       core.Destination
	KindText string
	Where    string
	Action   string
	Events   []eventRow
	Health   health
	Hint     string // what an answer like 403 can mean
	Sent     []sentRow
	All      int
	State    Field
	Period   string // "Messages of the last 7 days"
	Sub      string
	Failing  *Note
	Older    string
	Mail     bool
	Example  Command
}

type eventRow struct {
	ID, Text string
	Options  []Option
}

type sentRow struct {
	core.Delivery
	Event, About string
	Mark         Mark
	Again        bool
}

func eventID(k core.NoticeKind) string { return "event-" + strings.ReplaceAll(string(k), ".", "-") }

func (s *Server) destinationNew(w http.ResponseWriter, r *Request) error {
	kind := core.DestinationKind(cmp.Or(r.URL.Query().Get("kind"), string(core.DestinationWebhook)))
	if kind != core.DestinationWebhook && kind != core.DestinationSMTP {
		return core.Invalidf("kind", "Choose mail or webhook.")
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
	page := destinationPage{Form: form, To: d, New: d.ID == "", KindText: kindText(d.Kind), Where: whereOf(d), Mail: d.Kind == core.DestinationSMTP,
		Bar: Bar{Back: "/settings/notifications", BackText: "Notifications", What: "destination"}, Action: "/settings/notifications"}
	form.Name("name", "name", "the name")
	secret := "Stored encrypted and never shown."
	if d.HasSecret {
		secret += " Empty keeps the one that is there."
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
	page.Fields = fieldsOf(form, Field{ID: "name", Label: "Name", InputClass: "mid2", MaxLength: 100, Required: true, Autocomplete: "off"},
		Field{ID: "url", Label: "Address", Type: "url", InputClass: "mono", Hint: "HTTPS only. It must lie in a network listed under notification_networks.", MaxLength: 2000, Plain: true, Required: true},
		Field{ID: "sec", Label: "Secret", Type: "password", InputClass: "mid2", Hint: secret, Autocomplete: "new-password"},
		Field{ID: "srv", Label: "Mail server", Plain: true, Required: true, MaxLength: 253}, Field{ID: "port", Label: "Port", Type: "number", InputClass: "short", Min: "1", Max: "65535", Required: true},
		Field{ID: "from", Label: "From", Type: "email", MaxLength: 254, Required: true}, Field{ID: "to", Label: "To", Hint: "Several addresses with a comma between them.", Required: true, Plain: true},
		Field{ID: "usr", Label: "User name", Plain: true, Autocomplete: "off", MaxLength: 200}, Field{ID: "pw", Label: "Password", Type: "password", Hint: secret, Autocomplete: "new-password"},
		Field{ID: "tls", Label: "Connection", Type: "select", Hint: "A connection without TLS is not possible.", Options: []Option{{Value: "start", Text: "TLS from the start"}, {Value: "starttls", Text: "STARTTLS"}}})
	for _, k := range noticeKinds() {
		id := eventID(k)
		row := eventRow{ID: id, Text: noticeText(k)}
		for _, o := range []Option{{Value: "", Text: "Not"}, {Value: "now", Text: onceText}, {Value: "daily", Text: dailyText}} {
			o.Selected = form.Get(id) == o.Value
			row.Options = append(row.Options, o)
		}
		page.Events = append(page.Events, row)
	}
	title := map[bool]string{true: "Add a mail server", false: "Add a webhook"}[page.Mail]
	if !page.New {
		title, page.Action = core.Visible(d.Name, 100), "/settings/notifications/"+d.ID
		if err := s.addMessages(r, &page); err != nil {
			return err
		}
	}
	page.Example = newCommand("Provaset-Timestamp: 1798182780\nProvaset-Signature: sha256=9f2c41d0b7e85a63f1c49e0db2a7756c8e13f094d2ab6e7705c1d38fa94be260")
	return s.Render(w, r, status, "destination", titleOf(form, title), page)
}

// addMessages fills in what became of the last messages.
func (s *Server) addMessages(r *Request, page *destinationPage) error {
	d, q := page.To, r.URL.Query()
	list, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	var ids []string
	for _, x := range list {
		ids = append(ids, x.ID)
	}
	page.Bar.place(ids, d.ID, "/settings/notifications/")
	page.Bar.Here = core.Visible(d.Name, 60)
	page.Sub = page.KindText + " to " + page.Where + "."
	if !page.Mail {
		page.Sub = "A webhook."
	}
	if !d.Enabled {
		page.Sub += " Switched off."
	}
	page.Sub += " Added on " + longDay(d.CreatedAt) + " by " + core.Visible(d.CreatedBy.Public(), 60) + "."
	since, here := r.Now.AddDate(0, 0, weekAgo), "/settings/notifications/"+d.ID
	page.Period, page.Older = "Messages of the last 7 days", here+"?when=all"
	if q.Get("when") == "all" {
		since, page.Period, page.Older = time.Time{}, "All messages, the newest first", ""
	}
	sent, err := s.deliveriesOf(r, d.ID, since)
	if err != nil {
		return err
	}
	page.Health = healthOf(sent)
	page.Health.Error = strings.TrimRight(page.Health.Error, ". ") // the page writes the full stop
	if strings.HasPrefix(page.Health.Error, "401") || strings.HasPrefix(page.Health.Error, "403") {
		page.Hint = "The secret on the other side may have been changed."
	}
	if h := page.Health; d.Enabled && !h.Failing.IsZero() {
		text := ""
		if h.Error != "" {
			text = "The last answer: " + core.Visible(h.Error, 300) + ". "
		}
		if text += page.Hint; h.Waiting > 0 {
			next := "soon"
			if h.Next.After(r.Now) {
				next = "at " + h.Next.UTC().Format("15:04") + " UTC"
			}
			text = strings.TrimSpace(text) + " " + sentence(map[bool]string{true: "one message waits", false: inWords(h.Waiting) + " messages wait"}[h.Waiting == 1]) + ", the next try is " + next + "."
		}
		page.Failing = &Note{Icon: "alert", Lead: "This destination does not accept messages since " + moment(r.Now, h.Failing) + " UTC.", Text: strings.TrimSpace(text)}
	}
	form := NewForm(q)
	page.State = form.Field(Field{ID: "dstate", Label: "State", Type: "select", InputClass: "auto", Options: []Option{{Value: "", Text: "Any"}, {Value: string(core.DeliveryDelivered), Text: "Delivered"}, {Value: string(core.DeliveryPending), Text: "Waiting"}, {Value: string(core.DeliveryFailed), Text: "Given up"}}})
	for _, x := range sent {
		if want := q.Get("dstate"); want != "" && want != string(x.State) {
			continue
		}
		page.Sent = append(page.Sent, newSentRow(x))
	}
	page.All = len(page.Sent)
	return nil
}

func newSentRow(x core.Delivery) sentRow {
	row := sentRow{Delivery: x, Event: noticeText(x.Notice.Kind), About: core.Visible(x.Notice.Subject, 200), Mark: Mark{Text: "Delivered", Icon: "check", Kind: "good"}}
	if x.Notice.Kind == core.NoticeDestinationTest {
		row.About = ""
	}
	switch {
	case x.State == core.DeliveryFailed:
		row.Mark, row.Again = Mark{Text: "Given up after " + count(x.Attempts, "try", "tries"), Icon: "alert", Kind: "attend"}, x.Notice.Kind != core.NoticeDestinationTest
	case x.State == core.DeliveryPending && x.Digest && x.Attempts == 0:
		row.Mark = Mark{Text: "Waits for the daily summary", Icon: "clock", Kind: "off"}
	case x.State == core.DeliveryPending && x.Attempts == 0 && x.LastError != "":
		// Nobody has tried it: one before it did not get through, and the
		// answer was for that one.
		row.Mark, row.LastError = Mark{Text: "Waits behind another one", Icon: "clock", Kind: "attend"}, ""
	case x.State == core.DeliveryPending && x.Attempts == 0:
		row.Mark = Mark{Text: "On its way", Icon: "clock", Kind: "off"}
	case x.State == core.DeliveryPending:
		row.Mark, row.Again = Mark{Text: "Waits for the next try", Icon: "clock", Kind: "attend"}, true
	case x.LastError != "":
		row.Mark = Mark{Text: "Delivered in part", Icon: "alert", Kind: "attend"}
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

// notificationSave makes a destination, or sets the time of the summary.
func (s *Server) notificationSave(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	if form.Is("do", "daily") {
		return s.saveDaily(w, r, form)
	}
	kind := core.DestinationKind(form.Get("kind"))
	if kind != core.DestinationWebhook && kind != core.DestinationSMTP {
		return core.Invalidf("kind", "Choose mail or webhook.")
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
	f := Flash{Lead: "The changes are saved."}
	if old.ID == "" {
		f = Flash{Lead: core.Visible(made.Name, 100) + " is added.", Text: "Send a test message to see whether it arrives."}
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
		f := Flash{Lead: core.Visible(d.Name, 100) + " is switched on."}
		if !d.Enabled {
			f = Flash{Lead: core.Visible(d.Name, 100) + " is switched off.", Text: "It gets no message. What waited for it is given up."}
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
	return s.Done(w, r, "/settings/notifications", Flash{Lead: core.Visible(d.Name, 100) + " is deleted.", Text: "Planned reports that name it send it nothing any more."})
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
	f := Flash{Lead: "The test message arrived.", Text: "The answer was " + x.Answer + "."}
	switch e := core.AsError(err); {
	case e != nil && e.Code == core.CodeNotImplemented:
		f = Flash{Lead: "Nothing was sent.", Text: e.Message, Stop: true}
	case e != nil:
		return err
	case x.State != core.DeliveryDelivered:
		f = Flash{Lead: "The test message did not arrive.", Text: x.LastError, Stop: true}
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
		return s.Done(w, r, to, Flash{Lead: "Nothing was sent.", Text: e.Message, Stop: true})
	}
	return s.Done(w, r, to, Flash{Lead: "The message is sent again.", Text: "Load the page again in a moment to see whether it arrived."})
}
