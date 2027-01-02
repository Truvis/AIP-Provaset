// Package notify tells people and programs outside of the console what
// happened: by mail, and by webhooks (docs/CONSOLE.md section 13).
//
// Notify only writes a row for each destination, in the transaction of the
// change it tells of. A worker sends the rows later, each destination by
// itself, so a mail server that hangs holds up neither a scan nor another
// destination. What cannot be delivered is tried again with growing delays for
// 24 hours and then marked as given up. It stays visible for 30 days.
//
// Delivery is at least once: when the console stops between the answer of a
// server and the note about it, the message is sent again. A webhook receives
// the same id then.
package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/console/core"
)

// Actions in the audit log.
const (
	actionSave   core.Action = "destination.save"
	actionDelete core.Action = "destination.delete"
	actionTest   core.Action = "destination.test"
	actionResend core.Action = "destination.resend"
)

// Limits of a destination.
const (
	maxRecipients = 50
	minKey        = 16 // characters of a webhook key
	maxSecret     = 1000
)

// Options are the parts that the service needs.
type Options struct {
	Store core.Store
	Vault core.Vault
	// Dialer opens the connections. Its policy is made from
	// network.notification_networks.
	Dialer core.Dialer
	// On is false when network.notification_networks is empty. Then nothing is
	// sent, and saving or testing a destination says so.
	On bool
	// PublicURL is the address of the console, for links in messages.
	PublicURL *url.URL
	// Roots are the certificates that may sign a server. nil means those of the
	// system.
	Roots *x509.CertPool
	Now   func() time.Time
	Log   *slog.Logger
}

// Service is core.Notifier, core.Destinations and, with Worker, the part that
// sends.
type Service struct {
	core.UnimplementedDestinations
	store  core.Store
	vault  core.Vault
	dialer core.Dialer
	on     bool
	public *url.URL
	roots  *x509.CertPool
	now    func() time.Time
	log    *slog.Logger
	wake   chan struct{}
	// resolve finds the addresses of a host. A test replaces it.
	resolve func(ctx context.Context, host string) error
}

var (
	_ core.Destinations = (*Service)(nil)
	_ core.Notifier     = (*Service)(nil)
)

// New makes the service. The worker has to run as well.
func New(o Options) *Service {
	s := &Service{store: o.Store, vault: o.Vault, dialer: o.Dialer, on: o.On, public: o.PublicURL, roots: o.Roots, now: o.Now, log: o.Log, wake: make(chan struct{}, 1)}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.public == nil {
		s.public = &url.URL{}
	}
	s.resolve = s.addressAllowed
	return s
}

func (s *Service) time() time.Time { return s.now().UTC().Truncate(time.Millisecond) }

func get[T any](ctx context.Context, s *Service, f func(r core.Reader) (T, error)) (out T, err error) {
	err = s.store.View(ctx, func(r core.Reader) (err error) { out, err = f(r); return err })
	return out, err
}

func object(d core.Destination) core.Object {
	return core.Object{Kind: "destination", ID: d.ID, Name: d.Name}
}

// errOff is the answer while the configuration names no network.
func errOff() error {
	return &core.Error{Code: core.CodeNotImplemented, Message: "Notifications are switched off. The configuration names no network under network.notification_networks."}
}

// Notify writes one row for each destination that wants the notice.
func (s *Service) Notify(ctx context.Context, tx core.Tx, n core.Notice) error {
	if !s.on {
		return nil
	}
	now := s.time()
	if n.At.IsZero() {
		n.At = now
	}
	named := n.Destinations
	n.Destinations = nil
	list, err := tx.SubscribedDestinations(ctx, n.Kind)
	if err != nil {
		return err
	}
	for _, id := range named {
		if slices.ContainsFunc(list, func(d core.Destination) bool { return d.ID == id }) {
			continue
		}
		d, err := tx.Destination(ctx, id)
		if e := core.AsError(err); e != nil && e.Code == core.CodeNotFound {
			continue // somebody deleted it. The report is still there
		}
		if err != nil {
			return err
		}
		if d.Enabled {
			list = append(list, d)
		}
	}
	for _, d := range list {
		x := core.Delivery{ID: core.NewID(), DestinationID: d.ID, Notice: n, State: core.DeliveryPending, NextAttemptAt: now, CreatedAt: now}
		if !slices.Contains(named, d.ID) {
			x.Notice.Attach = nil // the files are for those whom the plan names
			if !slices.Contains(d.Events, n.Kind) {
				x.Digest = true
				if x.NextAttemptAt, err = d.DailyAt.NextAfter(now, d.Zone); err != nil {
					return err
				}
			}
		}
		if err := tx.InsertDelivery(ctx, x); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) List(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Destination], error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Destination]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Destination], error) { return r.Destinations(ctx, pg) })
}

func (s *Service) Get(ctx context.Context, p core.Principal, id string) (core.Destination, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.Destination{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.Destination, error) { return r.Destination(ctx, id) })
}

func (s *Service) Deliveries(ctx context.Context, p core.Principal, destinationID string, pg core.Page) (core.List[core.Delivery], error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.List[core.Delivery]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Delivery], error) {
		if destinationID != "" {
			if _, err := r.Destination(ctx, destinationID); err != nil {
				return core.List[core.Delivery]{}, err
			}
		}
		return r.Deliveries(ctx, destinationID, pg)
	})
}

// Health implements core.Destinations.
func (s *Service) Health(ctx context.Context, p core.Principal, id string) (core.DestinationHealth, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.DestinationHealth{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.DestinationHealth, error) {
		if _, err := r.Destination(ctx, id); err != nil {
			return core.DestinationHealth{}, err
		}
		return r.DestinationHealth(ctx, id)
	})
}

// Save checks and stores a destination.
//
// A stored password goes only to the server it was typed for. Whoever changes
// the server or the account has to type it again. Otherwise an admin could
// point the destination at a server of their own and read the password there.
func (s *Service) Save(ctx context.Context, p core.Principal, in core.DestinationInput) (core.Destination, error) {
	defer clear(in.Secret)
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.Destination{}, err
	}
	if !s.on {
		return core.Destination{}, errOff()
	}
	d := in.Destination
	var old core.Destination
	if d.ID != "" {
		var err error
		if old, err = get(ctx, s, func(r core.Reader) (core.Destination, error) { return r.Destination(ctx, d.ID) }); err != nil {
			return core.Destination{}, err
		}
		d.Kind, d.CreatedBy, d.CreatedAt = old.Kind, old.CreatedBy, old.CreatedAt
	} else {
		d.CreatedBy, d.CreatedAt = p.Actor(), s.time()
	}
	d.HasSecret = false
	var problems core.Problems
	host := check(&problems, &d)
	moved := old.ID == "" || old.Address != d.Address
	switch secret := len(in.Secret) > 0; {
	case !utf8.Valid(in.Secret) || len(in.Secret) > maxSecret:
		problems.Addf("secret", "This text is too long or not readable.")
	case d.Kind == core.DestinationWebhook && secret && utf8.RuneCount(in.Secret) < minKey:
		problems.Addf("secret", "The secret has at least %d characters. A short one can be guessed.", minKey)
	case d.Kind == core.DestinationWebhook && !secret && !old.HasSecret:
		problems.Addf("secret", "Write a secret that this console and the receiver share. It signs every message.")
	case d.Kind == core.DestinationSMTP && d.Username != "" && !secret && !old.HasSecret:
		problems.Addf("secret", "Write the password of %s.", core.Visible(d.Username, 100))
	case d.Kind == core.DestinationSMTP && d.Username != "" && !secret && (moved || old.Username != d.Username):
		problems.Addf("secret", "Write the password again. The stored one was given for %s and the user %s.", core.Visible(old.Address, 253), core.Visible(old.Username, 100))
	case d.Kind == core.DestinationSMTP && d.Username == "" && secret:
		problems.Addf("username", "A password needs a user name.")
	}
	if host != "" && moved && !problems.Has("address") {
		problems.Add(s.resolve(ctx, host))
	}
	if err := problems.Err(); err != nil {
		return core.Destination{}, err
	}
	if d.ID == "" {
		d.ID = core.NewID()
	}
	var sealed core.Sealed
	if len(in.Secret) > 0 {
		var err error
		if sealed, err = s.vault.Seal(ctx, core.DestinationSecretRef(d.ID), in.Secret); err != nil {
			return core.Destination{}, err
		}
	}
	now := s.time()
	return d, s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.SaveDestination(ctx, d, sealed); err != nil {
			return err
		}
		if !d.Enabled {
			if err := endPending(ctx, tx, d.ID, "The destination was switched off.", now); err != nil {
				return err
			}
		}
		var err error
		if d, err = tx.Destination(ctx, d.ID); err != nil {
			return err
		}
		entry := p.Entry(now, actionSave, object(d))
		entry.Details = map[string]string{"kind": string(d.Kind), "host": host, "enabled": strconv.FormatBool(d.Enabled), "new": strconv.FormatBool(old.ID == ""), "secret_changed": strconv.FormatBool(sealed != nil)}
		return tx.AddAudit(ctx, entry)
	})
}

// endPending gives up what waits for a destination. Messages of a week ago
// that arrive when somebody switches it on again help nobody.
func endPending(ctx context.Context, tx core.Tx, id, why string, now time.Time) error {
	var waiting []core.Delivery
	page := core.Page{Limit: core.MaxPageSize}
	for {
		l, err := tx.Deliveries(ctx, id, page)
		if err != nil {
			return err
		}
		for _, x := range l.Items {
			if x.State == core.DeliveryPending {
				waiting = append(waiting, x)
			}
		}
		if l.Next == "" {
			break
		}
		page.Cursor = l.Next
	}
	for _, x := range waiting {
		x.State, x.NextAttemptAt, x.LastError = core.DeliveryFailed, time.Time{}, why
		if err := tx.UpdateDelivery(ctx, x); err != nil {
			return err
		}
	}
	return nil
}

// check looks at the form and brings the values into one form. It returns the
// host that the console connects to.
func check(p *core.Problems, d *core.Destination) (host string) {
	line := func(field, s string, most int) {
		if s == "" || utf8.RuneCountInString(s) > most || core.Visible(s, 0) != s {
			p.Addf(field, "This is one line of 1 to %d visible characters.", most)
		}
	}
	d.Name, d.Address, d.From, d.Username = strings.TrimSpace(d.Name), strings.TrimSpace(d.Address), strings.TrimSpace(d.From), strings.TrimSpace(d.Username)
	line("name", d.Name, 100)
	switch d.Kind {
	case core.DestinationSMTP:
		host = checkServer(p, d)
	case core.DestinationWebhook:
		host = checkURL(p, d)
		d.From, d.Recipients, d.Username, d.ImplicitTLS = "", nil, "", false
	default:
		p.Addf("kind", "Choose mail or webhook.")
	}
	known := core.NoticeKinds()
	for field, list := range map[string]*[]core.NoticeKind{"events": &d.Events, "daily": &d.Daily} {
		out := []core.NoticeKind{}
		for _, k := range known { // the order of the page, each once
			if slices.Contains(*list, k) {
				out = append(out, k)
			}
		}
		if slices.ContainsFunc(*list, func(k core.NoticeKind) bool { return !slices.Contains(known, k) }) {
			p.Addf(field, "One of these events does not exist.")
		}
		*list = out
	}
	if slices.ContainsFunc(d.Daily, func(k core.NoticeKind) bool { return slices.Contains(d.Events, k) }) {
		p.Addf("daily", "An event is sent at once or in the daily summary, not both.")
	}
	switch {
	case !d.DailyAt.Valid():
		p.Addf("daily_at", "The time is between 00:00 and 23:59.")
	case d.Zone != "" || len(d.Daily) > 0:
		_, err := d.DailyAt.NextAfter(time.Unix(0, 0), d.Zone)
		p.Add(err)
	}
	return host
}

// checkServer looks at the fields of a mail server.
func checkServer(p *core.Problems, d *core.Destination) string {
	host, port, err := net.SplitHostPort(d.Address)
	n, convErr := strconv.ParseUint(port, 10, 16)
	if err != nil || convErr != nil || n == 0 || !validHost(host) {
		p.Addf("address", "Write the mail server with its port, for example mail.example.com:587.")
		host = ""
	} else {
		host = strings.ToLower(host)
		d.Address = net.JoinHostPort(host, strconv.FormatUint(n, 10))
	}
	if from, err := mail.ParseAddress(d.From); err != nil || !plainAddress(from.Address) || core.Visible(from.Name, 100) != from.Name {
		p.Addf("from", "Write a mail address, for example provaset@example.com.")
	} else if from.Name == "" {
		d.From = from.Address
	} else {
		d.From = from.String()
	}
	var to []string
	for _, r := range d.Recipients {
		if r = strings.TrimSpace(r); r == "" || slices.Contains(to, r) {
			continue
		}
		if !plainAddress(r) {
			p.Addf("recipients", "%s is no mail address.", core.Visible(r, 100))
		}
		to = append(to, r)
	}
	switch d.Recipients = to; {
	case len(to) == 0:
		p.Addf("recipients", "Write at least one mail address.")
	case len(to) > maxRecipients:
		p.Addf("recipients", "One destination has at most %d addresses. Use an address for the group.", maxRecipients)
	}
	if utf8.RuneCountInString(d.Username) > 200 || core.Visible(d.Username, 0) != d.Username {
		p.Addf("username", "This is one line of at most 200 visible characters.")
	}
	return host
}

// plainAddress reports whether s is a mail address and nothing else: no name,
// no comment, no quotes and nothing that a mail server would have to encode.
func plainAddress(s string) bool {
	if len(s) > 254 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r > '~' || strings.ContainsRune(`"<>()[]:;\,`, r) {
			return false
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return false
	}
	return validHost(s[strings.LastIndexByte(s, '@')+1:])
}

// checkURL looks at the address of a webhook.
func checkURL(p *core.Problems, d *core.Destination) string {
	u, err := url.Parse(d.Address)
	if err != nil || u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil || u.Fragment != "" || len(d.Address) > 2000 || core.Visible(d.Address, 0) != d.Address {
		p.Addf("address", "Write an address that begins with https://, without a user name in it.")
		return ""
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			p.Addf("address", "The port is a number from 1 to 65535.")
			return ""
		}
	}
	return strings.ToLower(u.Hostname())
}

// validHost accepts a DNS name and an IP address.
func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return false
			}
		}
	}
	return true
}

// addressAllowed resolves a host with the rules of the dialer, so that a
// mistake shows in the form and not the next time something happens.
func (s *Service) addressAllowed(ctx context.Context, host string) error {
	d, ok := s.dialer.(interface {
		Addresses(ctx context.Context, host string) ([]netip.Addr, error)
	})
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := d.Addresses(ctx, host)
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return core.Invalidf("address", "The name server did not answer for %s.", core.Visible(host, 253))
	}
	if e := core.AsError(err); e.Code == core.CodeForbidden || e.Code == core.CodeUnavailable {
		return core.Invalidf("address", "%s", e.Message)
	}
	return err
}

func (s *Service) Delete(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		d, err := tx.Destination(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteDestination(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionDelete, object(d)))
	})
}

// Test sends one message now, to a destination that is switched off too. When
// it arrives, everything that waits for the destination is sent as well.
func (s *Service) Test(ctx context.Context, p core.Principal, id string) (core.Delivery, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.Delivery{}, err
	}
	if !s.on {
		return core.Delivery{}, errOff()
	}
	d, err := s.Get(ctx, p, id)
	if err != nil {
		return core.Delivery{}, err
	}
	now := s.time()
	x := core.Delivery{ID: core.NewID(), DestinationID: d.ID, DestinationName: d.Name, State: core.DeliveryPending, Attempts: 1, CreatedAt: now,
		Notice: core.Notice{Kind: core.NoticeDestinationTest, At: now, Subject: "Test message", Lines: []string{"Somebody pressed the test button of the destination " + core.Visible(d.Name, 100) + ".", "Nothing happened on any machine."}, Path: "/settings/notifications/" + d.ID}}
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	started := time.Now()
	done, err := s.send(ctx, d, []core.Delivery{x}, true)
	if x.State = core.DeliveryDelivered; err != nil {
		x.State, x.LastError = core.DeliveryFailed, reason(err)
	} else {
		x.DeliveredAt, x.LastError = s.time(), done.problem
		x.Answer = fmt.Sprintf("%s after %.1f seconds", done.answer, time.Since(started).Seconds())
	}
	// The outcome is stored although the person may have left the page.
	err = s.store.Update(context.WithoutCancel(ctx), func(tx core.Tx) error {
		if err := tx.InsertDelivery(ctx, x); err != nil {
			return err
		}
		if x.State == core.DeliveryDelivered {
			if err := hurry(ctx, tx, d.ID, now); err != nil {
				return err
			}
		}
		entry := p.Entry(now, actionTest, object(d))
		if x.State == core.DeliveryFailed {
			entry.Outcome, entry.Details = core.OutcomeFailed, map[string]string{"error": x.LastError}
		}
		return tx.AddAudit(ctx, entry)
	})
	s.wakeUp()
	return x, err
}

// hurry makes the messages due that wait after a failure.
func hurry(ctx context.Context, tx core.Tx, id string, now time.Time) error {
	page := core.Page{Limit: core.MaxPageSize}
	for {
		l, err := tx.Deliveries(ctx, id, page)
		if err != nil {
			return err
		}
		for _, x := range l.Items {
			if x.State == core.DeliveryPending && x.Attempts > 0 && x.NextAttemptAt.After(now) {
				x.NextAttemptAt = now
				if err := tx.UpdateDelivery(ctx, x); err != nil {
					return err
				}
			}
		}
		if l.Next == "" {
			return nil
		}
		page.Cursor = l.Next
	}
}

// Resend sends one message again that was given up or waits for its next try.
func (s *Service) Resend(ctx context.Context, p core.Principal, deliveryID string) (core.Delivery, error) {
	if err := p.Require(core.RoleAdmin); err != nil {
		return core.Delivery{}, err
	}
	if !s.on {
		return core.Delivery{}, errOff()
	}
	var x core.Delivery
	err := s.store.Update(ctx, func(tx core.Tx) (err error) {
		if x, err = tx.Delivery(ctx, deliveryID); err != nil {
			return err
		}
		d, err := tx.Destination(ctx, x.DestinationID)
		if err != nil {
			return err
		}
		switch {
		case x.State == core.DeliveryDelivered:
			return core.Conflictf("This message has arrived already.")
		case !d.Enabled:
			return core.Conflictf("This destination is switched off. Switch it on first.")
		}
		now := s.time()
		// It is one new try, not another 24 hours of tries.
		x.State, x.NextAttemptAt = core.DeliveryPending, now
		if err := tx.UpdateDelivery(ctx, x); err != nil {
			return err
		}
		entry := p.Entry(now, actionResend, object(d))
		entry.Details = map[string]string{"event": string(x.Notice.Kind)}
		return tx.AddAudit(ctx, entry)
	})
	s.wakeUp()
	return x, err
}
