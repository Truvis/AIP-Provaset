package demo

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// checkDestination refuses what the real service refuses, with the same names
// of the fields. old is empty for a new destination.
func checkDestination(d *core.Destination, old core.Destination, secret []byte) error {
	var p core.Problems
	if d.Name = strings.TrimSpace(d.Name); d.Name == "" || len(d.Name) > 100 {
		p.Addf("name", "This is one line of 1 to 100 visible characters.")
	}
	switch d.Kind {
	case core.DestinationWebhook:
		if _, ok := core.SafeLink(d.Address); !ok {
			p.Addf("address", "Write an address that begins with https://, without a user name in it.")
		}
		if len(secret) == 0 && !old.HasSecret {
			p.Addf("secret", "Write a secret that this console and the receiver share. It signs every message.")
		} else if len(secret) > 0 && len(secret) < 16 {
			p.Addf("secret", "The secret has at least 16 characters. A short one can be guessed.")
		}
	case core.DestinationSMTP:
		if host, port, ok := strings.Cut(d.Address, ":"); !ok || host == "" || port == "" || strings.Trim(port, "0123456789") != "" {
			p.Addf("address", "Write the mail server with its port, for example mail.example.com:587.")
		}
		if !strings.Contains(d.From, "@") {
			p.Addf("from", "Write a mail address, for example provaset@example.com.")
		}
		if len(d.Recipients) == 0 {
			p.Addf("recipients", "Write at least one mail address.")
		}
		for _, to := range d.Recipients {
			if !strings.Contains(to, "@") {
				p.Addf("recipients", "%s is no mail address.", core.Visible(to, 100))
			}
		}
		if d.Username != "" && len(secret) == 0 && !old.HasSecret {
			p.Addf("secret", "Write the password of %s.", core.Visible(d.Username, 100))
		}
	default:
		p.Addf("kind", "Choose mail or webhook.")
	}
	if len(d.Daily) > 0 {
		_, err := d.DailyAt.NextAfter(Now, d.Zone)
		p.Add(err)
	}
	return p.Err()
}

// test delivers a test message, and everything that waited.
func (w *World) test(i int) core.Delivery {
	to := w.destinations[i]
	for k := range w.deliveries {
		if d := &w.deliveries[k]; d.DestinationID == to.ID && d.State == core.DeliveryPending {
			d.State, d.DeliveredAt, d.NextAttemptAt, d.LastError = core.DeliveryDelivered, w.now(), time.Time{}, ""
			d.Attempts++
		}
	}
	answer := "200 OK after 0.2 seconds"
	if to.Kind == core.DestinationSMTP {
		answer = "Accepted by the mail server after 0.4 seconds"
	}
	d := core.Delivery{ID: core.NewID(), DestinationID: to.ID, DestinationName: to.Name, Notice: core.Notice{Kind: core.NoticeDestinationTest, At: w.now(), Subject: "Test message", Lines: []string{}},
		State: core.DeliveryDelivered, Attempts: 1, CreatedAt: w.now(), DeliveredAt: w.now()}
	w.deliveries = append([]core.Delivery{d}, w.deliveries...)
	d.Answer = answer
	return d
}

func (s destinations) Resend(ctx context.Context, p core.Principal, deliveryID string) (core.Delivery, error) {
	w, done := s.open(ctx)
	defer done()
	i, err := find(w.deliveries, "message", func(d core.Delivery) bool { return d.ID == deliveryID })
	if err = cmp.Or(p.Require(core.RoleAdmin), err); err != nil {
		return core.Delivery{}, err
	}
	d := &w.deliveries[i]
	to := slices.IndexFunc(w.destinations, func(x core.Destination) bool { return x.ID == d.DestinationID })
	switch {
	case d.State == core.DeliveryDelivered:
		return *d, core.Conflictf("This message has arrived already.")
	case to >= 0 && !w.destinations[to].Enabled:
		return *d, core.Conflictf("This destination is switched off. Switch it on first.")
	}
	d.State, d.NextAttemptAt = core.DeliveryPending, w.now()
	if to >= 0 {
		w.record(p, "destination.resend", "destination", d.DestinationID, w.destinations[to].Name, nil)
	}
	return *d, nil
}

// ---------- due dates ----------

func (s targets) Preview(ctx context.Context, p core.Principal, rules []core.TargetRule, off bool) (core.TargetPreview, error) {
	w, done := s.open(ctx)
	defer done()
	x := core.TargetPolicy{Off: off, Rules: rules, ValidFrom: w.now()}
	if err := cmp.Or(p.Require(core.RoleAdmin), x.Check()); err != nil {
		return core.TargetPreview{}, err
	}
	out := core.TargetPreview{Examples: []core.TargetPreviewRow{}}
	for _, f := range w.findings {
		if f.State != core.FindingOpen {
			continue
		}
		then := f.Finding
		x.SetDue(&then, f.machine.Machine, f.OpenedAt)
		out.OverdueNow += btoi(!f.DueAt.IsZero() && f.DueAt.Before(w.now()))
		out.OverdueThen += btoi(!then.DueAt.IsZero() && then.DueAt.Before(w.now()))
		switch {
		case f.DueAt.Equal(then.DueAt):
			continue
		case f.DueAt.IsZero():
			out.Added++
		case then.DueAt.IsZero():
			out.Removed++
		case then.DueAt.Before(f.DueAt):
			out.Earlier++
		default:
			out.Later++
		}
		out.Examples = append(out.Examples, core.TargetPreviewRow{Finding: w.is(f), DueAt: then.DueAt, DueRule: then.DueRule})
	}
	slices.SortStableFunc(out.Examples, func(a, b core.TargetPreviewRow) int { return a.DueAt.Compare(b.DueAt) })
	out.Examples = out.Examples[:min(len(out.Examples), core.MaxPreviewRows)]
	return out, nil
}

// ---------- detection content ----------

// describeContent adds what the configuration says and what is trusted.
func (w *World) describeContent(s *core.ContentStatus) {
	s.Source, s.PullInterval, s.MaxAge = s.Info.Source, time.Hour, 30*24*time.Hour
	s.Keys = []core.TrustedKey{{ID: "provaset-2026", Fingerprint: "SHA256:4mVdQ0k7hYw2TzXrJ5uNfPq8sLb3Ge6aRi9oKc1vMtE"}, {ID: "provaset-2027", Fingerprint: "SHA256:p9LsC3nXe8RbWf1uYq6TzKd0MhV5jGa2iNo7rBk4EwQ"}}
}

func (s content) Versions(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.ContentVersion], error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleViewer); err != nil {
		return core.List[core.ContentVersion]{}, err
	}
	n := len(load().ids)
	list := []core.ContentVersion{
		{Version: 42, ActivatedAt: at(2026, 12, 24, 14, 5), GeneratedAt: signed, KeyID: "provaset-2026", Detections: n, Compared: true, Changed: []string{"CVE-2024-6387", "CVE-2025-26465"}, ChangedN: 2},
		{Version: 41, ActivatedAt: at(2026, 12, 14, 14, 6), KeyID: "provaset-2026", Detections: n, Compared: true, Added: []string{"CVE-2025-26465"}, AddedN: 1, Opened: 2},
		{Version: 40, ActivatedAt: at(2026, 10, 9, 13, 58), KeyID: "provaset-2026", Detections: n - 1, Compared: true, Added: []string{"CVE-2022-41741", "CVE-2024-47176"}, AddedN: 2, Changed: []string{"CVE-2021-3156"}, ChangedN: 1, Opened: 5},
		{Version: 39, ActivatedAt: at(2026, 9, 21, 14, 1), KeyID: "provaset-2026", Detections: n - 3, Compared: true, ChangedN: 3, Removed: []string{"CVE-2020-15778"}, RemovedN: 1, Retired: 4},
	}
	if w.opts.Stale {
		list[0].ActivatedAt = at(2026, 12, 15, 14, 5)
	}
	return page("versions", list, pg)
}
