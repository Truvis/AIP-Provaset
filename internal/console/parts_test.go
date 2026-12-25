package console

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/console/discover"
)

// The parts of a running console work together: a report of an empty console
// is made and can be read, a search finds an address of this machine, and a
// message that cannot be delivered is visible.
func TestReportsDiscoveryAndMessages(t *testing.T) {
	_, cfg := environment(t)
	here := netip.MustParsePrefix("127.91.0.0/24")
	cfg.Network.Allowed = append(cfg.Network.Allowed, here)
	cfg.Network.Discovery = discover.Careful(here)
	cfg.Network.Notification = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	r := run(t, cfg, nil)
	if missing := r.parts.notBuilt(); len(missing) > 0 {
		t.Errorf("missing parts: %v", missing)
	}
	ctx := context.Background()
	admin := core.Principal{Kind: core.KindUser, ID: "a", UserID: "a", Name: "admin", Roles: core.Roles{core.RoleAdmin}}
	services := r.parts.services
	wait := func(what string, done func() bool) {
		t.Helper()
		for range 500 {
			if done() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: it does not end. Log:\n%s", what, r.log)
	}

	hook, err := services.Destinations.Save(ctx, admin, core.DestinationInput{
		Destination: core.Destination{Name: "Hook", Kind: core.DestinationWebhook, Address: "https://127.0.0.1:1/x", Events: []core.NoticeKind{core.NoticeReportReady}, Enabled: true},
		Secret:      []byte("a shared key of enough letters"),
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := services.Reports.Create(ctx, admin, core.ReportDefinition{Type: core.ReportExecutive, Title: "Everything", Formats: []core.ReportFormat{core.FormatPDF, core.FormatHTML}})
	if err != nil {
		t.Fatal(err)
	}
	var rep core.Report
	wait("the report", func() bool {
		rep, err = services.Reports.Get(ctx, admin, list[0].ID)
		return err != nil || rep.State == core.ReportReady || rep.State == core.ReportFailed
	})
	if err != nil || rep.State != core.ReportReady {
		t.Fatalf("%+v, %v", rep, err)
	}
	var pdf bytes.Buffer
	if _, err := services.Reports.Download(ctx, admin, rep.ID, core.FormatPDF, &pdf); err != nil || !bytes.HasPrefix(pdf.Bytes(), []byte("%PDF-")) {
		t.Errorf("%d bytes, %v", pdf.Len(), err)
	}
	wait("the message", func() bool {
		l, err := services.Destinations.Deliveries(ctx, admin, hook.ID, core.Page{})
		return err == nil && len(l.Items) == 1 && l.Items[0].Attempts == 1 && l.Items[0].LastError != ""
	})

	d, err := services.Discoveries.Start(ctx, admin, core.NewDiscovery{Network: "127.91.0.8/30", Ports: []int{1}})
	if err != nil {
		t.Fatal(err)
	}
	wait("the search", func() bool {
		d, err = services.Discoveries.Get(ctx, admin, d.ID)
		return err != nil || d.State.Ended()
	})
	if err != nil || d.State != core.DiscoveryCompleted || d.Done != 2 {
		t.Errorf("%+v, %v", d, err)
	}
	r.stop()
	if err := r.wait(t); err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
