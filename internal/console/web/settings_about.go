package web

import (
	"cmp"
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Settings, About: what runs here, whether it works, how long things stay, and whose work is
// in it. Every line comes from the console itself.

// aboutPage is the data of settings-about.html.
type aboutPage struct {
	Health []healthRow
	// Kept is how long each kind of data stays, and its size. Measured says when somebody
	// looked at the sizes.
	Kept     []keptData
	Measured string
	Sources  []sourceLicence
}

type keptData struct{ Name, Kept, Size string }

// healthRow is one part of the console. Bad is for what somebody should look at.
type healthRow struct {
	Name, Text, Sub, Href string
	Bad                   bool
	Command               *Command // that repairs it
}

// sourceLicence is a publisher whose data the content has. Notice is what its licence asks to
// show.
type sourceLicence struct{ Name, Href, Licence, Notice string }

// backupDays is how old the last backup can be before the page asks for a look.
const backupDays = 7

func (s *Server) about(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	page := aboutPage{Health: []healthRow{{Name: brand.Name, Text: brand.Build()}, {Name: "Runs since", Text: sentence(momentIn(r.Now, s.started))}}}
	add := func(name, text, sub, href string, good bool) {
		page.Health = append(page.Health, healthRow{Name: name, Text: text, Sub: sub, Href: href, Bad: !good})
	}
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	switch c := state.Clock; {
	case c.Now.IsZero():
		add("Clock", "Right", clockOf(r.Now, r.Now, "15:04"), "", true)
	case c.Jump:
		add("Clock", "Went on by "+age(c.Now, c.Other)+" while nothing ran", "", "", false)
	default:
		add("Clock", "Wrong, or it was", "It shows "+longDay(c.Now)+", and something here is from "+longDay(c.Other), "", false)
	}
	begin := time.Now()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	err = s.opts.Health(check)
	cancel()
	if took := time.Since(begin).Milliseconds(); err != nil {
		s.log.Error("health check failed", "request", r.ID, "error", err)
		add("Database", "Does not answer", "The log of the console has the reason", "/settings/logs?of=console", false)
	} else {
		add("Database", "Answers in "+strconv.FormatInt(max(took, 1), 10)+" ms", "", "", true)
	}
	self, err := s.opts.Services.Dashboard.About(ctx, p)
	if err != nil {
		return err
	}
	if self.DiskKnown {
		sub := fileSize(self.DiskFree) + " free"
		if self.Low {
			sub += ". A backup needs room for a second copy"
		}
		add("Data", fileSize(self.Database)+" of "+fileSize(self.DiskSize), sub, "", !self.Low)
	} else {
		add("Data", fileSize(self.Database), "How full the disk is, is not known", "", false)
	}
	if at := self.BackupAt; at.IsZero() {
		add("Last backup", "None is known", "", "", false)
		c := newCommand("scripts/backup-console.sh")
		if s.opts.Deployed { // in a terminal of the container backup
			c = newCommand("backup")
		}
		page.Health[len(page.Health)-1].Command = &c
	} else {
		add("Last backup", sentence(momentIn(r.Now, at)), fileSize(self.BackupSize), "", days(at, r.Now) <= backupDays)
	}
	content, err := s.opts.Services.Content.Status(ctx, p)
	if err != nil {
		return err
	}
	version := "Version " + strconv.FormatInt(content.Info.ContentVersion, 10)
	switch i := content.Info; {
	case content.Loading && !content.Active:
		add("Detection content", "Loading", "", "/settings/content", true)
	case !content.Active:
		add("Detection content", "None yet", "", "/settings/content", false)
	case strings.HasPrefix(content.LastError, core.ContentTooNew):
		add("Detection content", "Needs a newer "+brand.Name, version+" stays in use", "/settings/content", false)
	case strings.HasPrefix(content.LastError, core.ContentRefused):
		add("Detection content", "The new one was refused", version+" stays in use", "/settings/content", false)
	case content.LastError != "":
		add("Detection content", "Could not be fetched", version+" stays in use", "/settings/content", false)
	case i.Stale:
		add("Detection content", "Too old", version, "/settings/content", false)
	default:
		if bad := content.BadFiles(); bad > 0 {
			add("Detection content", badFiles(bad), version, "/settings/content#files", false)
			break
		}
		add("Detection content", version, "good until "+longDay(i.ExpiresAt), "/settings/content", true)
	}
	if stop, err := s.opts.Services.Scans.Stopped(ctx, p); err != nil {
		return err
	} else if stop != nil {
		add("Scans", "All are stopped", "", "/scans", false)
	}
	failing, since, err := s.failingTargets(r)
	if err != nil {
		return err
	}
	if len(failing) > 0 {
		add("Messages", "Refused since "+momentIn(r.Now, since), someNames(failing, 3), "/settings/notifications", false)
	}

	for _, x := range []struct {
		kind       core.DataKind
		name, more string
		days       int
	}{{core.DataFindings, "What was found, with its history", "", 0}, {core.DataMachines, "Machines and what is installed on them", "Until somebody removes the machine", 0},
		{core.DataScans, "Results of scans", "", s.opts.ScanReportDays}, {core.DataLogs, "Logs of scans", "", s.opts.ScanReportDays}, {core.DataFacts, "What was read from machines", "", int(core.KeepFacts.Hours() / 24)},
		{core.DataReports, "Reports", "", s.opts.ReportDays}, {core.DataAudit, "Audit log", "", s.opts.AuditDays}, {core.DataRest, "Users, settings and versions of the content", "", 0}} {
		row := keptData{Name: x.name, Kept: cmp.Or(x.more, "Always")}
		if x.days > 0 {
			row.Kept = count(x.days, "day", "days")
		}
		if self.Data != nil {
			row.Size = fileSize(self.Data.Bytes[x.kind])
		}
		page.Kept = append(page.Kept, row)
	}
	if self.Data != nil {
		page.Measured = "Measured " + momentIn(r.Now, self.Data.At)
	}
	for _, f := range content.Feeds {
		if feedGives(f) != "" { // the lists about attacks follow, with what their licences ask to show
			page.Sources = append(page.Sources, sourceLicence{Name: cmp.Or(feedTitle(f.Feed), core.Visible(f.Feed, 60)), Licence: core.Visible(f.Licence, 200), Href: feedHome(f.URL)})
		}
	}
	attacks, err := s.opts.Services.Attacks.Overview(ctx, p)
	if err != nil {
		return err
	}
	for _, y := range attacks.Sources {
		x := sourceLicence{Name: attackListName(y), Licence: core.Visible(y.Licence, 300), Notice: core.Visible(y.Notice, 4000)}
		if y.Feed != model.FeedNotes {
			x.Href, _ = core.SafeLink(y.URL)
		}
		page.Sources = append(page.Sources, x)
	}
	return s.Render(w, r, http.StatusOK, "settings-about", "About", page)
}
