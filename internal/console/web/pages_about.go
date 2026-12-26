package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
)

// Settings, About and health: what runs here, whether it works, how long things
// stay, and whose work is in it. Every line comes from the console itself. What
// no part of it knows, such as the free space on the disk, is not on the page.

// aboutPage is the data of pages/about.html.
type aboutPage struct {
	// Lead says whether something needs a look.
	Lead    string
	Version []Pair
	Health  []healthRow
	Kept    []keptData
	// Measured says when the sizes were looked at, "" when nobody has looked yet.
	Measured string
	Sources  []sourceLicence
}

// keptData is one kind of data, how long it stays, and its size.
type keptData struct{ Name, Kept, Size string }

// healthRow is one part of the console. Attend is for what somebody should look
// at.
type healthRow struct {
	Name string
	Mark Mark
	Sub  string
	Href string
}

// sourceLicence is a publisher whose data the content has.
type sourceLicence struct {
	Name, Href, Licence string
}

func (s *Server) about(w http.ResponseWriter, r *Request) error {
	ctx, p := r.Context(), r.Principal
	page := aboutPage{Version: []Pair{{Name: "Console", Text: brand.Build()}, {Name: "Engine", Text: brand.Version, Sub: "The console and the scanner are one program"}}}
	problems := 0
	add := func(name, text, sub, href string, good bool) {
		x := healthRow{Name: name, Mark: Mark{Text: text, Icon: "check", Kind: "good"}, Sub: sub, Href: href}
		if !good {
			problems++
			x.Mark.Kind = "attend"
		}
		page.Health = append(page.Health, x)
	}

	begin := time.Now()
	check, cancel := context.WithTimeout(ctx, 2*time.Second)
	err := s.opts.Health(check)
	cancel()
	if took := time.Since(begin).Milliseconds(); err != nil {
		s.log.Error("health check failed", "request", r.ID, "error", err)
		add("Database", "Does not answer", "The log of the console has the reason", "", false)
	} else {
		add("Database", "Answers in "+strconv.FormatInt(max(took, 1), 10)+" ms", "", "", true)
	}

	self, err := s.opts.Services.Dashboard.About(ctx, p)
	if err != nil {
		return err
	}
	if self.DiskKnown {
		text, sub := fileSize(self.DiskFree)+" free of "+fileSize(self.DiskSize), "The database has "+fileSize(self.Database)
		if self.Low {
			sub += ". A backup or an upgrade needs room for a second copy, and can fail now"
		}
		add("Disk", text, sub, "", !self.Low)
	} else {
		add("Disk", "Not known", "The system does not say how full it is. The database has "+fileSize(self.Database), "", false)
	}
	switch at := self.BackupAt; {
	case at.IsZero():
		add("Backup", "None is known", "Only what “provaset console backup” makes is known here. A copy made in another way is not", "", false)
	default:
		add("Backup", sentence(moment(r.Now, at))+" UTC", fileSize(self.BackupSize)+". Only what “provaset console backup” makes is known here", "", days(at, r.Now) <= backupDays)
	}

	content, err := s.opts.Services.Content.Status(ctx, p)
	if err != nil {
		return err
	}
	switch i := content.Info; {
	case !content.Active:
		page.Version = append(page.Version, Pair{Name: "Content", Text: "None yet", None: true})
		add("Content", "None yet", "Without it no flaw is found", "/settings/content", false)
	case strings.HasPrefix(content.LastError, core.ContentTooNew):
		add("Content", "Needs a newer version of Provaset", "Version "+strconv.FormatInt(i.ContentVersion, 10)+" stays in use until the console is updated", "/settings/content", false)
	case content.LastError != "":
		add("Content", "Could not be fetched", "Version "+strconv.FormatInt(i.ContentVersion, 10)+" stays in use", "/settings/content", false)
	case i.Stale:
		add("Content", "Too old", "Newer flaws are not found", "/settings/content", false)
	default:
		bad := 0
		for _, f := range content.Feeds {
			bad += f.Old + f.Missing
		}
		if bad > 0 {
			add("Content", count(bad, "file has a problem", "files have a problem"), "Findings that depend on it can be missing or old", "/settings/content#files", false)
			break
		}
		add("Content", "Good until "+longDay(i.ExpiresAt), "", "/settings/content", true)
	}
	state, err := s.opts.Services.Dashboard.State(ctx, p)
	if err != nil {
		return err
	}
	switch c := state.Clock; {
	case c.Now.IsZero():
		add("Clock", "Fits what is stored", "It shows "+longDay(r.Now)+", "+r.Now.UTC().Format("15:04")+" UTC", "", true)
	case c.Jump:
		add("Clock", "Went on by "+age(c.Now, c.Other)+" while nothing ran", "The console was off, or the clock is wrong", "", false)
	default:
		add("Clock", "Is wrong, or it was", "It shows "+longDay(c.Now)+", and something here is from "+longDay(c.Other), "", false)
	}
	if content.Active {
		page.Version = append(page.Version, Pair{Name: "Content", Text: strconv.FormatInt(content.Info.ContentVersion, 10), Href: "/settings/content"})
	}
	page.Version = append(page.Version, Pair{Name: "Runs since", Text: longDay(s.started) + ", " + s.started.UTC().Format("15:04") + " UTC"})
	for _, f := range content.Feeds {
		x := sourceLicence{Name: core.Visible(f.Feed, 60), Licence: core.Visible(f.Licence, 200)}
		x.Href, _ = core.SafeLink(f.URL)
		page.Sources = append(page.Sources, x)
	}

	if stop, err := s.opts.Services.Scans.Stopped(ctx, p); err != nil {
		return err
	} else if stop != nil {
		add("Scans", "Everything is stopped", stop.Sentence(r.Now), "/stop", false)
	} else {
		n := map[core.ScanState]int{}
		for _, state := range []core.ScanState{core.ScanRunning, core.ScanQueued} {
			list, err := s.opts.Services.Scans.List(ctx, p, core.ScanFilter{State: state}, core.Page{Limit: core.MaxPageSize})
			if err != nil {
				return err
			}
			n[state] = len(list.Items)
		}
		runs, waits := "No scan runs", "none waits"
		if k := n[core.ScanRunning]; k > 0 {
			runs = plural(k, "1 scan runs", "%s scans run")
		}
		if k := n[core.ScanQueued]; k > 0 {
			waits = plural(k, "1 waits", "%s wait")
		}
		add("Scans", runs+", "+waits, "", "/scans", true)
	}

	list, err := s.allDestinations(r)
	if err != nil {
		return err
	}
	waiting, failing := 0, ""
	for _, d := range list {
		sent, err := s.deliveriesOf(r, d.ID, r.Now.AddDate(0, 0, weekAgo))
		if err != nil {
			return err
		}
		if h := healthOf(sent); d.Enabled && !h.Failing.IsZero() {
			waiting += h.Waiting
			if failing != "" {
				failing = "Several destinations do not accept them"
			} else {
				failing = core.Visible(d.Name, 60) + " does not accept them"
			}
		}
	}
	switch {
	case len(list) == 0:
	case failing != "" && waiting > 0:
		add("Messages", plural(waiting, "1 waits", "%s wait"), failing, "/settings/notifications", false)
	case failing != "":
		add("Messages", "Do not arrive", failing, "/settings/notifications", false)
	default:
		add("Messages", "Arrive", "", "/settings/notifications", true)
	}

	for _, x := range []struct {
		kind       core.DataKind
		name, more string
		days       int
	}{{core.DataFindings, "Findings with their history, tasks and comments", "Always", 0}, {core.DataMachines, "Machines and what is installed on them", "Until somebody removes the machine", 0},
		{core.DataScans, "Results of scans", "", s.opts.ScanReportDays}, {core.DataLogs, "Logs of scans", ". The commands " + count(int(core.KeepLogDetail.Hours()/24), "day", "days"), s.opts.ScanReportDays},
		{core.DataFacts, "What was read from machines", ", and the last good one of each machine", int(core.KeepFacts.Hours() / 24)},
		{core.DataReports, "Reports", ", unless somebody keeps one longer", s.opts.ReportDays}, {core.DataAudit, "Audit log", "", s.opts.AuditDays}, {core.DataRest, "Users, settings and versions of the content", "Always", 0}} {
		row := keptData{Name: x.name, Kept: x.more}
		if x.days > 0 {
			row.Kept = count(x.days, "day", "days") + x.more
		} else if strings.HasPrefix(x.more, ".") || strings.HasPrefix(x.more, ",") || x.more == "" {
			row.Kept = "Always"
		}
		if self.Data != nil {
			row.Size = fileSize(self.Data.Bytes[x.kind])
		}
		page.Kept = append(page.Kept, row)
	}
	if self.Data != nil {
		page.Measured = "The sizes are those of " + moment(r.Now, self.Data.At) + " UTC. The file of the database is larger: it has room that is free."
	}
	switch problems {
	case 0:
		page.Lead = "Everything that this page can check works."
	case 1:
		page.Lead = "The console runs. One thing needs a look."
	default:
		page.Lead = "The console runs. " + sentence(inWords(problems)) + " things need a look."
	}
	return s.Render(w, r, http.StatusOK, "about", "About and health", page)
}

// backupDays is how old the last backup can be before the page asks for a look.
const backupDays = 7
