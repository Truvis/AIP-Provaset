package web

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// The fourth tab of a machine: one time line. Every scan with what it found and closed, what
// changed on the machine between two scans, and what people did. The newest day comes first.

// machineHistoryPage is the data of areas/machines/machine-history.html.
type machineHistoryPage struct {
	*machineTop
	Days []historyDay
	// Older is the address of the scans before these.
	Older string
	Newer string
	// Total is how many scans there are, and Shown how many of them stand here.
	Shown, Total int
}

func (machineHistoryPage) Place() string { return "/machines" }

type historyDay struct {
	Day   string
	Lines []historyLine
}

type historyLine struct {
	at         time.Time
	order      int
	Time, Icon string
	Text, Sub  string
	Href, Link string
	// Rest are the lines behind one that opens.
	Rest []historyLine
}

// noChange is said of a scan that found and closed nothing. It is about the vulnerabilities: what
// runs can have changed all the same, and not all of that is compared.
const noChange = "Same vulnerabilities"

// Limits of what stands under one scan.
const (
	historyScans   = 20
	historyThings  = 8 // things to fix, before a line that opens
	historyChanges = 6 // changes of the machine
)

func (s *Server) machineHistory(w http.ResponseWriter, r *Request) error {
	top, err := s.machineTopOf(r, tabHistory)
	if err != nil {
		return err
	}
	ctx, p, services := r.Context(), r.Principal, s.opts.Services
	cursor, before := r.URL.Query().Get("cursor"), time.Time{}
	if at, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil {
		before = time.Unix(at, 0)
	}
	scans, err := services.Scans.OfMachine(ctx, p, top.ID, core.Page{Cursor: cursor, Limit: historyScans})
	if err != nil {
		return err
	}
	total, err := services.Scans.Count(ctx, p, core.ScanFilter{MachineID: top.ID, Kind: core.KindScan})
	if err != nil {
		return err
	}
	page := &machineHistoryPage{machineTop: top, Shown: len(scans.Items), Total: max(total, len(scans.Items))}
	path := top.Href + tabHistory
	if scans.Next != "" { // what people did before this moment stands on the next page
		page.Older = address(path, map[string][]string{"cursor": {scans.Next}, "before": {strconv.FormatInt(scanStart(scans.Items[len(scans.Items)-1].Scan).Unix(), 10)}})
	}
	if cursor != "" {
		page.Newer = path
	}
	things, err := services.Vulnerabilities.HistoryOf(ctx, p, top.ID)
	if err != nil {
		return err
	}
	byScan := map[string][]core.ThingChange{}
	for _, x := range things {
		byScan[x.ScanID] = append(byScan[x.ScanID], x)
	}
	changes, err := everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.ContentsChanges], error) {
		return services.InUse.Changes(ctx, p, top.ID, page)
	}, core.MaxContentsScans)
	if err != nil {
		return err
	}
	seen := map[string]core.ContentsChanges{}
	for _, c := range changes {
		seen[c.ScanID] = c
	}
	var known time.Time // before it nobody knows what a scan saw otherwise
	if len(changes) >= core.MaxContentsScans {
		known = changes[len(changes)-1].At
	}
	var lines []historyLine
	from := time.Time{} // the first moment that this page tells about
	for i, x := range scans.Items {
		first := i == len(scans.Items)-1 && scans.Next == ""
		of := s.historyOfScan(r, x, byScan[x.Scan.ID], seen[x.Scan.ID], first)
		if of[0].Sub == noChange && scanEnd(x).Before(known) {
			of[0].Sub = ""
		}
		lines = append(lines, of...)
		from = scanStart(x.Scan)
	}
	until := r.Now.Add(time.Hour)
	switch {
	case cursor != "" && !before.IsZero():
		until = before
	case cursor != "" && len(scans.Items) > 0:
		until = scanEnd(scans.Items[0]).Add(time.Second)
	}
	if scans.Next == "" {
		from = top.machine.CreatedAt
	}
	people, err := s.historyOfPeople(r, top.ID, top.machine.Name, from, until)
	if err != nil {
		return err
	}
	lines = append(lines, people...)
	if scans.Next == "" {
		lines = append(lines, historyLine{at: top.machine.CreatedAt, order: -1, Icon: "plus", Text: "Added by " + core.Visible(top.machine.CreatedBy.Public(), 60)})
	}
	slices.SortStableFunc(lines, func(a, b historyLine) int {
		if d := b.at.Compare(a.at); d != 0 {
			return d
		}
		return b.order - a.order
	})
	last := ""
	for _, x := range lines {
		day, local := "Today", x.at.In(r.Now.Location())
		if daysFrom(r.Now, x.at) != 0 {
			if day = local.Format("Monday, 2 January"); local.Year() != r.Now.Year() {
				day = local.Format("2 January 2006")
			}
		}
		x.Time = local.Format("15:04")
		if day != last {
			if last = day; len(page.Days) == 0 && zoneWord(r.Now) != "" { // the first day says it for all
				day += ", times in UTC"
			}
			page.Days = append(page.Days, historyDay{Day: day})
		}
		d := &page.Days[len(page.Days)-1]
		d.Lines = append(d.Lines, x)
	}
	return s.Render(w, r, http.StatusOK, "machine-history", top.Name+", history", page)
}

func scanEnd(x core.MachineScan) time.Time {
	for _, t := range []time.Time{x.Target.FinishedAt, x.Scan.FinishedAt} {
		if !t.IsZero() {
			return t
		}
	}
	return scanStart(x.Scan)
}

// historyOfScan is one scan: a line for it, and below it what it found, closed and saw
// otherwise than the one before. All of them carry the time of the scan.
func (s *Server) historyOfScan(r *Request, x core.MachineScan, things []core.ThingChange, seen core.ContentsChanges, first bool) []historyLine {
	at := scanEnd(x)
	head := historyLine{at: at, order: 1000, Icon: "scans", Text: "Scanned", Link: core.Visible(startedBy(x.Scan, x.Schedule), 60)}
	if s.mayOpen(r.Principal, logPattern) && x.Target.State.Ended() {
		head.Href = logHref(x.Target)
	}
	switch {
	case !x.Target.State.Ended():
		head.Text, head.Href = "Scan runs", "/scans/"+x.Scan.ID
		return []historyLine{head}
	case x.Target.State != core.TargetCompleted:
		head.Icon, head.Text, head.Sub = "alert", "Not scanned", core.Visible(targetWhy(x.Target), 160)
		return []historyLine{head}
	}
	var fresh, gone, ruled, dropped int
	var lines []historyLine
	things = slices.Clone(things) // of two that are as severe, the one with more CVEs comes first
	slices.SortStableFunc(things, func(a, b core.ThingChange) int { return b.CVEs - a.CVEs })
	for _, c := range things {
		l := historyLine{at: at}
		if !c.NoPage {
			l.Href, l.Link = vulnHrefOn(c.Key, x.Target.Machine.ID), "Open"
		}
		cves := count(c.CVEs, "CVE", "CVEs")
		switch c.Step {
		case core.ThingNew:
			fresh++
			l.Icon, l.Text, l.order = "vuln", "New: "+c.Name, 800
			if l.Sub = cves; c.Waits {
				l.Sub, l.order = cves+", no update yet", 600
			}
		case core.ThingFixed:
			if l.Icon, l.Text, l.order = "check", "Fixed: "+c.Name, 900; c.RuledOut != "" {
				ruled++
				l.Icon, l.Text, l.Sub = "info", "Ruled out: "+c.Name, ruledWords[c.RuledOut]
				break
			}
			gone++
			if l.Sub = cves + " closed"; c.Left > 0 {
				l.Sub += ", " + count(c.Left, "waits", "wait") + " for the next update"
			}
			if c.Gone {
				l.Text, l.Sub = "Gone: "+c.Name, "Not on this machine any more"
			}
		case core.ThingDropped:
			dropped++
			l.Icon, l.Text, l.Sub, l.order = "info", "Not looked for any more: "+c.Name, "The content says nothing about it now", 900
			if c.Unread {
				l.Sub = "The check was taken back"
			}
		case core.ThingMore:
			l.Icon, l.Text, l.Sub, l.order = "plus", "More in "+c.Name, cves, 500
			if !c.Waits {
				l.Text = "More: " + c.Name
			}
		case core.ThingLess:
			l.Icon, l.Text, l.Sub, l.order = "check", "Less: "+c.Name, count(c.CVEs, "CVE is gone", "CVEs are gone"), 500
		}
		if c.Unread && c.Step != core.ThingDropped && c.RuledOut == "" {
			l.Sub += ". Not reviewed"
		}
		l.order += max(0, c.Severity.Rank()) // the worst one first
		lines = append(lines, l)
	}
	var said []string
	if fresh > 0 {
		said = append(said, num(fresh)+" new")
	}
	if gone > 0 {
		said = append(said, num(gone)+" fixed")
	}
	if ruled > 0 {
		said = append(said, num(ruled)+" ruled out")
	}
	if dropped > 0 {
		said = append(said, num(dropped)+" not looked for any more")
	}
	switch {
	case first && len(said) == 0:
		head.Text = "First scan"
	case first:
		head.Text, head.Sub = "First scan", num(fresh)+" to fix or waiting"
	case len(said) == 0 && len(things) == 0 && seen.N == 0 && !x.Target.VersionState.Blind(): // who compared nothing says nothing
		head.Sub = noChange
	default:
		head.Sub = strings.Join(said, ", ")
	}
	if names := lostNames(x.Target.Lost); len(names) > 0 {
		l := historyLine{at: at, order: 1000 - 1, Icon: "no-read", Text: "Cannot be read any more: " + someNames(names, 3)}
		if to := "/settings/logins/refused/" + x.Target.Machine.ID; s.mayOpen(r.Principal, to) {
			l.Href, l.Link = to, "See why"
		}
		lines = append(lines, l)
		if head.Sub == noChange {
			head.Sub = ""
		}
	}
	slices.SortStableFunc(lines, func(a, b historyLine) int { return b.order - a.order })
	out := append([]historyLine{head}, folded(lines, historyThings, "vulnerability", "vulnerabilities")...)
	return append(out, folded(changesOf(at, seen), historyChanges, "change", "changes")...)
}

// lostNames are the things that a scan could read no more. The settings of a server are read where
// it is started: when that went well, and only another one can run that nobody sees, the settings
// were not lost.
func lostNames(lost []string) []string {
	var out []string
	for _, fact := range lost {
		if slices.Contains(lost, "instances."+fact+".complete") && !slices.Contains(lost, "instances."+fact) {
			continue
		}
		out = append(out, sourceName(fact))
	}
	return out
}

// targetWhy says why a scan has read nothing of a machine.
func targetWhy(t core.ScanTarget) string {
	switch {
	case t.ErrorKind != "":
		return core.ErrorKindLabel(t.ErrorKind)
	case t.State == core.TargetFailed:
		return cmp.Or(t.Error, core.ErrorKindLabel(core.ErrorOther))
	}
	return "The scan was stopped"
}

// folded puts what is too much behind one line that opens and says how much it is.
func folded(lines []historyLine, most int, one, many string) []historyLine {
	if len(lines) <= most+1 {
		return lines
	}
	rest := lines[most:]
	return append(slices.Clone(lines[:most]), historyLine{at: rest[0].at, order: rest[0].order, Icon: "list", Text: count(len(rest), "more "+one, "more "+many), Rest: rest})
}

// changesOf says what a scan saw otherwise than the one before.
func changesOf(at time.Time, c core.ContentsChanges) []historyLine {
	var out []historyLine
	parts := 0
	for _, x := range c.Changes {
		l := historyLine{at: at, order: 300 - len(out), Icon: "box"}
		name, from, to := core.Visible(x.Name, 100), core.Visible(x.From, 80), core.Visible(x.To, 80)
		switch x.Kind {
		case core.ContentsSetting: // "Accounts may load BPF programs", from "kernel.unprivileged_bpf_disabled 2"
			l.Text, l.Sub, l.Icon = "Changed: "+name, strings.TrimPrefix(from+" to "+to, " to "), "settings"
		case core.ContentsKernel:
			l.Text, l.Sub, l.Icon = "Another kernel runs", from+" to "+to, "restart"
		case core.ContentsPort:
			// "tcp 0.0.0.0:443"
			proto, where, _ := strings.Cut(name, " ")
			if l.Icon, l.Text, l.Sub = "net", "Opened: "+proto+" "+where, to; x.Step == core.ContentsWent {
				l.Text, l.Sub = "Closed: "+proto+" "+where, from
			}
		case core.ContentsProgram:
			switch x.Step {
			case core.ContentsCame:
				l.Text, l.Sub = name+" runs now", to
			case core.ContentsWent:
				l.Text, l.Sub = name+" does not run any more", from
			case core.ContentsWaits:
				if l.Icon, l.Text = "restart", name+" waits for a restart"; from != "" {
					l.Sub = from + " still runs, " + to + " is installed"
				}
			case core.ContentsAgain:
				l.Icon, l.Text, l.Sub = "restart", name+" was restarted", to
			default:
				l.Text, l.Sub, l.Icon = name+" runs in another version", from+" to "+to, "restart"
			}
		case core.ContentsPackage:
			switch x.Step {
			case core.ContentsCame:
				l.Text, l.Sub = name+" installed", to
			case core.ContentsWent:
				l.Text, l.Sub = name+" removed", from
			default:
				l.Text, l.Sub = name+" updated", from+" to "+to
			}
		default: // a part of the kernel, which comes and goes with a device
			parts++
			continue
		}
		out = append(out, l)
	}
	if left := c.N - len(c.Changes); left > 0 { // more than the store keeps
		out = append(out, historyLine{at: at, order: 300 - len(out), Icon: "box", Text: count(left, "more change", "more changes") + " in this scan"})
	}
	return out
}

// historyOfPeople is what somebody did to the machine: its access, its key, a decision. The
// scans are not in it.
func (s *Server) historyOfPeople(r *Request, id, name string, from, until time.Time) ([]historyLine, error) {
	n := int(until.Sub(from).Hours()/24) + 2
	f := core.ActivityFilter{MachineID: id, Kinds: []core.ActivityKind{core.ActivityPerson}, Days: min(max(n, 1), core.MaxActivityDays), To: until}
	list, err := everything(r.Context(), func(ctx context.Context, page core.Page) (core.List[core.ActivityEntry], error) {
		list, err := s.opts.Services.Activity.List(ctx, r.Principal, f.Alone(), page)
		return core.List[core.ActivityEntry]{Items: list.Items, Next: list.Next}, err
	}, 5*core.MaxPageSize)
	if err != nil {
		return nil, err
	}
	var out []historyLine
	for _, e := range list {
		if e.At.Before(from) || !e.At.Before(until) || strings.Contains(e.ID, "/"+string(core.ActionMachineCreate)+"/") { // "Added by" is the last line already
			continue
		}
		// The page is about this machine, so its name does not stand there again.
		l := historyLine{at: e.At, order: 10, Icon: "user", Text: core.Visible(strings.TrimSuffix(e.Title, ": "+core.Visible(name, 200)), 200), Sub: core.Visible(e.Detail, 200)}
		if s.mayOpen(r.Principal, e.Path) && e.Path != machineHref(id) {
			l.Href, l.Link = e.Path, "Open"
		}
		out = append(out, l)
	}
	return out, nil
}
