package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The list of the area Machines: one row for each machine, first what nobody knows, then the
// worst. The numbers are those of the dashboard and of the page of the machine.

// machineListPage is the data of areas/machines/machine-list.html.
type machineListPage struct {
	Sub   string
	Start *Empty

	Filters Filters
	Rows    []machineLine
	Total   int
	Nothing string // clears the filter that leaves nothing
	Foot    PageOf
	// All changes every machine that the filter leaves, when they are more than one page. List is
	// the filter, so that a change comes back to it.
	All  *Link
	List string
	// Waits is true when a row has something that waits for its maker.
	Waits bool
	// Behind leads to the machines that were not read, when they stand behind the others.
	Behind []Link
	// Pick is true for who may change machines. One is true while there is a single machine.
	Pick, One bool
}

// Link is a text that leads somewhere.
type Link struct{ Text, Href string }

// machineLine is a row.
type machineLine struct {
	ID, Name, Href, Icon    string
	Address, System, Owner  string
	Scale                   Scale
	Pill                    string // not scanned, not compared, paused
	Scanned, Why, Gap       string
	Waiting                 int
	HasNumbers, Repair, Old bool
}

// The names of the filter in the address. Everything else is a filter of machines that a link
// from another page or the API has.
var machineFilterNames = []string{"sev", "sys", "who", "st"}

func readMachineRows(q url.Values) (out core.MachineQuery, kept url.Values, err error) {
	kept = url.Values{}
	rest := url.Values{}
	for name, values := range q {
		switch {
		case name == "page":
		case slices.Contains(machineFilterNames, name):
			for _, v := range values {
				if v = strings.TrimSpace(v); v != "" && !slices.Contains(kept[name], v) {
					kept.Add(name, v)
				}
			}
		case slices.Contains([]string{"sort", "order", "group", "columns", "cursor", "from", "open", "limit", "selected", "save"}, name): // of the list before design A
		default:
			rest[name] = values
		}
	}
	if out.Filter, err = core.ParseMachineFilter(rest); err != nil {
		return out, kept, err
	}
	for name, values := range core.EncodeMachineFilter(out.Filter) {
		kept[name] = values
	}
	bad := func(name, v string) { err = core.Invalidf(name, "There is no %q to filter by.", core.Visible(v, 40)) }
	for _, v := range kept["sev"] {
		if l := model.Level(v); l == model.LevelUnknown || slices.Contains(rated, l) {
			out.Severities = append(out.Severities, l)
		} else {
			bad("sev", v)
		}
	}
	for _, v := range kept["st"] {
		if st := core.MachineStanding(v); slices.Contains(core.MachineStandings(), st) {
			out.Standings = append(out.Standings, st)
		} else {
			bad("st", v)
		}
	}
	// "none" stands for what is not known. A name has "=" in front, so that no name can be it.
	for name, to := range map[string]*[]string{"sys": &out.Systems, "who": &out.Owners} {
		for _, v := range kept[name] {
			if text, is := strings.CutPrefix(v, "="); is {
				*to = append(*to, text)
			} else if v == "none" {
				*to = append(*to, "")
			} else {
				bad(name, v)
			}
		}
	}
	return out, kept, err
}

var standingWords = map[core.MachineStanding]string{core.StandingNotScanned: "Not scanned", core.StandingNotCompared: "Not compared", core.StandingPaused: "Paused", core.StandingRead: "Scanned"}

func (s *Server) machineList(w http.ResponseWriter, r *Request) error {
	query, q, err := readMachineRows(r.URL.Query())
	if err != nil {
		return err
	}
	list, err := s.opts.Services.Vulnerabilities.Machines(r.Context(), r.Principal, query, pageNumber(r.URL.Query()))
	if err != nil {
		return err
	}
	page := machineListPage{Total: list.Total, Pick: r.Principal.Roles.Has(core.RoleOperator), One: list.All == 1}
	if list.All == 0 {
		page.Start = &Empty{Icon: "machines", Head: "No machine yet"}
		if page.Pick {
			page.Start.Actions = []Button{{Href: "/machines/new", Text: "Add a machine", Icon: "plus", Main: true}, {Href: "/settings/discovery", Text: "Look in the network", Icon: "net"}}
		}
		return s.Render(w, r, http.StatusOK, "machine-list", "Machines", page)
	}
	page.Sub = machinesSaid(list)
	here := listQuery{path: "/machines", q: q}
	page.Filters = machineFilters(here, list)
	for _, m := range list.Items {
		page.Rows = append(page.Rows, newMachineLine(r.Now, m, page.Pick))
		page.Waits = page.Waits || m.Waiting > 0
	}
	if list.UnreadLast && list.Page == 1 {
		for _, x := range []struct {
			st        core.MachineStanding
			one, many string
		}{{core.StandingNotScanned, "1 machine was not scanned", "%s machines were not scanned"}, {core.StandingNotCompared, "1 could not be compared", "%s could not be compared"}} {
			if n := list.Standings[x.st]; n > 0 {
				page.Behind = append(page.Behind, Link{plural(n, x.one, x.many), here.with("st", string(x.st))})
			}
		}
	}
	page.List = q.Encode()
	if page.Pick && list.Total > core.MachinePageSize && list.Total <= core.MaxSelection {
		page.All = &Link{"Edit all " + num(list.Total), address("/machines/change", url.Values{"list": {page.List}, "all": {"yes"}})}
	}
	if list.Total > core.MachinePageSize {
		page.Foot = here.pageOf(list.Page, core.MachinePageSize, len(list.Items), list.Total)
	}
	if list.Total == 0 {
		page.Nothing = here.path
	}
	return s.Render(w, r, http.StatusOK, "machine-list", "Machines", page)
}

// machinesSaid is the line below the title. Its parts add up to all machines, so nobody reads
// "scanned" for what was not.
func machinesSaid(list core.MachinePage) string {
	n := list.Whole
	earlier := n[core.StandingRead] - list.Today
	if list.All == 1 {
		switch {
		case list.Today == 1:
			return "One machine, scanned today"
		case earlier == 1:
			return "One machine, scanned in the last " + itoa(core.FreshDays) + " days"
		case n[core.StandingPaused] == 1:
			return "One machine, paused"
		case n[core.StandingNotCompared] == 1:
			return "One machine, not compared"
		}
		return "One machine, not scanned"
	}
	out := []string{count(list.All, "machine", "machines")}
	for _, x := range []struct {
		n    int
		text string
	}{{list.Today, "scanned today"}, {earlier, "scanned in the last " + itoa(core.FreshDays) + " days"}, {n[core.StandingNotScanned], "not scanned"}, {n[core.StandingNotCompared], "not compared"}, {n[core.StandingPaused], "paused"}} {
		if x.n > 0 {
			out = append(out, num(x.n)+" "+x.text)
		}
	}
	return strings.Join(out, ", ")
}

func machineFilters(here listQuery, list core.MachinePage) Filters {
	f := Filters{Action: here.path, Clear: here.path, Lead: "Machines with", Chips: here.sevChips(list.Severities, rated...)}
	for _, st := range []core.MachineStanding{core.StandingNotScanned, core.StandingNotCompared, core.StandingPaused} {
		value := string(st)
		if list.Whole[st] == 0 && !slices.Contains(here.q["st"], value) {
			continue
		}
		x := SevChip{Class: "x", Word: standingWords[st], N: list.Standings[st], Current: slices.Contains(here.q["st"], value), Href: here.with("st", value)}
		if x.Current {
			x.Href = here.toggle("st", value)
		}
		f.Chips = append(f.Chips, x)
	}
	named := func(names []string, none string, short func(string) string) (out [][2]string) {
		n := map[string]int{}
		for _, name := range names {
			n[short(name)]++
		}
		for _, name := range names {
			if text := short(name); name != "" {
				if n[text] > 1 { // two of one short name
					text = name
				}
				out = append(out, [2]string{"=" + name, core.Visible(text, 60)})
			}
		}
		if slices.Contains(names, "") {
			out = append(out, [2]string{"none", none})
		}
		return out
	}
	f.Groups = []FilterGroup{here.group("System", "sys", named(list.Systems, "Not known", shortOS)...), here.group("Owner", "who", named(list.Owners, "Nobody", func(name string) string { return name })...)}
	f.Groups = slices.DeleteFunc(f.Groups, func(g FilterGroup) bool { return len(g.Choices) < 2 && len(here.q[g.Name]) == 0 })
	f.Tokens = here.tokens(f.Groups)
	f.N = len(f.Tokens)
	// What has no box in the menu: the chips, and what came with a link.
	for _, name := range sortedKeys(here.q) {
		if name == "sys" || name == "who" {
			continue
		}
		for _, v := range here.q[name] {
			f.Keep = append(f.Keep, Hidden{name, v})
			if name != "sev" && name != "st" {
				f.Tokens = append(f.Tokens, Token{Text: machineFilterText(name, v), Href: here.with(name)})
			}
		}
	}
	return f
}

// machineFilterText is a filter that came with a link, in words.
func machineFilterText(name, v string) string {
	said := map[string]string{"enabled=false": "Paused", "enabled=true": "Not paused", "checked=false": "Not scanned", "checked=true": "Scanned", "containers=running": "With containers", "containers=unknown": "Containers not known",
		"read_less=true": "Read less than before", "restart=true": "Waits for a restart", "access=reduced": "Something not read", "access=full": "Read in full", "access=none": "No login", "kind=web": "Web address", "kind=ssh": "Over SSH", "kind=rootfs": "Mounted disk",
		"unsupported=true": "No security fixes any more", "unsupported=false": "Gets security fixes", "versions=none": "No version data", "internet=yes": "On the internet", "internet=no": "Not on the internet", "owner=": "Owner: nobody", "tag=": "No tag", "os=": "System not known"}
	if text := said[name+"="+v]; text != "" {
		return text
	}
	if name == "credential" {
		return "With this login"
	}
	words := map[string]string{"q": "", "tag": "Tag: ", "owner": "Owner: ", "os": "System: "}
	label, ok := words[name]
	if !ok {
		label = sentence(strings.ReplaceAll(name, "_", " ")) + ": "
	}
	if v = core.Visible(v, 60); name == "q" {
		return "“" + v + "”"
	}
	return label + v
}

func newMachineLine(now time.Time, m core.MachineRow, operator bool) machineLine {
	x := machineLine{ID: m.ID, Name: core.Visible(m.Name, core.MaxMachineName), Href: machineHref(m.ID), Icon: machineIcon(m.Kind, m.OS), Address: core.Visible(m.Address(), 120), System: systemWord(m.Machine), Owner: core.Visible(m.Owner, 60),
		Scale: newScale(m.Severities, ""), Waiting: m.Waiting, HasNumbers: hasNumbers(m.Machine, m.Standing, m.MachineVulns), Scanned: dayTime(now, m.LastGoodScanAt)}
	x.Scale.Waiting = m.Waiting
	switch m.Standing {
	case core.StandingNotScanned:
		// What an older scan has found is still there, and it is not the whole story.
		x.Pill, x.Old = standingWords[m.Standing], true
		switch x.Why = lastWords[m.Trouble]; {
		case m.Trouble == core.TroubleOutdated && core.InFuture(m.LastGoodScanAt, now):
			x.Why = "Time not known"
		case m.Trouble == core.TroubleOutdated:
			x.Why = "Last on " + dueDay(now, m.LastGoodScanAt)
		case keyDecided(m.Machine, m.Trouble):
			x.Why = "Key confirmed"
		}
	case core.StandingNotCompared:
		x.Pill, x.Why = standingWords[m.Standing], core.VersionStateLabel(m.VersionState)
		x.Old = x.HasNumbers // single detections found something, and what else is there nobody knows
	case core.StandingPaused:
		if x.Pill, x.Old, x.Scanned = standingWords[m.Standing], true, "Last scan "+dayTime(now, m.LastGoodScanAt); m.LastGoodScanAt.IsZero() {
			x.Scanned = "Never scanned"
		}
	}
	if x.HasNumbers && !x.Old {
		x.Gap = machineGap(m.Machine)
	}
	return x
}

// lastWords is why a machine was not scanned, for a narrow column.
var lastWords = map[core.Trouble]string{core.TroubleKeyChanged: "Host key changed", core.TroubleKeyWaits: "Key to confirm", core.TroubleNotSetUp: "Not set up yet", core.TroubleNeverScanned: "No scan yet", core.TroubleLogin: "Login refused",
	core.TroubleNoAnswer: "No answer", core.TroubleRefused: "Port closed", core.TroubleTimeout: "Too slow", core.TroublePlatform: "Cannot be read", core.TroubleNoFacts: "Nothing read", core.TroubleRepaired: "Login works again", core.TroubleOther: "Scan failed"}

// systemWord is the system of a machine in a list.
func systemWord(m core.Machine) string {
	switch {
	case m.Kind == core.AccessWeb:
		return "Web address"
	case m.OS != "":
		return core.Visible(shortOS(m.OS), 60)
	case m.Kind == core.AccessRootfs:
		return "Mounted disk"
	}
	return "Not known"
}

// osNames are the long names that systems give themselves, and the short ones of everybody.
var osNames = []struct{ long, short string }{{"Debian GNU/Linux ", "Debian "}, {"Alpine Linux v", "Alpine "}, {"Red Hat Enterprise Linux Server ", "RHEL "}, {"Red Hat Enterprise Linux ", "RHEL "}, {"CentOS Linux ", "CentOS "}, {"Rocky Linux ", "Rocky Linux "}, {"AlmaLinux ", "AlmaLinux "}, {"Ubuntu ", "Ubuntu "}}

// shortOS is "Debian 12" for "Debian GNU/Linux 12 (bookworm)". A name that it does not know
// stays as it is.
func shortOS(name string) string {
	for _, x := range osNames {
		if rest, is := strings.CutPrefix(name, x.long); is {
			rest, _, _ = strings.Cut(rest, " (")
			return x.short + strings.TrimSuffix(rest, " LTS")
		}
	}
	return name
}

// machineGap is why zeros on a machine do not mean that all is well there: one short reason,
// the most important one. "" when everything was compared.
func machineGap(m core.Machine) string {
	switch c := m.Containers; {
	case len(m.OldPrograms) > 0: // what a scan calls repaired does not run yet
		return "Restart needed"
	case m.VersionState == core.VersionPartial, m.VersionState == core.VersionUndecided:
		return "Compared in part"
	case m.EndOfSupport != "":
		return "No security fixes any more"
	case c.Open() && c.Count > 0:
		return count(c.Count, "container", "containers") + " not scanned"
	case c.Open():
		return "Containers not known"
	}
	return ""
}
