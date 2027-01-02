package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/model"
)

// The list of things to fix as text. A person who reads a report wants to know what to do,
// and a kernel with thousands of flaws is one thing to do.

const openMost = 40 // entries of one block without --all

var toFixColumns = []string{"SEVERITY", "TO DO", "FLAWS", "IN USE", "CAN START", "NOT KNOWN", "NOT RUNNING", "ATTACKED", "USE"}

// toFixStates are the columns with the states of model.UseCounts.
var toFixStates = []string{"IN USE", "CAN START", "NOT KNOWN", "NOT RUNNING"}

func (t *table) toFix(tr *model.TargetReport) {
	var now, later, possible []model.ToFix
	for _, x := range tr.ToFix {
		switch {
		case x.Possible:
			possible = append(possible, x)
		case x.InUseNow:
			now = append(now, x)
		default:
			later = append(later, x)
		}
	}
	t.blank()
	if n := len(tr.ToFix); n == 1 {
		t.line("  to fix: 1 thing")
	} else {
		t.line("  to fix: %d things, in the order of their urgency", n)
	}
	t.blank()
	if len(now) > 0 {
		t.line("  IN USE, CAN BE STARTED, or not known: %s", plural(len(now), "thing"))
		t.toFixRows(now, tr)
	}
	if len(later) > 0 {
		t.line("  NOT RUNNING WHEN WE LOOKED: %s. They have the flaws all the same. No service, job, connection or login that we found starts them, and a person can", plural(len(later), "thing"))
		t.toFixRows(later, tr)
	}
	if len(possible) > 0 {
		t.line("  POSSIBLE ONLY, because nobody has approved the identity of what gave the version, or because no running process is known to use the library: %s", plural(len(possible), "thing"))
		t.toFixRows(possible, tr)
	}
	for _, x := range tr.ToFix {
		if x.Kernel {
			end := "One update ends all of them"
			switch x.Kind {
			case model.ToFixNone:
				end = "The maker has no update for them yet"
			case model.ToFixRestart:
				end = "A restart of the machine ends all of them"
			}
			t.line("  %s, %s: %s. %s", clean(x.Package, 128), plural(x.Flaws, "flaw"), useWords(x.Use), end)
		}
	}
}

func (t *table) toFixRows(list []model.ToFix, tr *model.TargetReport) {
	rows := [][]string{toFixColumns}
	more := 0
	if len(list) > openMost && !t.opts.All {
		list, more = list[:openMost], len(list)-openMost
	}
	for i := range list {
		x := &list[i]
		attacked := "-"
		if x.Attacked > 0 {
			attacked = fmt.Sprint(x.Attacked)
			if x.AttackedUse.InUse > 0 {
				attacked += fmt.Sprintf(", %d in use", x.AttackedUse.InUse)
			}
		}
		severity := string(x.Severity)
		if x.Highest.Rank() > x.Severity.Rank() {
			severity += "*"
		}
		states := []string{number(x.Use.InUse), number(x.Use.CanStart), number(x.Use.NotKnown), number(x.Use.Total() - x.Use.Counting())}
		if x.Kind == model.ToFixRelease || x.Kind == model.ToFixSetting && x.Package == "" {
			states = []string{"-", "-", "-", "-"} // it is about the whole machine
		}
		rows = append(rows, slices.Concat([]string{dash(clean(severity, 32)), toDo(x), fmt.Sprint(x.Flaws)}, states, []string{attacked, usedBy(x)}))
	}
	// A state that no entry of the block has needs no column.
	for i := len(toFixColumns) - 1; i >= 0; i-- {
		if empty := func(cells []string) bool { return cells[i] == "-" }; slices.Contains(toFixStates, toFixColumns[i]) && !slices.ContainsFunc(rows[1:], func(cells []string) bool { return !empty(cells) }) {
			for n := range rows {
				rows[n] = slices.Delete(slices.Clone(rows[n]), i, i+1)
			}
		}
	}
	widths := make([]int, len(rows[0]))
	for _, cells := range rows {
		for i, c := range cells {
			widths[i] = max(widths[i], width(c))
		}
	}
	for i, cells := range rows {
		t.row(cells, widths)
		if t.opts.All && i > 0 {
			t.toFixFlaws(&list[i-1], tr)
		}
	}
	if more > 0 {
		t.line("  and %d more. Use --all, or the JSON report", more)
	}
	if slices.ContainsFunc(list, func(x model.ToFix) bool { return x.Highest.Rank() > x.Severity.Rank() }) {
		t.line("  * a flaw with a higher severity is in something that did not run")
	}
	if slices.ContainsFunc(list, func(x model.ToFix) bool { return len(x.FixedVersions) > 1 }) {
		t.line("  Where a number of versions stands, nobody can say which one of them is the highest. Take the newest version of the maker.")
	}
	t.blank()
}

func number(n int) string {
	if n == 0 {
		return "-"
	}
	return fmt.Sprint(n)
}

// toDo says in words what an entry asks for.
func toDo(x *model.ToFix) string {
	name := dash(clean(x.Package, 128))
	if x.Module != "" {
		name += " (" + clean(x.Module, 129) + ")"
	}
	from, to := clean(x.Version, 64), clean(x.FixedVersion, 64)
	if n := len(x.FixedVersions); n > 0 {
		if to = clean(strings.Join(x.FixedVersions, " or "), 1<<12); width(to) > 40 {
			to = fmt.Sprintf("%d versions", n)
		}
	}
	first := ""
	if len(x.First) > 0 {
		first = clean(x.First[0], 64)
	}
	switch x.Kind {
	case model.ToFixUpdate:
		return strings.TrimSpace("update "+name+" "+from+" to "+dash(to)) + inPlaces(x)
	case model.ToFixRestart:
		return "restart the machine: " + name + " " + dash(to) + " is installed and waits"
	case model.ToFixSubscription:
		service := cmp.Or(clean(x.Subscription, 64), "a subscription")
		if x.InstalledIsHigher { // no update leads to the version with the fix
			return fmt.Sprintf("update %s %s to the newest build of %s", name, from, service)
		}
		return fmt.Sprintf("update %s %s to %s, only with %s", name, from, dash(to), service)
	case model.ToFixBranch:
		return fmt.Sprintf("move %s %s to a newer branch, repaired from %s on", name, from, dash(to)) + inPlaces(x)
	case model.ToFixSetting:
		return "change a setting: " + first + " " + clean(x.Title, 80)
	case model.ToFixRelease:
		return clean(x.Title, 100)
	case model.ToFixNone:
		return strings.TrimSpace("no update yet from the maker: "+name+" "+from) + inPlaces(x)
	}
	return strings.TrimSpace(first + " " + clean(x.Title, 80))
}

// inPlaces names the directories of something that no package brought. Each of them has to
// be updated.
func inPlaces(x *model.ToFix) string {
	switch n := len(x.Places); {
	case n == 0:
		return ""
	case n == 1:
		return " in " + clean(x.Places[0], 80)
	case n <= 3:
		var list []string
		for _, p := range x.Places {
			list = append(list, clean(p, 80))
		}
		return fmt.Sprintf(" in %d places: %s", n, strings.Join(list, ", "))
	default:
		return fmt.Sprintf(" in %d places: %s, %s and %d more", n, clean(x.Places[0], 80), clean(x.Places[1], 80), n-2)
	}
}

// usedBy says who uses it and from where it can be reached, or why nobody knows.
func usedBy(x *model.ToFix) string {
	if x.Kernel {
		if x.Restart == model.StartMachine && x.Kind != model.ToFixRestart {
			return "the kernel. Restart the machine after the update"
		}
		return "the kernel"
	}
	if u := (&model.Use{State: x.State(), How: x.How, Part: x.Part}); len(x.Programs) == 0 || u.State != model.UseNow || x.How != model.HowRuns {
		if x.How == "" {
			return "-"
		}
		return clean(u.Words(), 140) + reachWords(x.Reach)
	}
	names := x.Programs
	if len(names) > 3 {
		names = names[:3]
	}
	out := clean(strings.Join(names, ", "), 100)
	if n := len(x.Programs) - len(names); n > 0 {
		out += fmt.Sprintf(" and %d more", n)
	}
	return out + reachWords(x.Reach)
}

func reachWords(r model.Reach) string {
	switch r {
	case model.ReachAll:
		return ". Listens on all addresses"
	case model.ReachSome:
		return ". Listens on some addresses"
	case model.ReachLocal:
		return ". Listens for this machine only"
	}
	return ""
}

// useWords says in one sentence where the flaws of a kernel are.
func useWords(c model.UseCounts) string {
	var out []string
	for _, x := range []struct {
		n    int
		text string
	}{
		{c.InUse, "in parts that are loaded or built in"}, {c.CanStart, "in parts that every account can have loaded"}, {c.NotKnown, "not known, which counts like in use"}, {c.OnDisk, "in parts on the disk that were not loaded"},
		{c.Blocked, "in parts that this machine does not load"}, {c.NotInstalled, "in parts whose package is not installed"}, {c.NotBuilt, "in parts that this build of the kernel does not have"},
	} {
		if x.n > 0 {
			out = append(out, fmt.Sprintf("%d %s", x.n, x.text))
		}
	}
	return strings.Join(out, ", ")
}

// toFixFlaws lists the flaws of an entry below it.
func (t *table) toFixFlaws(x *model.ToFix, tr *model.TargetReport) {
	if x.Flaws == 1 && x.Package == "" {
		return
	}
	var list []*model.Finding
	for _, u := range Updates(tr.Findings) {
		if u.Source == x.Package && u.Module == x.Module && u.InstalledVersion == x.Version && u.Potential == x.Possible {
			for _, f := range u.Findings {
				if u.Fixed(f) != "" == (x.Kind != model.ToFixNone && x.Kind != model.ToFixSetting) || x.Kind == model.ToFixRestart {
					list = append(list, f)
				}
			}
		}
	}
	wide := 0
	for _, f := range list {
		wide = max(wide, width(clean(f.ID, 64)))
	}
	for _, f := range list {
		text := pad(clean(string(f.Priority), 32), 8) + "  " + pad(clean(f.ID, 64), wide) + "  " + pad(useWord(f.InUse), 22)
		if f.KEV {
			text += "  KEV"
		}
		if f.Verdict != model.VerdictExposed {
			text += "  " + clean(string(f.Verdict), 32)
		}
		t.line("      %s  %s", text, clean(f.Title, tableTextMax))
	}
}

// useWord is the state of one flaw, with the part or the program.
func useWord(u *model.Use) string {
	if u == nil {
		return "not known"
	}
	s := strings.ReplaceAll(string(u.StateOf()), "_", " ")
	if u.Part != "" {
		s += ": " + clean(u.Part, 40)
	}
	return s
}

// inventory writes what listens, and with --all everything that runs.
func (t *table) inventory(tr *model.TargetReport) {
	v := tr.Inventory
	if v == nil || len(v.Programs)+len(v.Ports) == 0 {
		return
	}
	listening, rows := 0, [][]string{{"RUNS", "PACKAGE", "VERSION", "ACCOUNT", "SINCE", "LISTENS"}}
	for _, p := range v.Programs {
		if len(p.Ports) > 0 {
			listening++
		} else if !t.opts.All {
			continue
		}
		name := clean(p.Name, 64)
		if p.With != "" {
			name += " (" + clean(p.With, 64) + ")"
		}
		if p.Processes == 0 {
			name += ", not started"
		}
		switch {
		case p.Gone:
			name += ", its file is gone"
		case p.Old:
			name += ", from before an update"
		}
		pkg := clean(p.Package, 64)
		if pkg == "" {
			pkg = "no package"
			if p.Place != "" {
				pkg += ": " + clean(p.Place, 80)
			}
		}
		since := "-"
		if !p.Since.IsZero() {
			since = p.Since.UTC().Format("2006-01-02 15:04")
		}
		rows = append(rows, []string{name, pkg, dash(clean(p.Version, 64)), dash(clean(p.Account, 32)), since, ports(p.Ports)})
	}
	t.line("  runs: %s, %d of them listen on a port, %s installed", plural(len(v.Programs), "program"), listening, plural(len(v.Packages), "package"))
	for _, s := range v.NotKnown {
		t.line("    not known: %s", clean(s, tableTextMax))
	}
	if len(v.Ports) > 0 {
		t.line("    open ports of unknown programs: %s", ports(v.Ports))
	}
	if len(rows) == 1 {
		return
	}
	widths := make([]int, len(rows[0]))
	for _, cells := range rows {
		for i, c := range cells {
			widths[i] = max(widths[i], width(c))
		}
	}
	for _, cells := range rows {
		t.row(cells, widths)
	}
	t.blank()
}

func ports(list []model.OpenPort) string {
	if len(list) == 0 {
		return "-"
	}
	var out []string
	for i, p := range list {
		if i == 6 {
			out = append(out, fmt.Sprintf("and %d more", len(list)-i))
			break
		}
		address := clean(p.Address, 64)
		if strings.Contains(address, ":") {
			address = "[" + address + "]"
		}
		out = append(out, fmt.Sprintf("%s:%d/%s", address, p.Port, clean(p.Proto, 8)))
	}
	return strings.Join(out, " ")
}
