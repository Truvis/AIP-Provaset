package web

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// The chain of checks shows how a verdict was reached: the version, the
// condition, the mitigation, the verdict. It is drawn from the result of the
// scanner and from the detection. Nothing here decides anything: which link
// holds follows from the verdict and its basis.

// ChainLink is one link, for the partial "chain".
type ChainLink struct {
	// Name is "Version", State the strong first words, Text the rest.
	Name, State, Text string
	// Tone is that of the design: live for a link that holds, half for an old
	// version that nobody looked behind, gap1 for what is not known, stop1 for
	// what prevents the attack, ok1 for what is repaired, off for a link without
	// effect, "" for one that holds without being proven. The icon follows.
	Tone string

	// Mark stands directly above the words of a detection that no person has read.
	Mark string

	// The second column: what was read on the machine.
	Pair   *VersionPair
	Reads  []Reading
	Also   []string
	Unread string // a quiet sentence when nothing was read

	// The third column: what it rests on.
	Quote *Said
	Feed  *FeedSays
	Says  string

	// Remedy is set when a value could not be read and one command changes
	// that.
	Remedy *Remedy
	// End is set for the last link. Verdict names its mark, and Weight says
	// severity and priority.
	End     bool
	Verdict string
	Weight  []Pair
	Low     string
}

// VersionPair is the installed version beside the fixed one.
type VersionPair struct {
	Versions
	First, Second string // what they are called
	Package       string // where the version was read
}

// Reading is one value that was read, or one that was not.
type Reading struct {
	Path, Value, From string
	Missing           bool
}

// Said is a sentence of a source, word for word. Plain is set when no person has read the
// detection that names it: its address is then only text.
type Said struct {
	Text, URL, Extra string
	Plain            bool
}

// FeedSays is a row of version data as a sentence.
type FeedSays struct {
	Source, Package, System, URL string
	Fixed                        Version
	Plain                        bool // as for Said
}

// Remedy is how to make a value readable.
type Remedy struct {
	Lead, Text string
	Command    Command
}

// feeds are the names of the sources of version rows.
var feeds = map[string]string{"debian-security-tracker": "Debian security tracker", "ubuntu-osv": "Ubuntu security notices", "ubuntu-cve-tracker": "Ubuntu CVE tracker",
	"redhat-security-data-api": "Red Hat security data", "redhat-csaf-vex": "Red Hat security data", "alpine-secdb": "Alpine secdb", "nginx.org": "nginx.org", "nginx-security-advisory": "nginx security advisories",
	"cisa-kev": "CISA list of exploited flaws", "cve-list": "CVE list",
	"almalinux-errata": "AlmaLinux errata", "rocky-updateinfo": "Rocky Linux advisories", "azurelinux-osv": "Azure Linux security data", "suse-oval": "SUSE security data", "suse-osv": "SUSE security updates",
	"maker-apple": "SOFA, updates of macOS", "maker-atlassian": "Atlassian security advisories", "maker-curl": "curl security advisories", "maker-httpd": "Apache HTTP Server advisories", "maker-mozilla": "Mozilla security advisories",
	"maker-postgresql": "PostgreSQL security advisories", "maker-tomcat": "Apache Tomcat advisories", "maker-zimbra": "Zimbra security advisories", "msrc-cvrf": "Microsoft security updates", "microsoft-server-builds": "Microsoft builds of servers",
	"windows-release-health": "Windows release health", "suse-oval-updates": "SUSE updates of openSUSE", "kernel-cna": "Linux kernel CVE team", "provaset-readers": "Readings of Provaset", "cisco-csaf": "Cisco advisories", "panw-notices": "Palo Alto Networks advisories", "fortinet-psirt": "Fortinet advisories",
	"sonicwall-psirt": "SonicWall advisories", "f5-release-notes": "F5 release notes", "citrix-bulletins": "Citrix bulletins", "mikrotik-supportsec": "MikroTik advisories", "vmware-releases": "VMware releases", "nvd": "NVD",
	"amazon-alas": "Amazon Linux advisories", "debian-elts": "Extended LTS of Debian (Freexian)", "advisories-of-the-machine": "Package manager of the machine"}

// rowSystem names the release that a row is about. On a machine that was upgraded that
// can be an older one than its own, for a package that was kept.
func rowSystem(row *model.Row, system string) string {
	if row.Distro == "" {
		return core.Visible(system, 80)
	}
	return core.FixSystem(core.Fix{Distro: row.Distro, Release: row.Release})
}

// whoSaysRow says who says what the row of a result says. The row of a check that no person has read
// has the name of a source in it, and only the check says that the source says so.
func whoSaysRow(r *model.Finding, row *model.Row) string {
	if r != nil && r.Unread() {
		return "An automatic check, not reviewed,"
	}
	return feedName(row)
}

func feedName(row *model.Row) string {
	if row == nil {
		return ""
	}
	return cmp.Or(feeds[row.Source.Name], core.Visible(row.Source.Name, 60))
}

// feedLink is the page about the flaw at the source of the row, or the source
// itself.
func feedLink(row *model.Row, refs []model.Reference) string {
	for _, r := range refs {
		if r.Kind != model.RefTracker && r.Kind != model.RefVendor {
			continue
		}
		host := hostOf(r.URL)
		word, _, _ := strings.Cut(row.Source.Name, "-")
		if strings.Contains(host, word) {
			return r.URL
		}
	}
	return row.Source.URL
}

// managers name the place where a version was read.
var managers = map[model.Ecosystem]string{model.EcosystemDeb: "the dpkg status file", model.EcosystemRPM: "the rpm database", model.EcosystemAPK: "the apk database"}

var (
	unitFact = regexp.MustCompile(`^unit\.(.+)\.(enabled|active)$`)
	fileFact = regexp.MustCompile(`^kv\.(/.+)\.([A-Za-z0-9_-]+)$`)
	asksFact = regexp.MustCompile(`^(nginx_has|listening)\((.*)\)$`)
)

// readFrom says where a fact comes from.
func readFrom(fact string, eco model.Ecosystem) string {
	switch {
	case strings.HasPrefix(fact, "os."):
		return "/etc/os-release"
	case strings.HasPrefix(fact, "pkg."):
		return cmp.Or(managers[eco], "the package database")
	case strings.HasPrefix(fact, "sshd"):
		return "sshd -T"
	case strings.HasPrefix(fact, "proc."):
		return "process list"
	case strings.HasPrefix(fact, "listen"):
		return "ss -H -lntu"
	case strings.HasPrefix(fact, "instances"):
		return "processes, units and start scripts"
	case strings.HasPrefix(fact, "nginx"):
		return "nginx configuration, includes followed"
	case strings.HasPrefix(fact, "product.nginx"):
		return "nginx -v"
	case strings.HasPrefix(fact, "http."):
		return "answer to the request"
	case strings.HasPrefix(fact, "kv."):
		return "the file named in the path"
	}
	if m := unitFact.FindStringSubmatch(fact); m != nil {
		return "systemctl is-" + m[2] + " " + core.Visible(m[1], 80)
	}
	return ""
}

// factName writes the path of a fact for people.
func factName(fact string) string {
	if m := fileFact.FindStringSubmatch(fact); m != nil && strings.Contains(path.Base(m[1])+".", ".") {
		return core.Visible(m[2]+" in "+m[1], 160)
	}
	return core.Visible(strings.TrimPrefix(fact, "kv."), 160)
}

// factValue writes a value. Text from a machine is shortened and made
// visible. A list with nothing in it was read too, and says so.
func factValue(v any) string { return cmp.Or(strings.TrimSpace(plainValue(v)), "none") }

func plainValue(v any) string {
	switch v := v.(type) {
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, fmt.Sprint(x))
		}
		return core.Visible(strings.Join(out, " "), 200)
	case []string:
		return core.Visible(strings.Join(v, " "), 200)
	case nil:
		return ""
	}
	return core.Visible(fmt.Sprint(v), 200)
}

// readings puts values into rows. What was read and is off, and what repeats
// a "true" that stands there already, comes last in one line.
func readings(facts []model.FactValue, missing []Reading, eco model.Ecosystem) (rows []Reading, also []string) {
	var on, off, trues []model.FactValue
	for _, f := range facts {
		f.Value = core.FactInWords(f.Path, f.Value)
		switch f.Value {
		case false:
			off = append(off, f)
		case true:
			trues = append(trues, f)
			on = append(on, f)
		default:
			on = append(on, f)
		}
	}
	var too []string
	if len(trues) > 2 {
		keep := 2
		if len(missing) > 0 {
			keep = 1
		}
		for _, f := range trues[keep:] {
			on = slices.DeleteFunc(on, func(x model.FactValue) bool { return x.Path == f.Path })
			if m := unitFact.FindStringSubmatch(f.Path); m != nil {
				too = append(too, m[1]+" "+m[2])
			} else {
				too = append(too, strings.TrimPrefix(f.Path, "kv."))
			}
		}
	}
	if len(on)+len(missing) == 0 && len(off) > 0 {
		n := min(2, len(off))
		on, off = off[:n], off[n:]
	}
	for _, f := range on {
		rows = append(rows, Reading{Path: factName(f.Path), Value: factValue(f.Value), From: readFrom(f.Path, eco)})
	}
	rows = append(rows, missing...)
	if len(too) > 0 {
		also = append(also, "Also true: "+core.Visible(strings.Join(too, ", "), 300))
	}
	if len(off) > 0 {
		var names []string
		for _, f := range off {
			names = append(names, strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(f.Path, "unit."), ".enabled"), ".active"))
		}
		also = append(also, "Also read, and off: "+core.Visible(strings.Join(slices.Compact(names), ", "), 300))
	}
	return rows, also
}

// firstSentence shortens a description to its first sentence.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	for i := range len(s) - 1 {
		if s[i] == '.' && s[i+1] == ' ' && i > 20 && !strings.HasSuffix(s[:i], "e.g") {
			s = s[:i+1]
			break
		}
	}
	return core.Visible(s, 240)
}

// shortly is the first sentence for the narrow column of a chain. The verdict
// at its end has to be in view on a screen of 1440 by 900, so a long sentence
// goes without what it says in brackets and without a clause that explains it.
// The page of the detection has all of it.
func shortly(s string) string {
	const enough = 100
	s = firstSentence(s)
	if len(s) > enough {
		s = inBrackets.ReplaceAllString(s, "")
	}
	if i := strings.Index(s, ", so "); len(s) > enough && i > 20 {
		s = s[:i] + "."
	}
	return s
}

// short is a short text of a detection (decision U16). The lint has checked its
// length.
func short(s string) string { return core.Visible(strings.TrimSpace(s), 160) }

var inBrackets = regexp.MustCompile(` \([^()]*\)`)

func said(c *model.Condition) *Said {
	if len(c.Evidence) == 0 {
		return nil
	}
	q := &Said{Text: c.Evidence[0].Quote, URL: c.Evidence[0].URL}
	if c.Origin != "quoted" {
		q.Extra = "The vendor names the flaw. The author of the detection worded the condition."
	}
	return q
}

// asks reports whether an expression looks at a fact.
func asks(expr, fact string) bool {
	if m := asksFact.FindStringSubmatch(fact); m != nil {
		return strings.Contains(expr, m[1]) && strings.Contains(strings.ReplaceAll(expr, " ", ""), strings.ReplaceAll(m[2], " ", ""))
	}
	last := fact[strings.LastIndexByte(fact, '.')+1:]
	if m := unitFact.FindStringSubmatch(fact); m != nil {
		return strings.Contains(expr, m[1])
	}
	return strings.Contains(strings.ToLower(expr), strings.ToLower(last))
}

// chainInput is what the chain of an open finding is made of.
type chainInput struct {
	now     time.Time
	detail  core.FindingDetail
	machine core.Machine
	// reasons says why a fact could not be read, by its path.
	reasons map[string]string
}

func (in chainInput) system() string { return cmp.Or(in.machine.OS, "this system") }

// weightOf is the severity and the priority under the verdict.
func weightOf(f core.Finding, r *model.Finding) []Pair {
	severity := sentence(string(f.Severity))
	if r != nil && r.Severity.CVSSv3 != nil {
		severity += fmt.Sprintf(", %.1f", *r.Severity.CVSSv3)
	}
	return []Pair{{Name: "Severity", Text: severity}, {Name: "Priority", Text: sentence(string(f.Priority))}}
}

// packageOf is the installed package that a finding names (decision U17): the
// one that carries the flaw when the row lists binaries, else the package of
// the row.
func packageOf(d core.FindingDetail) string {
	f := d.Finding
	row := (*model.Row)(nil)
	if d.Result != nil {
		row = d.Result.MatchedRow
	}
	if row == nil {
		return f.Package
	}
	for _, b := range row.Binaries {
		if b == f.Package || slices.Contains(d.Installed, b) {
			return b
		}
	}
	return cmp.Or(row.Package, f.Package)
}

// newChain builds the chain of a finding that is open or accepted.
func newChain(in chainInput) []ChainLink {
	f, r, d := in.detail.Finding, in.detail.Result, in.detail.Detection
	if r != nil && r.Automatic != nil { // what to do on a machine stands on the page of the check alone
		d = core.PlainDetection(d)
	}
	if r == nil {
		return nil
	}
	eco := model.Ecosystem("")
	if r.MatchedRow != nil {
		eco = r.MatchedRow.Ecosystem
	} else if in.machine.Kind == core.AccessSSH {
		eco = ecosystemOf(in.machine.OS)
	}
	var base, rest []model.FactValue
	for _, e := range r.Evidence {
		if strings.HasPrefix(e.Path, "os.") || strings.HasPrefix(e.Path, "pkg.") || strings.HasPrefix(e.Path, "product.") {
			base = append(base, e)
		} else {
			rest = append(rest, e)
		}
	}
	end := ChainLink{Name: "Verdict", End: true, Verdict: shownOpen(f), Weight: weightOf(f, r)}
	if r.Kind == model.FindingPlatform { // about the release: no package, no version, no setting
		rows, _ := readings(base, nil, eco)
		words := core.WordsOfEnded(r.ID)
		first := ChainLink{Name: words.Name, State: "Out of support.", Text: words.Text, Tone: "live", Reads: rows}
		if len(r.Notes) > 0 {
			first.Says = core.Visible(r.Notes[0], 500)
		}
		end.Tone, end.Text = "live", "Later flaws in it are often in no feed, so a scan cannot name them."
		return []ChainLink{first, end}
	}
	versions := newVersions(f.InstalledVersion, f.FixedVersion)
	switch f.Verdict {
	case model.VerdictVersionUnknown:
		rows, _ := readings(base, nil, eco)
		words := core.WordsOfUnknown(f.Fix)
		first := ChainLink{Name: "Version", State: words.State, Text: words.Text, Tone: "gap1", Reads: rows}
		if first.Says = core.WhyNotCompared(r); first.Says == "" && d != nil {
			first.Says = fmt.Sprintf("The detection has data for %d releases. %s is not one of them, so nobody can say from this data whether the installed version has the fix.", len(d.Applicability.Rows), core.Visible(in.system(), 80))
		}
		end.Tone, end.Text = "gap1", "The package is installed. Whether it has the flaw is not known."
		switch f.Fix.Kind {
		case core.FixStop:
			end.Text = "The package is gone, and a program of it still runs. Which version runs is not known."
		case core.FixUnread:
			end.Text = "What is installed could not be read. Whether the flaw is here is not known."
		}
		return []ChainLink{first, end}
	case model.VerdictPotential:
		rows, _ := readings(rest, nil, eco)
		announced := versions
		first := ChainLink{Name: "Version", State: "Older than the fix, by banner.", Text: "The server announces an affected version.", Tone: "gap1",
			Pair: &VersionPair{Versions: announced, First: "Announced", Second: "Fixed upstream in"}, Reads: rows,
			Says: "Distributions fix old versions without changing the number in the banner. A banner raises a question and never answers it."}
		second := ChainLink{Name: "Condition", State: "Not known.", Text: "It cannot be seen from outside.", Tone: "off", Unread: "No setting of the server was read."}
		if d != nil && d.Exposure != nil {
			second.Quote = said(d.Exposure)
		}
		end.Tone, end.Text, end.Weight = "gap1", "Add this machine with SSH access to get a firm answer.", nil
		return []ChainLink{first, second, end}
	}
	live := ""
	if f.Verdict == model.VerdictExposed {
		live = "live"
	}
	first := ChainLink{Name: "Version", State: "Older than the fix.", Text: "The installed package has the flaw.", Tone: live,
		Pair: &VersionPair{Versions: versions, First: "Installed", Second: "Fixed in", Package: "Package " + core.Visible(packageOf(in.detail), 100) + ", from " + cmp.Or(managers[eco], "the package database")}}
	if row := r.MatchedRow; row != nil {
		if row.Fixed == "" {
			first.State, first.Text = "Affected.", "The vendor names no fixed version yet."
			first.Pair.Second = ""
		}
		if f.Fix.Kind == core.FixSubscription {
			// Compared with this version the installed one can look fixed.
			paid := core.WordsOfPaid(f.Fix)
			first.State, first.Text, first.Says, first.Pair.Second = paid.State, paid.Where, paid.Number, "Fixed for subscribers in"
		}
		first.Feed = &FeedSays{Source: whoSaysRow(r, row), Package: core.Visible(row.Package, 100), System: rowSystem(row, in.system()), URL: feedLink(row, r.References), Fixed: Version{Same: core.Visible(row.Fixed, 120)}}
	}
	if f.Origin == core.OriginFeed && r.Automatic != nil {
		first.Tone = "half"
		second := ChainLink{Name: "Condition and mitigation", State: "Not known.", Text: sentence(strings.TrimSuffix(core.PlainWords(r.Automatic.Text), ".")) + ".", Mark: core.AutomaticDetection, Tone: "gap1",
			Unread: "Nothing was read.", Says: "The version data has no settings for this flaw. A check that no person has read says this."}
		if r.Automatic.Verdict == model.VerdictExposed {
			second.State, second.Tone = "Met.", "live"
		}
		if second.Reads, second.Also = readings(rest, missingOf(r, in.reasons), eco); len(second.Reads) > 0 {
			second.Unread = ""
		}
		end.Tone, end.Text = "half", "The version decides, because nothing speaks against it."
		if f.Verdict == model.VerdictAffectedExposureUnknown {
			end.Text = "A check that no person has read asks for more than the version."
		}
		return []ChainLink{first, second, end}
	}
	if f.Origin == core.OriginFeed {
		first.Tone = "half"
		second := ChainLink{Name: "Condition and mitigation", State: "Not looked at.", Text: "The data has no settings for this flaw.", Tone: "off",
			Unread: "Nothing was read. A setting may prevent the attack here. Provaset does not know.",
			Says:   "Version data of a distribution says which version is fixed. It does not say when a machine can be attacked."}
		end.Tone, end.Text = "half", "The version decides, because nothing speaks against it."
		return []ChainLink{first, second, end}
	}
	links := []ChainLink{first}
	var exposure *model.Condition
	var mitigations []model.Mitigation
	if d != nil {
		exposure, mitigations = d.Exposure, d.Mitigations
	}
	// Which value belongs to the mitigation and which to the condition.
	var condition, prevents []model.FactValue
	for _, e := range rest {
		inMitigation := slices.ContainsFunc(mitigations, func(m model.Mitigation) bool { return asks(m.Expr, e.Path) })
		if inMitigation && (exposure == nil || !asks(exposure.Expr, e.Path)) {
			prevents = append(prevents, e)
		} else {
			condition = append(condition, e)
		}
	}
	missing := missingOf(r, in.reasons)
	remedy := (*Remedy)(nil)
	for _, m := range r.MissingFacts {
		file, isFile := strings.CutPrefix(m, "kv.")
		if isFile && strings.Contains(in.reasons[m], "permission denied") && !in.machine.Windows() {
			account := core.DefaultSSHUser
			if u, _, ok := strings.Cut(strings.TrimPrefix(in.machine.Target, "ssh://"), "@"); ok {
				account = u
			}
			if c := core.ReadCommand(account, file); c != "" {
				remedy = &Remedy{Lead: "Make it readable, then check again.", Command: newCommand(c),
					Text: "The account " + account + " may not open this file. This gives it read access to this one file. The package acl has the command:"}
				if slices.Contains(in.machine.Access.Lost, m) && !in.machine.Access.Since.IsZero() {
					remedy.Text = "The account " + account + " can no longer open this file, since " + sinceDay(in.now, in.machine.Access.Since) + ". This gives it read access to this one file. The package acl has the command:"
				}
			}
		}
	}
	gap, stop := false, false
	c := ChainLink{Name: "Condition", Tone: live}
	switch {
	case f.Basis == model.BasisTriedOpen:
		c.State, c.Text = "Tried, and open.", core.TriedOpen(r)
		if exposure != nil {
			c.Quote = said(exposure)
		}
		c.Reads, c.Also = readings(condition, missing, eco)
	case exposure == nil:
		c.State, c.Text, c.Unread, c.Says = "None needed.", "The version decides alone.", "Nothing else had to be read.", "The detection names no setting that would prevent it."
	case f.Verdict == model.VerdictAffectedExposureUnknown:
		gap = true
		c.State, c.Text, c.Tone, c.Remedy, c.Quote = "Not known.", "It asks: "+shortly(exposure.Description), "gap1", remedy, said(exposure)
		// The value that is missing has a row of its own.
		condition = slices.DeleteFunc(condition, func(e model.FactValue) bool {
			return slices.ContainsFunc(r.MissingFacts, func(m string) bool { return e.Path == m || strings.HasPrefix(e.Path, m+".") })
		})
		c.Reads, c.Also = readings(condition, missing, eco)
	case f.Verdict == model.VerdictAffectedNotExposed && f.Basis != model.BasisMitigationApplied:
		stop = true
		c.State, c.Text, c.Tone, c.Quote = "Not met.", cmp.Or(short(exposure.NotMet), "It asks: "+shortly(exposure.Description)), "stop1", said(exposure)
		c.Reads, c.Also = readings(condition, nil, eco)
	default:
		c.State, c.Text, c.Quote = "Met.", cmp.Or(short(exposure.Met), shortly(exposure.Description)), said(exposure)
		c.Reads, c.Also = readings(condition, nil, eco)
	}
	links = append(links, c)
	after := live
	if gap {
		after = "off"
	} else if stop {
		after = "off"
	}
	m := ChainLink{Name: "Mitigation", Tone: after}
	if len(mitigations) == 0 {
		m.State, m.Text, m.Unread, m.Says = "None known.", "Only the update helps.", "Nothing to read.", "The detection names no setting that prevents it."
	} else {
		x := mitigations[0]
		for _, y := range mitigations {
			if slices.Contains(r.MitigationsApplied, y.ID) {
				x = y
			}
		}
		if r.Automatic != nil {
			x.Description, x.Met, x.NotMet, x.SideEffect, x.Evidence = core.UnreadHelp, core.UnreadHelp, core.UnreadHelp, "", nil
		}
		notKnown, undecided := r.MitigationUndecided(x.ID)
		m.Quote = said(&x.Condition)
		m.Reads, m.Also = readings(prevents, nil, eco)
		switch {
		case f.Basis == model.BasisTriedOpen && len(r.MitigationsApplied) > 0:
			m.State, m.Text = "In place.", core.SetAndOpen
		case f.Basis == model.BasisMitigationApplied:
			m.State, m.Text, m.Tone = "In place.", cmp.Or(short(x.Met), shortly(x.Description)), "stop1"
			after = "off"
			if x.SideEffect != "" {
				m.Also = append(m.Also, "Side effect: "+short(x.SideEffect))
			}
		case undecided:
			m.State, m.Text = "Not known.", "What was read is not enough to say that it holds for everything that runs here."
			for _, name := range notKnown {
				row := Reading{Path: factName(name), From: "it could not be read", Missing: true}
				if what, ok := strings.CutPrefix(strings.TrimSuffix(name, ".complete"), "instances."); ok && strings.HasSuffix(name, ".complete") {
					row = Reading{Path: "everything that runs " + core.Visible(what, 60), From: "no scan can list it here", Missing: true}
				}
				m.Reads = append(m.Reads, row)
			}
		case len(r.MitigationsApplied) > 0:
			m.State, m.Text = "In place.", cmp.Or(short(x.Met), "The documented setting of the vendor is there.")
		case slices.ContainsFunc(r.MissingFacts, func(fact string) bool {
			return asks(x.Expr, fact) || strings.Contains(x.Expr, strings.TrimPrefix(fact, "kv."))
		}):
			m.State, m.Text = "Not known.", "It depends on the same value."
		case !slices.ContainsFunc(rest, func(e model.FactValue) bool { return asks(x.Expr, e.Path) }):
			m.State, m.Text = "Not known.", "The setting could not be read. An unknown mitigation does not lower a verdict."
			for path, why := range in.reasons {
				if slices.ContainsFunc(mitigations, func(m model.Mitigation) bool { return strings.Contains(m.Expr, path) }) {
					m.Reads = append(m.Reads, Reading{Path: factName(path), From: core.Visible(why, 160), Missing: true})
				}
			}
		default:
			m.State, m.Text = "Not in place.", cmp.Or(short(x.NotMet), "This would prevent it: "+shortly(x.Description))
		}
		if len(m.Reads) == 0 {
			m.Unread = map[bool]string{true: "Not read, see above.", false: "Nothing more was read, see above."}[m.State == "Not known."]
		}
	}
	links = append(links, m)
	switch f.Verdict {
	case model.VerdictExposed:
		end.Tone, end.Text = "live", "Every link holds."
	case model.VerdictAffectedExposureUnknown:
		end.Tone, end.Text = "gap1", "One link could not be read. Unknown is never treated as safe."
	default:
		end.Tone, end.Text = "stop1", "The flaw is there and cannot be reached today. The update is still needed."
		switch {
		case f.Priority != f.Severity:
			end.Low = "lowered by one level"
		case r.Lowering != "":
			end.Low = "not lowered. No person has approved that for this detection."
		}
	}
	links = append(links, end)
	if in.machine.Kind == core.AccessRootfs { // no command ran on a disk
		for i := range links {
			for k := range links[i].Reads {
				if from := &links[i].Reads[k].From; *from == readFrom("sshd", eco) {
					*from = "the files of sshd"
				}
			}
		}
	}
	if r.Automatic != nil {
		// The detection behind all of it is one that no person has read.
		for i := range links[:len(links)-1] {
			l := &links[i]
			if l.Mark = core.AutomaticDetection; l.Quote != nil {
				l.Quote.Plain = true
			}
			if l.Feed != nil {
				l.Feed.Plain = true
			}
		}
	}
	return links
}

// missingOf are the values that decide and could not be read.
func missingOf(r *model.Finding, reasons map[string]string) []Reading {
	var out []Reading
	for _, m := range r.MissingFacts {
		// What is missing is a whole file, or a fact without a file.
		file := strings.TrimPrefix(m, "kv.")
		x := Reading{Path: core.Visible(file, 160), From: core.Visible(strings.TrimPrefix(reasons[m], "open "+file+": "), 160), Missing: true}
		if x.From == "" {
			x.From = "it has no value that decides"
		}
		out = append(out, x)
	}
	return out
}

// shownOpen is the mark of the verdict alone, whatever the state is.
func shownOpen(f core.Finding) string { return string(f.Shown()) }

func ecosystemOf(os string) model.Ecosystem {
	name, _, _ := strings.Cut(strings.ToLower(os), " ")
	switch name {
	case "debian", "ubuntu":
		return model.EcosystemDeb
	case "alpine":
		return model.EcosystemAPK
	case "", "windows":
		return ""
	}
	return model.EcosystemRPM
}

// closedChain is the chain of a finding that is resolved: it ends at its
// first link. now is the version that the last scan read, "" when that was
// not a version.
func closedChain(d core.FindingDetail, system, now string) []ChainLink {
	f := d.Finding
	first := ChainLink{Name: "Version", State: "Has the fix.", Text: "The installed version is the first fixed one or a newer one.", Tone: "ok1"}
	if now == "" || f.Resolution != core.ResolvedFixedVersion {
		first.Name, first.State, first.Text, first.Unread = "Flaw", "Gone.", core.ResolutionLabel(f.Resolution)+".", "The last scan found nothing that has the flaw."
	} else {
		first.Pair = &VersionPair{Versions: newVersions(now, f.FixedVersion), First: "Installed", Second: "Fixed in"}
	}
	if r := d.Result; r != nil && r.MatchedRow != nil && r.MatchedRow.Fixed != "" {
		row := r.MatchedRow
		if first.Pair != nil {
			first.Pair.Package = "Package " + core.Visible(packageOf(d), 100) + ", from " + cmp.Or(managers[row.Ecosystem], "the package database")
		}
		first.Feed = &FeedSays{Source: whoSaysRow(r, row), Package: core.Visible(row.Package, 100), System: rowSystem(row, system), URL: feedLink(row, r.References), Fixed: Version{Same: core.Visible(row.Fixed, 120)}}
	}
	return []ChainLink{first,
		{Name: "Condition and mitigation", State: "Not needed any more.", Text: "The first link answers the question alone.", Tone: "off", Unread: "Without effect on the verdict."},
		{Name: "Verdict", End: true, Verdict: string(core.FindingResolved), Tone: "ok1", Text: "The chain ends at its first link.", Low: "It opens again by itself if the flaw comes back."}}
}
