package core

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Chain is how the verdict of a finding was reached.
type Chain struct {
	CVSS     float64  `json:"cvss_v3,omitempty"`
	Platform string   `json:"platform,omitempty"`
	Source   string   `json:"source,omitempty"` // the feed of the version row
	Link     string   `json:"link,omitempty"`   // https only
	Reviewer []string `json:"reviewed_by,omitempty"`
	// Automatic is true when a program has made the detection behind all of this and no
	// person has read it. Link is empty then, and the links of quotes are only text.
	Automatic bool `json:"automatic,omitempty"`
	// Denied is what the version data says against such a detection, "" when it says nothing.
	Denied string `json:"denied,omitempty"`
	// Lowering says why the priority is or is not lower than the severity.
	Lowering string      `json:"lowering,omitempty"`
	Links    []ChainLink `json:"links"`
}

// Kinds of a link in a chain.
const (
	LinkVersion    = "version"
	LinkCondition  = "condition"
	LinkMitigation = "mitigation"
)

// Outcomes of a link.
const (
	ChainHolds   = "holds"   // it is a step towards exposure
	ChainNone    = "none"    // there is no such condition or mitigation
	ChainOpen    = "open"    // a mitigation that is not in place
	ChainStops   = "stops"   // it prevents exposure
	ChainUnknown = "unknown" // a value could not be read
)

// ChainLink is one check of a chain.
type ChainLink struct {
	Kind    string `json:"kind"`
	Outcome string `json:"outcome"`
	// Text is the description from the detection. Short is its sentence for
	// this outcome (decision U16), "" when it has none. Reads are the values
	// from the machine, Missing the facts that could not be read.
	Text    string        `json:"text,omitempty"`
	Short   string        `json:"short,omitempty"`
	Reads   []ChainRead   `json:"reads,omitempty"`
	Missing []string      `json:"missing,omitempty"`
	Quotes  []model.Quote `json:"quotes,omitempty"`
	// Worded is true when the author of the detection worded the condition
	// and the vendor did not.
	Worded bool `json:"worded_by_author,omitempty"`
	// Takes is what the flaw takes, as a statement, whether it is so or not.
	Takes string `json:"-"`
}

// ChainRead is a value that was read from the machine.
type ChainRead struct {
	Path  string `json:"path"`
	Value string `json:"value"`
	raw   any    // as the scanner gave it
}

// NoPlainWords stands in a report for words of a detection that no person has read, when they are no
// plain sentence (model.PlainWords).
const NoPlainWords = "Its words have a command, an address or a claim in them, and stand on the page of the check."

// PlainWords is a sentence of such a detection, or NoPlainWords in its place.
func PlainWords(s string) string {
	if s != "" && model.PlainWords(s) == "" {
		return NoPlainWords
	}
	return s
}

// PlainDetection is such a detection with the sentences of its condition that may leave its page.
func PlainDetection(det *model.Detection) *model.Detection {
	if det == nil || det.Exposure == nil {
		return det
	}
	out, x := *det, *det.Exposure
	x.Description, x.Met, x.NotMet, x.Evidence = PlainWords(x.Description), PlainWords(x.Met), PlainWords(x.NotMet), slices.Clone(x.Evidence)
	for i := range x.Evidence {
		x.Evidence[i].Quote = PlainWords(x.Evidence[i].Quote)
	}
	out.Exposure = &x
	return &out
}

// Plain is the chain of such a detection with its plain sentences alone, for a file that leaves the
// console. Any other chain stays as it is.
func (c Chain) Plain() Chain {
	if !c.Automatic {
		return c
	}
	c.Links = slices.Clone(c.Links)
	for i := range c.Links {
		l := &c.Links[i]
		l.Text, l.Short, l.Takes, l.Quotes = PlainWords(l.Text), PlainWords(l.Short), PlainWords(l.Takes), slices.Clone(l.Quotes)
		for k := range l.Quotes {
			if l.Quotes[k].Quote = PlainWords(l.Quotes[k].Quote); l.Quotes[k].Quote == NoPlainWords {
				l.Quotes[k].URL = ""
			}
		}
	}
	return c
}

// UnreadHelp stands in the place of a setting that a detection names which no person has read.
// What it wants to have changed stands on its page alone.
const UnreadHelp = "The check names a setting. It stands on the page of the check"

// AutomaticDetection is what people read about a detection that a program has made.
const AutomaticDetection = "Made automatically, not reviewed"

// ChainOf puts the result of the scanner and the detection side by side: the
// installed version against the fixed one, then the condition, then the
// mitigation. det is nil when the detection left the content.
func ChainOf(f *model.Finding, det *model.Detection, os string) Chain {
	if f.Kind == model.FindingRows || f.Kind == model.FindingPlatform {
		// A detection with the same id can exist and has no row for this
		// package. Its conditions had no part in this answer.
		det = nil
	}
	c := Chain{Platform: os, Lowering: f.Lowering, CVSS: cvss(f.Severity)}
	if row := f.MatchedRow; row != nil {
		c.Source = row.Source.Name
		c.Link, _ = SafeLink(row.Source.URL)
	}
	if c.Link == "" || strings.HasSuffix(c.Link, ".json") || strings.HasSuffix(c.Link, "/json") {
		// The feed is for programs. A page of the vendor is for people.
		for _, r := range f.References {
			if link, ok := SafeLink(r.URL); ok && sameSite(link, c.Link) {
				c.Link = link
				break
			}
		}
	}
	if f.Kind == model.FindingDetection && f.Automatic != nil {
		if c.Automatic, c.Link = true, ""; f.Automatic.Denied != nil {
			c.Denied = f.Automatic.Denied.Says()
		}
	}
	if det != nil {
		for _, name := range det.Provenance.ReviewedBy {
			if name = strings.TrimSpace(name); name != "" {
				c.Reviewer = append(c.Reviewer, name)
			}
		}
	}

	version := ChainLink{Kind: LinkVersion, Outcome: ChainHolds}
	var rest []ChainRead
	for _, e := range f.Evidence {
		read := ChainRead{Path: e.Path, Value: factText(FactInWords(e.Path, e.Value)), raw: e.Value}
		if f.Kind == model.FindingRows && f.Automatic == nil || strings.HasPrefix(e.Path, "os.") || strings.HasPrefix(e.Path, "pkg.") || strings.HasPrefix(e.Path, "product.") {
			version.Reads = append(version.Reads, read)
		} else {
			rest = append(rest, read)
		}
	}
	if f.Verdict == model.VerdictVersionUnknown || f.Verdict == model.VerdictPotential {
		version.Outcome = ChainUnknown
		if f.Verdict == model.VerdictPotential {
			version.Reads = append(version.Reads, rest...)
		} else {
			version.Text = WhyNotCompared(f)
		}
		c.Links = []ChainLink{version}
		return c
	}
	c.Links = append(c.Links, version)

	var exposure *model.Condition
	var mitigations []model.Mitigation
	if det != nil {
		exposure, mitigations = det.Exposure, det.Mitigations
	}
	// The scanner lists the facts of condition and mitigations together. A
	// fact belongs to a mitigation when only its expression names it.
	uses := func(expr, path string) bool { return expr != "" && strings.Contains(expr, factName(path)) }
	ofMitigation := func(path string) bool {
		if exposure != nil && uses(exposure.Expr, path) {
			return false
		}
		for _, m := range mitigations {
			if uses(m.Expr, path) {
				return true
			}
		}
		return false
	}
	condition := ChainLink{Kind: LinkCondition, Outcome: ChainNone}
	switch f.Kind {
	case model.FindingRows:
		condition.Text = "Only the version was compared. Nobody has looked at settings that could prevent the flaw."
		if x := f.Automatic; x != nil { // a detection that no person has read, beside the version data
			condition.Text = strings.TrimSuffix(PlainWords(x.Text), ".") + ". (" + AutomaticDetection + ")"
			if condition.Outcome = ChainUnknown; x.Verdict == model.VerdictExposed {
				condition.Outcome = ChainHolds
			}
		}
	case model.FindingPlatform:
		condition.Text = "The distribution publishes no security fixes for this release for everybody any more."
		if f.ID != model.PlatformEOLID { // a program or a model of a device
			condition.Text = "Its maker publishes no security fixes any more."
		}
	}
	mitigation := ChainLink{Kind: LinkMitigation, Outcome: ChainNone}
	for _, r := range rest {
		if ofMitigation(r.Path) {
			mitigation.Reads = append(mitigation.Reads, r)
		} else {
			condition.Reads = append(condition.Reads, r)
		}
	}
	for _, p := range f.MissingFacts {
		if ofMitigation(p) {
			mitigation.Missing = append(mitigation.Missing, p)
		} else {
			condition.Missing = append(condition.Missing, p)
		}
	}
	if exposure != nil {
		condition.Text, condition.Quotes, condition.Worded = exposure.Description, exposure.Evidence, exposure.Origin == model.OriginModel
		if condition.Takes = model.FirstSentence(exposure.Met); condition.Takes == "" {
			condition.Takes = firstSentence(exposure.Description)
		}
		switch {
		case f.Basis == model.BasisTriedOpen:
			// What was read is not what has decided, and can say the opposite.
			condition.Outcome, condition.Short = ChainHolds, TriedOpen(f)
		case f.Basis == model.BasisPreconditionFalse:
			condition.Outcome, condition.Short = ChainStops, exposure.NotMet
		case f.Basis == model.BasisExposureUnknown:
			condition.Outcome = ChainUnknown
		default:
			condition.Outcome, condition.Short = ChainHolds, exposure.Met
		}
	} else {
		// The detection left the content, or changed. The verdict still says
		// how the condition came out.
		switch f.Basis {
		case model.BasisTriedOpen:
			condition.Outcome, condition.Short = ChainHolds, TriedOpen(f)
		case model.BasisPreconditionFalse:
			condition.Outcome = ChainStops
		case model.BasisExposureUnknown:
			condition.Outcome = ChainUnknown
		case model.BasisConditionMet:
			condition.Outcome = ChainHolds
		}
	}
	if len(mitigations) > 0 {
		m := mitigations[0]
		for _, id := range f.MitigationsApplied {
			for _, x := range mitigations {
				if x.ID == id {
					m = x
				}
			}
		}
		mitigation.Text, mitigation.Quotes, mitigation.Worded = m.Description, m.Evidence, m.Origin == model.OriginModel
		mitigation.Takes = model.FirstSentence(m.NotMet)
		missing, undecided := f.MitigationUndecided(m.ID)
		switch {
		case f.Basis == model.BasisTriedOpen && len(f.MitigationsApplied) > 0:
			mitigation.Outcome, mitigation.Short = ChainOpen, SetAndOpen
		case f.Basis == model.BasisMitigationApplied:
			mitigation.Outcome, mitigation.Short = ChainStops, m.Met
		case undecided:
			// The value of the setting can stand among the reads. It is not enough.
			mitigation.Outcome, mitigation.Missing = ChainUnknown, append(mitigation.Missing, missing...)
		case slices.ContainsFunc(f.MissingFacts, func(p string) bool { return uses(m.Expr, p) }) || !slices.ContainsFunc(rest, func(r ChainRead) bool { return uses(m.Expr, r.Path) }):
			// The condition can rest on the same value.
			mitigation.Outcome = ChainUnknown
		default:
			mitigation.Outcome, mitigation.Short = ChainOpen, m.NotMet
		}
	}
	if len(mitigations) > 0 && f.Automatic != nil {
		mitigation.Text, mitigation.Short, mitigation.Quotes, mitigation.Worded = UnreadHelp, "", nil, false
	}
	if len(mitigations) == 0 && f.Basis == model.BasisMitigationApplied {
		mitigation.Outcome = ChainStops
	}
	c.Links = append(c.Links, condition, mitigation)
	return c
}

// SetAndOpen is what a page says about a setting that should shut a door which was found open.
const SetAndOpen = "It is set, and the door was open all the same."

// TriedOpen says what a real test found when its open door has decided the verdict.
func TriedOpen(f *model.Finding) string {
	if f == nil {
		return ""
	}
	for _, x := range f.Tried {
		if x.Result == model.TryOpen {
			out := "A real test found the door open. " + Visible(x.Text, 300)
			if !x.Reviewed {
				out += " The test was made automatically and not reviewed."
			}
			return out
		}
	}
	return ""
}

// WhyNotCompared says why nobody can tell from its version whether an installed
// package has the fix: no data for the release, a build that is from somewhere
// else, a feed without an answer. The scanner puts the reason first.
func WhyNotCompared(f *model.Finding) string {
	if f == nil || f.Verdict != model.VerdictVersionUnknown || len(f.Notes) == 0 {
		return ""
	}
	return Visible(strings.TrimSuffix(strings.TrimSpace(f.Notes[0]), "."), 500) + "."
}

// factName is how an expression names a fact: the part before the first dot
// and the last part of the path are in it.
func factName(path string) string {
	parts := strings.Split(path, ".")
	return parts[len(parts)-1]
}

func cvss(s model.Severity) float64 {
	if s.CVSSv3 == nil {
		return 0
	}
	return *s.CVSSv3
}

// settingFact are the paths of facts that hold the settings of a program.
var settingFact = regexp.MustCompile(`^(?:kv|ini|directives|httpd|xmlconf|php|jsonconf|yamlconf|sshd|nginx)\.`)

// FactInWords writes the value of a setting that is only known to be there or
// not. The scanner has true and false for that, and "verifyhostkeydns false"
// would say that somebody has switched it off.
func FactInWords(path string, v any) any {
	set, ok := v.(bool)
	switch {
	case !ok || !settingFact.MatchString(path):
		return v
	case set:
		return "set"
	}
	return "not set"
}

func factText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		parts := make([]string, len(x))
		for i, p := range x {
			parts[i] = factText(p)
		}
		return strings.Join(parts, ", ")
	case []string:
		return strings.Join(x, ", ")
	}
	return fmt.Sprint(v)
}

// sameSite reports whether two links have the same host. An empty second one
// fits every host.
func sameSite(a, b string) bool {
	if b == "" {
		return true
	}
	return hostOf(a) == hostOf(b)
}

func hostOf(link string) string {
	rest := strings.TrimPrefix(link, "https://")
	host, _, _ := strings.Cut(rest, "/")
	return strings.TrimPrefix(host, "www.")
}
