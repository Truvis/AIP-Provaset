package web

import (
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Real tests on a page (docs/REAL_TESTS.md): what the scan asked, what the machine answered,
// when, and who has read the test.

// TriedRow is one test on one machine.
type TriedRow struct {
	Class, Icon, Said string // Open, or Shut for us. "" when the answer says it
	Asked, Answer     string
	About             string
	// For has the CVEs that it answers for, where a page is about several of them.
	For []triedFor
	// Repeat shows the same again.
	Repeat *Command
}

// triedFor is a CVE that a test answers for, or the number of those that are left.
type triedFor struct{ Text, Href string }

// fullStop is a text as a sentence.
func fullStop(s string, most int) string {
	if s = strings.TrimRight(core.Visible(sentence(strings.TrimSpace(s)), most), ". "); s == "" {
		return ""
	}
	return s + "."
}

// maxTriedFlaws is how many CVEs of one test stand there by their names.
const maxTriedFlaws = 4

// triedRows are the tests in the order of core.SortTried. one is the CVE that the page is about
// anyway, "" for none.
func triedRows(now time.Time, list []model.Tried, one string) (out []TriedRow) {
	for _, t := range list {
		x := TriedRow{Class: "q", Icon: "c-q", Asked: core.Visible(t.Title, 200), Answer: "Not checked: " + lowerFirst(fullStop(t.Reason, 300))}
		switch t.Result {
		case model.TryOpen:
			x.Class, x.Icon, x.Said, x.Answer = "y", "c-y", "Open", fullStop(t.Text, 400)
		case model.TryShut:
			x.Class, x.Icon, x.Said, x.Answer = "u", "c-u", "Shut for us", fullStop(t.Text, 400)
		}
		if t.Doubt != "" && t.Result != model.TryNotChecked { // another program may have answered
			x.Class, x.Icon = "q", "c-q"
			x.Answer += " " + fullStop(t.Doubt, 300)
		}
		x.About = triedAbout(now, t)
		for i, id := range t.Flaws {
			if len(t.Flaws) == 1 && id == one {
				break
			}
			if i == maxTriedFlaws {
				x.For = append(x.For, triedFor{Text: count(len(t.Flaws)-i, "more CVE", "more CVEs")})
				break
			}
			link := triedFor{Text: core.Visible(id, 60)}
			if core.IsCVE(id) {
				link.Href = flawHref(id)
			}
			x.For = append(x.For, link)
		}
		if t.Repeat != "" {
			c := newCommand(core.Visible(t.Repeat, 400))
			x.Repeat = &c
		}
		out = append(out, x)
	}
	return out
}

// triedAbout says when, and who has read the test.
func triedAbout(now time.Time, t model.Tried) string {
	who := core.AutomaticDetection
	if t.Reviewed {
		who = "A person has read this test"
	}
	if t.Result == model.TryNotChecked || t.At.IsZero() {
		return who + "."
	}
	if t.Kept != "" { // from an earlier scan, and nobody reads it as news
		return sentence(atTime(now, t.At)) + ". It could not be asked again: " + lowerFirst(fullStop(t.Kept, 200)) + " " + who + "."
	}
	return sentence(atTime(now, t.At)) + ". " + who + "."
}

// triedAgainst says why an answer is open although a test got in.
func triedAgainst(a core.AppliesHere) string {
	if why := a.Why; why == model.WhyTestAgainst || why == model.WhyCheckAgainst {
		return why + "."
	}
	return ""
}
