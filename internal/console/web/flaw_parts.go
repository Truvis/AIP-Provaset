package web

import (
	"cmp"
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the page of a finding and that of a CVE say about the flaw itself: the
// attacks, and what the organisation has written about it. The attacks are what
// the content in use knows today: the list of CISA, and links to reports with
// proof. The four answers and all sources come with the records about attacks.

// flawAttacks is the section about attacks. The partial "flaw-attacks" draws it.
type flawAttacks struct {
	// Answer is one of the four: used, code, none or unknown.
	Answer     string
	Lead, Text string
	Line       []timeStep
	Says       []attackSource
	Read       string // what was read for this answer
}

// timeStep is a day on the time line. Tone is x for attacks, a for what happened
// here, d for what is done.
type timeStep struct {
	At              time.Time
	Tone, Day       string
	Head, Text, Url string
}

type attackSource struct{ Name, Kind, Text, Href, Link, Day string }

const cisaEntry = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve="

// dayOfText reads a day such as 2026-11-02. A text that is none is zero.
func dayOfText(s string) time.Time {
	d, _ := time.Parse(time.DateOnly, s)
	return d
}

// newFlawAttacks says what is known. listed is true when the list of CISA has
// the flaw, entry what it says there.
func newFlawAttacks(id string, listed bool, entry *model.Exploited, reports []model.ThreatReport, here ...timeStep) flawAttacks {
	x := flawAttacks{Answer: "unknown", Lead: "Not known.", Text: "The list of CISA does not name this flaw, and no report with proof is linked. Nobody has looked at other sources for it yet.", Line: here,
		Read: "The list of CISA and the linked threat reports, as the detection content has them"}
	if listed {
		x.Answer, x.Lead, x.Text = "used", "Used in attacks.", "CISA has it on the list of flaws that attackers use."
		source := attackSource{Name: "CISA", Kind: "public list, no proof shown", Text: "Known exploited.", Href: cisaEntry + url.QueryEscape(id), Link: "Entry"}
		if entry != nil {
			if d := dayOfText(entry.Added); !d.IsZero() {
				x.Lead = "Used in attacks. On the CISA list since " + d.Format("January 2006") + "."
				x.Text = ""
				source.Day = longDay(d)
				x.Line = append(x.Line, timeStep{At: d, Tone: "x", Head: "On the CISA list", Text: map[bool]string{true: "Used for ransomware", false: "No ransomware known"}[entry.Ransomware]})
			}
			ransom := "CISA knows of no use for ransomware."
			if entry.Ransomware {
				ransom = "CISA knows of its use for ransomware."
			}
			x.Text = strings.TrimSpace(x.Text + " " + ransom)
			source.Text += " Ransomware use: " + map[bool]string{true: "known", false: "not known to CISA"}[entry.Ransomware] + "."
			if d := dayOfText(entry.Due); !d.IsZero() {
				source.Text += " Date for US agencies: " + longDay(d) + "."
			}
		}
		x.Says = append(x.Says, source)
	}
	for _, r := range reports {
		if x.Answer != "used" {
			x.Answer, x.Lead, x.Text = "used", "Used in attacks.", "A report with proof says so."
		}
		x.Says = append(x.Says, attackSource{Name: core.Visible(r.Publisher, 80), Kind: "report with proof", Text: core.Visible(r.Statement(), 300), Href: r.URL, Link: core.Visible(cmp.Or(r.Report, "Report"), 60), Day: longDay(dayOfText(r.AsOf))})
	}
	slices.SortStableFunc(x.Line, func(a, b timeStep) int { return a.At.Compare(b.At) })
	for i := range x.Line {
		x.Line[i].Day = x.Line[i].At.UTC().Format("2 Jan 2006")
	}
	return x
}

// flawReports are the links of the organisation, and the ticket of a finding.
type flawReports struct {
	Rows []flawLink
	// Folded are links for a tag of the machine. They show when somebody asks.
	Folded []flawLink
	Add    string // the page that adds one
	None   string
}

type flawLink struct {
	Icon, Tone, Title, Sub, Href string
	Handling                     core.Handling
}

// linkIcons are the icons of the kinds of links.
var linkIcons = map[core.LinkKind]string{core.LinkReport: "book", core.LinkTicket: "ticket", core.LinkHunt: "aim", core.LinkPlaybook: "file", core.LinkAdvisory: "alert"}

func (s *Server) flawReports(ctx context.Context, r *Request, to core.LinkedTo, ticket string) (flawReports, error) {
	x := flawReports{None: "Nobody has linked a report yet."}
	list, err := s.opts.Services.OwnReports.For(ctx, r.Principal, to)
	if err != nil {
		return x, err
	}
	row := func(l core.Linked) flawLink {
		out := flawLink{Icon: cmp.Or(linkIcons[l.Kind], "link"), Tone: "a", Title: core.Visible(l.Title, core.MaxLinkTitle), Href: l.URL, Handling: l.Handling}
		say := []string{cmp.Or(core.Visible(l.Owner, 80), core.Visible(list.From, 80))}
		if !l.Day.IsZero() {
			say = append(say, longDay(l.Day))
		}
		say = append(say, map[core.LinkTarget]string{core.LinkCVE: "for this flaw", core.LinkProduct: "for the product " + core.Visible(l.Target, 60), core.LinkTechnique: "for the technique " + core.Visible(l.Target, 60), core.LinkTag: "for the tag " + core.Visible(l.Target, 60)}[l.Why])
		out.Sub = strings.Join(say, ", ")
		if l.Old {
			out.Sub += ". Old: nobody has read it again since " + longDay(l.ReviewBy)
		}
		return out
	}
	for _, l := range list.Open {
		x.Rows = append(x.Rows, row(l))
	}
	for _, l := range list.Folded {
		x.Folded = append(x.Folded, row(l))
	}
	if t := ticketOf(ticket); !t.None {
		x.Rows = append(x.Rows, flawLink{Icon: "ticket", Title: t.Text, Href: t.Href, Sub: "The ticket of this finding. A link, its state is not read"})
	}
	if s.mayOpen(r.Principal, "/own-reports/new") && len(to.CVEs) > 0 {
		x.Add = address("/own-reports/new", url.Values{"cve": {to.CVEs[0]}})
	}
	return x, nil
}
