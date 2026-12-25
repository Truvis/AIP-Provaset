package core

import (
	"context"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Links of the organisation to reports, tickets and playbooks of its own
// (CONSOLE_NEXT.md N12, docs/research/intel.md 4). The console never opens an
// address: only the browser of the person who clicks does. A link changes no
// verdict, no priority and none of the answers about attacks.

// LinkTarget says what a link belongs to.
type LinkTarget string

const (
	LinkCVE       LinkTarget = "cve"
	LinkProduct   LinkTarget = "product"
	LinkTechnique LinkTarget = "technique" // ATT&CK
	LinkTag       LinkTarget = "tag"       // machines
)

// LinkTargets returns every kind of target. The first two are shown open. The
// others are counted, because one technique alone would put a report on
// hundreds of findings.
func LinkTargets() []LinkTarget { return []LinkTarget{LinkCVE, LinkProduct, LinkTechnique, LinkTag} }

// LinkKind says what is behind a link.
type LinkKind string

const (
	LinkReport   LinkKind = "report"
	LinkTicket   LinkKind = "ticket"
	LinkHunt     LinkKind = "hunt"
	LinkPlaybook LinkKind = "playbook"
	LinkAdvisory LinkKind = "advisory"
)

// LinkKinds returns every kind.
func LinkKinds() []LinkKind {
	return []LinkKind{LinkReport, LinkTicket, LinkHunt, LinkPlaybook, LinkAdvisory}
}

// Handling is a label that says who may read a report: one of the Traffic
// Light Protocol 2.0, or a word of the organisation such as "Internal".
type Handling string

const (
	TLPClear       Handling = "TLP:CLEAR"
	TLPGreen       Handling = "TLP:GREEN"
	TLPAmber       Handling = "TLP:AMBER"
	TLPAmberStrict Handling = "TLP:AMBER+STRICT"
	tlpRed         Handling = "TLP:RED"
)

// Handlings returns the labels that a form offers, the most open one first.
func Handlings() []Handling { return []Handling{TLPClear, TLPGreen, TLPAmber, TLPAmberStrict} }

// Limits of a link.
const (
	MaxLinkTitle    = 160
	MaxLinkSummary  = 500
	MaxHandling     = 40
	MaxExternalID   = 200
	MaxLinksAtOnce  = 1000
	MaxOwnReports   = 50_000
	maxLinkTarget   = 100
	maxLinkFile     = 5 << 20
	usualFromOfLink = "Your team"
)

// CheckHandling reads a label. "tlp:amber" is written as the protocol has it.
func CheckHandling(h Handling) (Handling, error) {
	h = Handling(strings.TrimSpace(string(h)))
	upper := Handling(strings.ToUpper(strings.ReplaceAll(string(h), " ", "")))
	switch {
	case h == "":
		return "", nil
	case upper == tlpRed:
		return "", Invalidf("handling", "TLP:RED is meant for named people only. A console with several users cannot keep that, so such a report cannot be linked here.")
	case upper == "TLP:WHITE": // the name before version 2.0
		return TLPClear, nil
	case slices.Contains(Handlings(), upper):
		return upper, nil
	case strings.HasPrefix(string(upper), "TLP"):
		return "", Invalidf("handling", "The labels of the protocol are %s. Any other word can be used too, without TLP in front.", join(Handlings()))
	case utf8.RuneCountInString(string(h)) > MaxHandling || Visible(string(h), 0) != string(h):
		return "", Invalidf("handling", "A label is one line of at most %d visible characters.", MaxHandling)
	}
	return h, nil
}

// MayLeave reports whether something with this label may stand in a report
// whose highest label is given. A link without a label and one with a word of
// the organisation stay inside: nobody has said that they may go out.
func (h Handling) MayLeave(highest Handling) bool {
	own, limit := slices.Index(Handlings(), h), slices.Index(Handlings(), highest)
	return own >= 0 && own <= limit
}

// OwnReport is one link.
type OwnReport struct {
	ID         string     `json:"id"`
	TargetKind LinkTarget `json:"target_kind"`
	// Target is a CVE, a source package or product, a technique or a tag.
	Target string   `json:"target"`
	Kind   LinkKind `json:"kind"`
	Title  string   `json:"title"`
	// URL begins with https. A page puts rel="noreferrer" on it.
	URL string `json:"url"`
	// Day is the date of the report, Owner a team or a person.
	Day      time.Time `json:"day,omitzero"`
	Owner    string    `json:"owner,omitempty"`
	Handling Handling  `json:"handling,omitempty"`
	Summary  string    `json:"summary,omitempty"`
	// ReviewBy is the day after which the link counts as old.
	ReviewBy time.Time `json:"review_by,omitzero"`
	Old      bool      `json:"old"`
	// ExternalID is the name of the link in another system, for updates.
	ExternalID string    `json:"external_id,omitempty"`
	CreatedBy  Actor     `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	ChangedBy  Actor     `json:"changed_by,omitzero"`
	ChangedAt  time.Time `json:"changed_at,omitzero"`
}

// OwnReportInput is the form of a link. With an ID it changes that one, and with
// an ExternalID that is known for the same target too.
type OwnReportInput struct {
	ID         string     `json:"id,omitempty"`
	TargetKind LinkTarget `json:"target_kind"`
	Target     string     `json:"target"`
	Kind       LinkKind   `json:"kind"`
	Title      string     `json:"title"`
	URL        string     `json:"url"`
	Day        time.Time  `json:"day,omitzero"`
	Owner      string     `json:"owner,omitempty"`
	// Handling is nil for the usual label that an admin has set.
	Handling   *Handling `json:"handling,omitempty"`
	Summary    string    `json:"summary,omitempty"`
	ReviewBy   time.Time `json:"review_by,omitzero"`
	ExternalID string    `json:"external_id,omitempty"`
}

var (
	techniqueForm = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	oneWordTarget = regexp.MustCompile(`^(cve|product|technique|tag):`)
)

// ParseLinkTarget reads "CVE-2023-46604", "product:activemq",
// "technique:T1190" or "tag:payments".
func ParseLinkTarget(s string) (LinkTarget, string) {
	s = strings.TrimSpace(s)
	if m := oneWordTarget.FindString(strings.ToLower(s)); m != "" {
		return LinkTarget(strings.TrimSuffix(m, ":")), strings.TrimSpace(s[len(m):])
	}
	return LinkCVE, s
}

// Check trims the input and reports every problem. usual is the label that
// counts when none is given.
func (in *OwnReportInput) Check(usual Handling, now time.Time) error {
	var p Problems
	in.Target = strings.TrimSpace(in.Target)
	switch in.TargetKind {
	case LinkCVE:
		if in.Target = strings.ToUpper(in.Target); !flawName.MatchString(in.Target) {
			p.Addf("target", "Name a flaw such as CVE-2023-46604.")
		}
	case LinkTechnique:
		if in.Target = strings.ToUpper(in.Target); !techniqueForm.MatchString(in.Target) {
			p.Addf("target", "Name a technique such as T1190 or T1059.004.")
		}
	case LinkTag:
		tags, err := cleanTags([]string{in.Target})
		if err != nil || len(tags) == 0 {
			p.Addf("target", "Name a tag with at most %d visible characters and no comma or semicolon.", MaxTagLength)
		}
	case LinkProduct:
		if in.Target == "" || utf8.RuneCountInString(in.Target) > maxLinkTarget || Visible(in.Target, 0) != in.Target {
			p.Addf("target", "Name a package or a product with at most %d visible characters.", maxLinkTarget)
		}
	default:
		p.Addf("target_kind", "A link belongs to a %s.", join(LinkTargets()))
	}
	if in.Kind == "" {
		in.Kind = LinkReport
	}
	if !slices.Contains(LinkKinds(), in.Kind) {
		p.Addf("kind", "The kind is %s.", join(LinkKinds()))
	}
	if in.Title = strings.TrimSpace(in.Title); in.Title == "" || utf8.RuneCountInString(in.Title) > MaxLinkTitle || Visible(in.Title, 0) != in.Title {
		p.Addf("title", "The title is one line of 1 to %d visible characters.", MaxLinkTitle)
	}
	if link, ok := SafeLink(strings.TrimSpace(in.URL)); !ok {
		p.Addf("url", "The address starts with https:// and has no user name in it.")
	} else {
		in.URL = link
	}
	p.Add(checkOwner(&in.Owner))
	if in.Handling == nil {
		in.Handling = &usual
	}
	if h, err := CheckHandling(*in.Handling); err != nil {
		p.Add(err)
	} else {
		in.Handling = &h
	}
	if in.Summary = strings.TrimSpace(in.Summary); utf8.RuneCountInString(in.Summary) > MaxLinkSummary || !utf8.ValidString(in.Summary) || strings.ContainsRune(in.Summary, 0) {
		p.Addf("summary", "A summary has at most %d characters.", MaxLinkSummary)
	}
	if in.ExternalID = strings.TrimSpace(in.ExternalID); len(in.ExternalID) > MaxExternalID || Visible(in.ExternalID, 0) != in.ExternalID {
		p.Addf("external_id", "The name in the other system is one line of at most %d visible characters.", MaxExternalID)
	}
	if in.Day.After(now.AddDate(0, 0, 1)) {
		p.Addf("day", "The date of a report does not lie ahead.")
	}
	if !in.ReviewBy.IsZero() && (in.ReviewBy.Year() < 2000 || in.ReviewBy.Year() > 2200) || !in.Day.IsZero() && in.Day.Year() < 1970 {
		p.Addf("review_by", "Write a day such as 2027-03-31.")
	}
	return p.Err()
}

// OwnReportFilter selects links. A zero field selects everything.
type OwnReportFilter struct {
	TargetKind LinkTarget
	Target     string
	Kind       LinkKind
	// Query matches a part of the title, the target or the owner.
	Query string
	// Old selects those whose day for a review has passed, or the others.
	Old *bool
}

// LinkedTo asks for the links that belong to something: a flaw with the
// product that has it and the tags of the machines it is on.
type LinkedTo struct {
	CVEs     []string
	Products []string
	Tags     []string
}

// Linked is a link with the reason why it is here: "for this CVE", "for
// activemq", "for the tag payments".
type Linked struct {
	OwnReport
	Why LinkTarget `json:"why"`
}

// LinkedReports are the links that belong to something. Open are those for the
// flaw or the product, Folded those for a tag, which a page counts and shows
// when somebody asks.
type LinkedReports struct {
	Open   []Linked `json:"open"`
	Folded []Linked `json:"folded"`
	// From is the name of the team that adds them, for the first column.
	From string `json:"from"`
}

// UpTo leaves what may stand in a report with a highest label. left is how many
// are left out. A report says their number and never their names.
func (l LinkedReports) UpTo(highest Handling) (kept []Linked, left int) {
	for _, x := range slices.Concat(l.Open, l.Folded) {
		if x.Handling.MayLeave(highest) {
			kept = append(kept, x)
		} else {
			left++
		}
	}
	return kept, left
}

// HighestHandling is the label that decides the header of a report: the most
// strict one of its links, "" without any.
func HighestHandling(list []Linked) Handling {
	at := -1
	for _, x := range list {
		at = max(at, slices.Index(Handlings(), x.Handling))
	}
	if at < 0 {
		return ""
	}
	return Handlings()[at]
}

// OwnReportSettings are set by an admin.
type OwnReportSettings struct {
	// From is the name of the team that adds the links, Handling the label of a
	// link that names none.
	From     string   `json:"from"`
	Handling Handling `json:"handling,omitempty"`
}

// OwnReportLine is one line of a CSV file.
type OwnReportLine struct {
	Line     int            `json:"line"`
	Input    OwnReportInput `json:"input"`
	Problems []FieldError   `json:"problems,omitempty"`
	// Updates is true when the line changes a link that is there.
	Updates bool `json:"updates"`
}

// OwnReportImport is what an import would do.
type OwnReportImport struct {
	Lines []OwnReportLine `json:"lines"`
	// Good is how many lines have no problem, Bad how many have one.
	Good    int      `json:"good"`
	Bad     int      `json:"bad"`
	Ignored []string `json:"ignored,omitempty"` // columns that nobody knows
}

// OwnReportColumns are the columns of the CSV file in their usual order.
func OwnReportColumns() []string {
	return []string{"target", "kind", "title", "url", "date", "owner", "handling", "summary", "review_by", "external_id"}
}

// OwnReports keeps the links. Reading needs viewer, changing operator, and the
// settings admin. internal/console/core implements it.
//
//console:service
type OwnReports interface {
	List(ctx context.Context, p Principal, f OwnReportFilter, page Page) (List[OwnReport], error)
	Get(ctx context.Context, p Principal, id string) (OwnReport, error)
	// For finds the links that belong to something.
	For(ctx context.Context, p Principal, to LinkedTo) (LinkedReports, error)
	// Save makes and changes links in one step, at most MaxLinksAtOnce. Either
	// all of them are stored or none.
	Save(ctx context.Context, p Principal, in []OwnReportInput) ([]OwnReport, error)
	Delete(ctx context.Context, p Principal, ids []string) (int, error)
	// PreviewImport reads a CSV file and stores nothing, Import stores it. A
	// file with a bad line is refused unless goodOnly leaves these out.
	PreviewImport(ctx context.Context, p Principal, csv io.Reader) (OwnReportImport, error)
	Import(ctx context.Context, p Principal, csv io.Reader, goodOnly bool) (int, error)
	Settings(ctx context.Context, p Principal) (OwnReportSettings, error)
	SaveSettings(ctx context.Context, p Principal, in OwnReportSettings) (OwnReportSettings, error)
}

// OwnReportReader reads links.
type OwnReportReader interface {
	OwnReport(ctx context.Context, id string) (OwnReport, error)
	// OwnReports lists the newest first.
	OwnReports(ctx context.Context, f OwnReportFilter, page Page) (List[OwnReport], error)
	CountOwnReports(ctx context.Context) (int, error)
	OwnReportsFor(ctx context.Context, to LinkedTo) ([]OwnReport, error)
	// OwnReportByExternalID is not found for a name that nobody has used for
	// the target.
	OwnReportByExternalID(ctx context.Context, externalID string, kind LinkTarget, target string) (OwnReport, error)
}

// OwnReportWriter changes links.
type OwnReportWriter interface {
	// SaveOwnReport inserts or replaces by id.
	SaveOwnReport(ctx context.Context, r OwnReport) error
	DeleteOwnReports(ctx context.Context, ids []string) (int, error)
}
