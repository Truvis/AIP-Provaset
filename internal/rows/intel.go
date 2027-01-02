package rows

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"provaset/internal/model"
)

const (
	maxLinks  = 20_000
	maxProofs = 10
)

// intelDoc is a file with links to threat reports (SPEC section 7.3).
type intelDoc struct {
	header
	Publisher string      `json:"publisher"`
	Reports   int         `json:"reports"`
	Links     []intelLink `json:"links"`
}

type intelLink struct {
	ID           *string   `json:"id"`
	Report       string    `json:"report"`
	Title        string    `json:"title"`
	URL          string    `json:"url"`
	Activity     string    `json:"activity"`
	LastReported *string   `json:"last_reported"`
	AsOf         string    `json:"as_of"`
	Proofs       []string  `json:"proofs"`
	MadeBy       string    `json:"made_by"`
	ConfirmedBy  *string   `json:"confirmed_by"`
	ConfirmedOn  *string   `json:"confirmed_on"`
	ReadAt       time.Time `json:"read_at"`
}

// parseIntel reads the links to threat reports. The file is small and a person
// has read it, so one bad link makes the whole file a bad one: the last good
// copy stays in use, and a report says so.
func (f *File) parseIntel(raw []byte) error {
	if len(raw) > model.MaxIntelBytes {
		return fmt.Errorf("the file has %d bytes, the cap is %d", len(raw), model.MaxIntelBytes)
	}
	if f.Entry.Feed == string(model.FeedNotes) {
		return f.parseNotes(raw)
	}
	var doc intelDoc
	if err := json.Unmarshal(raw, &doc, strict); err != nil {
		return err
	}
	if err := f.checkHeader(doc.header); err != nil {
		return err
	}
	switch {
	case string(doc.Ecosystem)+string(doc.PackageKind) != "" || doc.Subscription != nil:
		return errors.New("links have no ecosystem, package_kind or subscription")
	case !validSite(f.Entry.URL):
		return errors.New("url is not the https address of a site")
	case !oneLine(doc.Publisher) || utf8.RuneCountInString(doc.Publisher) > 100:
		return errors.New("publisher is not a short text on one line")
	case len(doc.Links) != f.Entry.Records:
		return fmt.Errorf("the file has %d links, the index says %d", len(doc.Links), f.Entry.Records)
	case len(doc.Links) > maxLinks:
		return fmt.Errorf("the file has more than %d links", maxLinks)
	case doc.Reports < 1:
		return errors.New("reports is not the number of reports that were read")
	}
	f.publisher = doc.Publisher
	f.threats = make(map[ID][]model.ThreatReport, len(doc.Links))
	last := ""
	for i, l := range doc.Links {
		id, t, err := l.check(f.Entry.URL)
		if err != nil {
			return fmt.Errorf("link %d: %w", i, err)
		}
		// A zero byte is in no id, so CVE-2026-1000 with any report stands
		// before CVE-2026-10000.
		key := *l.ID + "\x00" + l.Report
		if key <= last {
			return fmt.Errorf("link %d: links are in ascending order of id and report, and none stands twice", i)
		}
		last = key
		t.Publisher = doc.Publisher
		f.threats[id] = append(f.threats[id], t)
	}
	return nil
}

func (l intelLink) check(site string) (ID, model.ThreatReport, error) {
	var none model.ThreatReport
	if l.ID == nil {
		return 0, none, errors.New("it has no id")
	}
	id, ok := ParseCVE(*l.ID)
	t := model.ThreatReport{
		Report: l.Report, Title: l.Title, URL: l.URL, Activity: l.Activity, AsOf: l.AsOf,
		Proofs: l.Proofs, LinkedBy: l.MadeBy, ReadAt: l.ReadAt,
	}
	if l.LastReported != nil {
		t.LastReported = *l.LastReported
	}
	person := l.MadeBy == model.LinkedByPerson
	switch {
	case !ok:
		return 0, none, fmt.Errorf("%q is not a CVE id", clip(*l.ID, 40))
	case !validReport(l.Report):
		return 0, none, errors.New("report is not the id of a report")
	case !oneLine(l.Title) || utf8.RuneCountInString(l.Title) > 300:
		return 0, none, errors.New("title is not one line of 1 to 300 characters")
	case !validPage(l.URL, site):
		return 0, none, fmt.Errorf("the address of the report is not an https address on %s", clip(site, 100))
	case !person && l.MadeBy != model.LinkedByRule:
		return 0, none, errors.New("made_by is not rule or person")
	case l.Activity != model.ActivityExploited && !(person && l.Activity == model.ActivityObserved):
		return 0, none, errors.New("the activity is no proof of an exploitation")
	case !validDate(l.AsOf):
		return 0, none, errors.New("as_of is not a day")
	case l.LastReported != nil && !validMonthOrDate(t.LastReported):
		return 0, none, errors.New("last_reported is not a day or a month")
	case t.LastReported > l.AsOf: // a month sorts before its days
		return 0, none, errors.New("last_reported is later than as_of")
	case l.ReadAt.IsZero():
		return 0, none, errors.New("it has no read_at")
	case len(l.Proofs) < 1 || len(l.Proofs) > maxProofs:
		return 0, none, fmt.Errorf("it has not 1 to %d proofs", maxProofs)
	case slices.ContainsFunc(l.Proofs, func(p string) bool { return !validProof(p) }):
		return 0, none, errors.New("a proof is not an http or https address")
	case person != (l.ConfirmedBy != nil) || person != (l.ConfirmedOn != nil):
		return 0, none, errors.New("confirmed_by and confirmed_on belong to a link that a person made")
	}
	if person {
		if !oneLine(*l.ConfirmedBy) || utf8.RuneCountInString(*l.ConfirmedBy) > 100 || !validDate(*l.ConfirmedOn) {
			return 0, none, errors.New("confirmed_by is not a name or confirmed_on is not a day")
		}
		t.ConfirmedBy, t.ConfirmedOn = *l.ConfirmedBy, *l.ConfirmedOn
	}
	return id, t, nil
}

// validSite reports whether s is the address of a site: https, a host name in
// lower case and nothing behind the first slash.
func validSite(s string) bool {
	host, ok := strings.CutPrefix(s, "https://")
	host, slash := strings.CutSuffix(host, "/")
	return ok && slash && strings.Contains(host, ".") && !strings.ContainsFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-')
	})
}

// validPage reports whether an address leads to a page of a site. The path
// has letters, digits and a few marks only, so nothing in it can lead
// elsewhere or change its meaning in a page.
func validPage(s, site string) bool {
	path, ok := strings.CutPrefix(s, site)
	if !ok || path == "" || len(s) > maxURLBytes || strings.Contains(path, "..") || strings.Contains(path, "//") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if c := path[i]; !alnum(c) && !strings.ContainsRune("/._-", rune(c)) {
			return false
		}
	}
	return true
}

// validProof reports whether an address can be shown as proof. It may be on
// any site, also over http: the report decides what it cites, and nothing in
// Provaset opens it.
func validProof(s string) bool {
	if !validURL(s) || strings.ContainsAny(s, "\"<>\\^`{|}") || bytes.ContainsFunc([]byte(s), func(r rune) bool { return r >= utf8.RuneSelf }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.User == nil && strings.Contains(u.Hostname(), ".")
}

func validReport(s string) bool {
	return len(s) <= 64 && validPackage(s) && !strings.Contains(s, "+")
}

func validMonthOrDate(s string) bool {
	if validDate(s) {
		return true
	}
	_, err := time.Parse("2006-01", s)
	return err == nil && len(s) == len("2006-01")
}

// ThreatReports returns the reports that prove the exploitation of a CVE, nil for
// any other identifier and for a CVE without a report.
func (d *Data) ThreatReports(id string) []model.ThreatReport {
	if d == nil {
		return nil
	}
	c, ok := ParseCVE(id)
	if !ok {
		return nil
	}
	return slices.Clone(d.threats[c])
}

// WithoutThreatReports returns the same data without links to threat reports,
// for an organisation that does not want them.
func (d *Data) WithoutThreatReports() *Data {
	if d == nil {
		return nil
	}
	out := *d
	out.threats, out.threatsOff = nil, true
	return &out
}
