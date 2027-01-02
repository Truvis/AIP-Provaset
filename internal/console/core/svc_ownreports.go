package core

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Actions of links in the audit log.
const (
	ActionOwnReportSave     Action = "own_report.save"
	ActionOwnReportDelete   Action = "own_report.delete"
	ActionOwnReportImport   Action = "own_report.import"
	ActionOwnReportSettings Action = "own_report.settings"
)

const settingOwnReports = "own_reports.settings"

// OwnReportService implements OwnReports.
type OwnReportService struct {
	UnimplementedOwnReports
	store Store
	now   func() time.Time
}

// NewOwnReportService makes the service. now may be nil.
func NewOwnReportService(store Store, now func() time.Time) *OwnReportService {
	return &OwnReportService{store: store, now: clock(now)}
}

func ownReportSettings(ctx context.Context, r Reader) (OwnReportSettings, error) {
	out := OwnReportSettings{From: usualFromOfLink}
	stored, err := r.Setting(ctx, settingOwnReports)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(stored.Value, &out)
}

// aged says whether the day for a review has passed.
func (r OwnReport) aged(now time.Time) OwnReport {
	r.Old = !r.ReviewBy.IsZero() && EndOfDay(r.ReviewBy).Before(now)
	return r
}

func (s *OwnReportService) List(ctx context.Context, p Principal, f OwnReportFilter, page Page) (List[OwnReport], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[OwnReport]{}, err
	}
	if f.TargetKind != "" && !slices.Contains(LinkTargets(), f.TargetKind) || f.Kind != "" && !slices.Contains(LinkKinds(), f.Kind) {
		return List[OwnReport]{}, Invalidf("kind", "There is no such kind of link.")
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[OwnReport], error) {
		list, err := r.OwnReports(ctx, f, page)
		for i := range list.Items {
			list.Items[i] = list.Items[i].aged(now)
		}
		return list, err
	})
}

func (s *OwnReportService) Get(ctx context.Context, p Principal, id string) (OwnReport, error) {
	if err := p.Require(RoleViewer); err != nil {
		return OwnReport{}, err
	}
	if err := checkID(id, "link"); err != nil {
		return OwnReport{}, err
	}
	x, err := query(ctx, s.store, func(ctx context.Context, r Reader) (OwnReport, error) { return r.OwnReport(ctx, id) })
	return x.aged(s.now()), err
}

func (s *OwnReportService) For(ctx context.Context, p Principal, to LinkedTo) (LinkedReports, error) {
	if err := p.Require(RoleViewer); err != nil {
		return LinkedReports{}, err
	}
	if len(to.CVEs) > MaxPageSize || len(to.Products) > MaxPageSize || len(to.Tags) > MaxPageSize {
		return LinkedReports{}, Invalidf("cve", "At most %d can be asked about in one call.", MaxPageSize)
	}
	now := s.now()
	return query(ctx, s.store, func(ctx context.Context, r Reader) (LinkedReports, error) { return linkedTo(ctx, r, to, now) })
}

func linkedTo(ctx context.Context, r Reader, to LinkedTo, now time.Time) (LinkedReports, error) {
	out := LinkedReports{Open: []Linked{}, Folded: []Linked{}}
	settings, err := ownReportSettings(ctx, r)
	if err != nil {
		return out, err
	}
	out.From = settings.From
	list, err := r.OwnReportsFor(ctx, to)
	for _, x := range list {
		l := Linked{x.aged(now), x.TargetKind}
		if x.TargetKind == LinkCVE || x.TargetKind == LinkProduct {
			out.Open = append(out.Open, l)
		} else {
			out.Folded = append(out.Folded, l)
		}
	}
	return out, err
}

func (s *OwnReportService) Save(ctx context.Context, p Principal, in []OwnReportInput) ([]OwnReport, error) {
	if err := p.Require(RoleOperator); err != nil {
		return nil, err
	}
	if len(in) == 0 || len(in) > MaxLinksAtOnce {
		return nil, Invalidf("links", "Send 1 to %d links.", MaxLinksAtOnce)
	}
	now := s.now()
	var out []OwnReport
	return out, s.store.Update(ctx, func(tx Tx) error {
		settings, err := ownReportSettings(ctx, tx)
		if err != nil {
			return err
		}
		out = []OwnReport{}
		for i := range in {
			x := in[i]
			if err := x.Check(settings.Handling, now); err != nil {
				if e := AsError(err); len(in) > 1 && e.Code == CodeInvalid {
					return Invalidf(fmt.Sprintf("links.%d.%s", i, e.Field), "%s", e.Message)
				}
				return err
			}
			saved, err := saveOwnReport(ctx, tx, p, x, now)
			if err != nil {
				return err
			}
			out = append(out, saved)
		}
		if err := roomForLinks(ctx, tx); err != nil {
			return err
		}
		e := p.Entry(now, ActionOwnReportSave, Object{Kind: "own_report", ID: out[0].ID, Name: out[0].Title})
		e.Details = map[string]string{"target": string(out[0].TargetKind) + ":" + out[0].Target, "url": out[0].URL, "handling": string(out[0].Handling)}
		if len(out) > 1 {
			e.Object, e.Details = Object{Kind: "own_report"}, map[string]string{"links": strconv.Itoa(len(out))}
		}
		return tx.AddAudit(ctx, e)
	})
}

func roomForLinks(ctx context.Context, tx Tx) error {
	n, err := tx.CountOwnReports(ctx)
	if err == nil && n > MaxOwnReports {
		return Conflictf("There would be more than %d links. Delete old ones first.", MaxOwnReports)
	}
	return err
}

// saveOwnReport stores one checked link. One with a known id or a known name in
// another system is changed.
func saveOwnReport(ctx context.Context, tx Tx, p Principal, in OwnReportInput, now time.Time) (OwnReport, error) {
	x := OwnReport{ID: NewID(), TargetKind: in.TargetKind, Target: in.Target, Kind: in.Kind, Title: in.Title, URL: in.URL, Day: in.Day.UTC(), Owner: in.Owner, Handling: *in.Handling, Summary: in.Summary,
		ReviewBy: in.ReviewBy.UTC(), ExternalID: in.ExternalID, CreatedBy: p.Actor(), CreatedAt: now}
	old, err := OwnReport{}, error(ErrNotFound)
	switch {
	case in.ID != "":
		if err := checkID(in.ID, "link"); err != nil {
			return x, err
		}
		if old, err = tx.OwnReport(ctx, in.ID); err != nil {
			return x, err
		}
	case in.ExternalID != "":
		old, err = tx.OwnReportByExternalID(ctx, in.ExternalID, in.TargetKind, in.Target)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return x, err
	}
	if err == nil {
		x.ID, x.CreatedBy, x.CreatedAt, x.ChangedBy, x.ChangedAt = old.ID, old.CreatedBy, old.CreatedAt, p.Actor(), now
	}
	return x.aged(now), tx.SaveOwnReport(ctx, x)
}

func (s *OwnReportService) Delete(ctx context.Context, p Principal, ids []string) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	if len(ids) == 0 || len(ids) > MaxLinksAtOnce {
		return 0, Invalidf("ids", "Name 1 to %d links.", MaxLinksAtOnce)
	}
	now, n := s.now(), 0
	return n, s.store.Update(ctx, func(tx Tx) error {
		e := p.Entry(now, ActionOwnReportDelete, Object{Kind: "own_report"})
		if len(ids) == 1 {
			if err := checkID(ids[0], "link"); err != nil {
				return err
			}
			x, err := tx.OwnReport(ctx, ids[0])
			if err != nil {
				return err
			}
			e.Object.ID, e.Object.Name = x.ID, x.Title
		}
		var err error
		if n, err = tx.DeleteOwnReports(ctx, ids); err != nil || n == 0 {
			return err
		}
		e.Details = map[string]string{"links": strconv.Itoa(n)}
		return tx.AddAudit(ctx, e)
	})
}

// readOwnReports reads the lines of a CSV file. A line with a problem stays in
// the list, with the problem.
func readOwnReports(in io.Reader) (lines []OwnReportLine, ignored []string, err error) {
	bad := func(format string, args ...any) ([]OwnReportLine, []string, error) {
		return nil, nil, Invalidf("file", format, args...)
	}
	data, err := io.ReadAll(io.LimitReader(in, maxLinkFile+1))
	if err != nil {
		return nil, nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	switch {
	case len(data) > maxLinkFile:
		return nil, nil, &Error{Code: CodeTooLarge, Field: "file", Message: "The file is too large. Split it."}
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return bad("The file is not written in UTF-8. Save it again as \"CSV UTF-8\".")
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord, r.TrimLeadingSpace = -1, true
	head, err := r.Read()
	if err != nil {
		return bad("This file cannot be read as a list. The first line has to name the columns, separated by commas.")
	}
	at := map[string]int{}
	for i, name := range head {
		name = strings.ToLower(strings.TrimSpace(name))
		if _, twice := at[name]; twice {
			return bad("The column %s is in the first line twice.", Visible(name, 40))
		}
		if slices.Contains(OwnReportColumns(), name) {
			at[name] = i
		} else if name != "" {
			ignored = append(ignored, Visible(name, 40))
		}
	}
	for _, needed := range []string{"target", "title", "url"} {
		if _, ok := at[needed]; !ok {
			return bad("The first line has to name the columns, and a column %s has to be there.", needed)
		}
	}
	for {
		record, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var syntax *csv.ParseError
		if errors.As(err, &syntax) {
			return bad("Line %d cannot be read. A quotation mark is missing or stands in the wrong place. Nothing after it can be trusted, so correct the file and choose it again.", syntax.StartLine)
		}
		if err != nil {
			return nil, nil, err
		}
		if len(lines) == MaxLinksAtOnce {
			return bad("The file has more than %d links. Split it.", MaxLinksAtOnce)
		}
		number, _ := r.FieldPos(0)
		line := OwnReportLine{Line: number}
		get := func(column string) string {
			if i, ok := at[column]; ok && i < len(record) {
				return strings.TrimSpace(record[i])
			}
			return ""
		}
		day := func(column string) time.Time {
			text := get(column)
			if text == "" {
				return time.Time{}
			}
			t, err := time.Parse(time.DateOnly, text)
			if err != nil {
				line.Problems = append(line.Problems, FieldError{column, "Write a day such as 2027-03-31."})
			}
			return t
		}
		if len(record) > len(head) {
			line.Problems = append(line.Problems, FieldError{Message: fmt.Sprintf("The line has %d columns and the first line %d. Put a value with a comma into quotation marks.", len(record), len(head))})
		}
		x := &line.Input
		x.TargetKind, x.Target = ParseLinkTarget(get("target"))
		x.Kind, x.Title, x.URL, x.Owner, x.Summary, x.ExternalID = LinkKind(strings.ToLower(get("kind"))), get("title"), get("url"), get("owner"), get("summary"), get("external_id")
		x.Day, x.ReviewBy = day("date"), day("review_by")
		if h := Handling(get("handling")); h != "" {
			x.Handling = &h
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return bad("The file names the columns and no link.")
	}
	return lines, ignored, nil
}

// previewOwnReports checks every line against the rules and against what is
// stored.
func previewOwnReports(ctx context.Context, r Reader, lines []OwnReportLine, now time.Time) (OwnReportImport, error) {
	out := OwnReportImport{Lines: lines}
	settings, err := ownReportSettings(ctx, r)
	if err != nil {
		return out, err
	}
	seen := map[string]int{}
	for i := range lines {
		l := &lines[i]
		if err := l.Input.Check(settings.Handling, now); err != nil {
			for _, f := range AsError(err).FieldErrors() {
				if f.Field == "day" {
					f.Field = "date"
				}
				l.Problems = append(l.Problems, f)
			}
		}
		if x := l.Input; x.ExternalID != "" && len(l.Problems) == 0 {
			key := x.ExternalID + "\n" + string(x.TargetKind) + ":" + strings.ToLower(x.Target)
			if first, twice := seen[key]; twice {
				l.Problems = append(l.Problems, FieldError{"external_id", fmt.Sprintf("Line %d has the same name for the same target.", first)})
			}
			seen[key] = l.Line
			_, err := r.OwnReportByExternalID(ctx, x.ExternalID, x.TargetKind, x.Target)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return out, err
			}
			l.Updates = err == nil
		}
		if len(l.Problems) > 0 {
			out.Bad++
		} else {
			out.Good++
		}
	}
	return out, nil
}

func (s *OwnReportService) PreviewImport(ctx context.Context, p Principal, file io.Reader) (OwnReportImport, error) {
	if err := p.Require(RoleOperator); err != nil {
		return OwnReportImport{}, err
	}
	lines, ignored, err := readOwnReports(file)
	if err != nil {
		return OwnReportImport{}, err
	}
	now := s.now()
	out, err := query(ctx, s.store, func(ctx context.Context, r Reader) (OwnReportImport, error) {
		return previewOwnReports(ctx, r, lines, now)
	})
	out.Ignored = ignored
	return out, err
}

func (s *OwnReportService) Import(ctx context.Context, p Principal, file io.Reader, goodOnly bool) (int, error) {
	if err := p.Require(RoleOperator); err != nil {
		return 0, err
	}
	lines, _, err := readOwnReports(file)
	if err != nil {
		return 0, err
	}
	now := s.now()
	n := 0
	return n, s.store.Update(ctx, func(tx Tx) error {
		n = 0
		preview, err := previewOwnReports(ctx, tx, lines, now)
		switch {
		case err != nil:
			return err
		case preview.Bad > 0 && !goodOnly:
			return Invalidf("file", "%s a problem. Nothing was stored.", Plural(preview.Bad, "line has", "lines have"))
		case preview.Good == 0:
			return Invalidf("file", "No line of the file can be stored.")
		}
		for _, l := range preview.Lines {
			if len(l.Problems) > 0 {
				continue
			}
			if _, err := saveOwnReport(ctx, tx, p, l.Input, now); err != nil {
				return err
			}
			n++
		}
		if err := roomForLinks(ctx, tx); err != nil {
			return err
		}
		e := p.Entry(now, ActionOwnReportImport, Object{Kind: "own_report"})
		e.Details = map[string]string{"links": strconv.Itoa(n), "left_out": strconv.Itoa(preview.Bad)}
		return tx.AddAudit(ctx, e)
	})
}

func (s *OwnReportService) Settings(ctx context.Context, p Principal) (OwnReportSettings, error) {
	if err := p.Require(RoleViewer); err != nil {
		return OwnReportSettings{}, err
	}
	return query(ctx, s.store, ownReportSettings)
}

func (s *OwnReportService) SaveSettings(ctx context.Context, p Principal, in OwnReportSettings) (OwnReportSettings, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return in, err
	}
	var problems Problems
	if in.From = strings.TrimSpace(in.From); in.From == "" {
		in.From = usualFromOfLink
	}
	if utf8.RuneCountInString(in.From) > MaxTeamName || Visible(in.From, 0) != in.From {
		problems.Addf("from", "The name is one line of at most %d visible characters.", MaxTeamName)
	}
	h, err := CheckHandling(in.Handling)
	problems.Add(err)
	if err := problems.Err(); err != nil {
		return in, err
	}
	in.Handling = h
	value, err := json.Marshal(in)
	if err != nil {
		return in, err
	}
	now := s.now()
	return in, s.store.Update(ctx, func(tx Tx) error {
		if err := tx.SetSetting(ctx, Setting{Key: settingOwnReports, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, ActionOwnReportSettings, Object{Kind: "setting", ID: settingOwnReports, Name: "Own reports"})
		e.Details = map[string]string{"handling": string(in.Handling), "from": in.From}
		return tx.AddAudit(ctx, e)
	})
}
