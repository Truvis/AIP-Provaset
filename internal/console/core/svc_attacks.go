package core

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
)

// AttackService implements Attacks.
type AttackService struct {
	UnimplementedAttacks
	store   Store
	content AttackContent
	own     OwnReports
	compare model.CompareFunc
	now     func() time.Time
}

// NewAttackService makes the service. now may be nil.
func NewAttackService(store Store, content AttackContent, own OwnReports, compare model.CompareFunc, now func() time.Time) *AttackService {
	return &AttackService{store: store, content: content, own: own, compare: compare, now: clock(now)}
}

// cveOf reads a CVE as somebody types it.
func cveOf(text string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(text))
	if !IsCVE(id) {
		return "", NotFoundf("%s is not the number of a flaw. It looks like CVE-2023-46604.", Visible(text, 40))
	}
	return id, nil
}

// IsCVE reports whether a text is the number of a flaw.
func IsCVE(s string) bool { return cveForm.MatchString(s) }

var cveForm = regexp.MustCompile(`^CVE-[0-9]{4}-([0-9]{4}|[1-9][0-9]{4,11})$`)

func notNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

func (s *AttackService) Record(_ context.Context, p Principal, cve string) (AttackRecord, error) {
	if err := p.Require(RoleViewer); err != nil {
		return AttackRecord{}, err
	}
	id, err := cveOf(cve)
	if err != nil {
		return AttackRecord{}, err
	}
	f, _ := s.content.Flaw(id)
	return NewAttackRecord(s.content.AttackRecord(id), f.Severity.Vector), nil
}

// machines answers for every enabled machine, in the order of the page.
func (s *AttackService) machines(ctx context.Context, r Reader, f Flaw) (list []CVEMachine, active int64, first *Finding, err error) {
	if v, err := r.ContentVersions(ctx, Page{Limit: 1}); err != nil {
		return nil, 0, nil, err
	} else if len(v.Items) > 0 {
		active = v.Items[0].Version
	}
	rows, err := r.CVEMachines(ctx, f.Detections, f.Sources())
	if err != nil {
		return nil, 0, nil, err
	}
	now := s.now()
	list = make([]CVEMachine, 0, len(rows))
	for _, m := range rows {
		if m.Finding != nil && (first == nil || m.Finding.FirstSeenAt.Before(first.FirstSeenAt)) {
			first = m.Finding
		}
		list = append(list, f.AnswerFor(m, active, s.compare, now))
	}
	SortCVEMachines(list)
	return list, active, first, nil
}

// withTasks puts the open tasks beside the machines of a page.
func withTasks(ctx context.Context, r Reader, lists ...[]CVEMachine) error {
	var ids []string
	for _, list := range lists {
		for _, m := range list {
			if m.FindingID != "" {
				ids = append(ids, m.FindingID)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	tasks, err := r.TasksOfFindings(ctx, ids)
	if err != nil {
		return err
	}
	for _, list := range lists {
		for i := range list {
			if t, ok := tasks[list[i].FindingID]; ok && list[i].FindingID != "" {
				list[i].Task = &t
			}
		}
	}
	return nil
}

func (s *AttackService) CVE(ctx context.Context, p Principal, cve string) (CVEPage, error) {
	var out CVEPage
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	id, err := cveOf(cve)
	if err != nil {
		return out, err
	}
	f, known := s.content.Flaw(id)
	record := s.content.AttackRecord(id)
	out = CVEPage{ID: id, Title: f.Title, Severity: f.Severity, Package: f.Package, Known: known || record.Answer != AttackNotKnown, Detection: f.Studied, Through: f.Through, ReviewedBy: notNil(f.Reviewed), References: notNil(f.References),
		Attacks: NewAttackRecord(record, f.Severity.Vector), States: map[CVEState]int{}, Fixed: []FlawStatement{}, Made: []CVEReport{}, Changes: []AttackChange{}, Reports: LinkedReports{Open: []Linked{}, Folded: []Linked{}}}
	err = s.store.View(ctx, func(r Reader) error {
		list, active, first, err := s.machines(ctx, r, f)
		if err != nil {
			return err
		}
		out.ContentVersion = active
		if first != nil {
			out.FirstSeenAt, out.FirstSeenOn = first.FirstSeenAt, &first.Machine
		}
		out.count(list)
		out.Groups = GroupCVEMachines(list)
		groups := make([][]CVEMachine, len(out.Groups))
		for i, g := range out.Groups {
			groups[i] = g.First
		}
		if err := withTasks(ctx, r, groups...); err != nil {
			return err
		}
		out.Fixed = fixedBy(f, list)
		for _, d := range f.Detections {
			changes, err := r.AttackChanges(ctx, d, Page{Limit: 20})
			if err != nil {
				return err
			}
			out.Changes = append(out.Changes, changes.Items...)
		}
		made, total, err := r.ReportsNaming(ctx, id, maxMadeReports)
		if err != nil {
			return err
		}
		out.MadeTotal = total
		for _, m := range made {
			out.Made = append(out.Made, CVEReport{ID: m.ID, Title: m.Definition.Title, Type: m.Definition.Type, At: m.CreatedAt})
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	products := []string{}
	if f.Package != "" {
		products = append(products, f.Package)
	}
	out.Reports, err = s.own.For(ctx, p, LinkedTo{CVEs: []string{id}, Products: products})
	return out, err
}

// maxMadeReports is how many reports of the console the page names.
const maxMadeReports = 3

func (c *CVEPage) count(list []CVEMachine) {
	c.Machines = len(list)
	for _, m := range list {
		if m.Late {
			c.Late++
		}
		switch m.Mark {
		case model.MarkHas:
			c.Have++
			c.States[m.State]++
		case model.MarkHasNot:
			c.Clear++
		default:
			c.Unknown++
			if m.Answer == model.AnswerNotRead {
				c.NotRead++
			}
		}
	}
}

// fixedBy is what each release says, with the machines that run it and those
// that need the fix. A release that no machine runs stands at the end.
func fixedBy(f Flaw, list []CVEMachine) []FlawStatement {
	out := make([]FlawStatement, 0, len(f.Statements))
	for _, s := range f.Statements {
		for _, m := range list {
			if s.Distro == "" || m.Platform == "" || !s.covers(m.Platform) {
				continue
			}
			s.Machines++
			if m.Mark == model.MarkHas {
				s.Need++
			}
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b FlawStatement) int {
		return cmp.Or(b.Need-a.Need, b.Machines-a.Machines, strings.Compare(a.Distro, b.Distro), strings.Compare(a.Release.Release, b.Release.Release), strings.Compare(a.Package, b.Package))
	})
	return out
}

func (s *AttackService) Machines(ctx context.Context, p Principal, cve string, filter CVEMachineFilter, page Page) (List[CVEMachine], error) {
	out := List[CVEMachine]{Items: []CVEMachine{}}
	if err := p.Require(RoleViewer); err != nil {
		return out, err
	}
	id, err := cveOf(cve)
	if err != nil {
		return out, err
	}
	f, _ := s.content.Flaw(id)
	return out, s.store.View(ctx, func(r Reader) error {
		list, _, _, err := s.machines(ctx, r, f)
		if err != nil {
			return err
		}
		list = slices.DeleteFunc(list, func(m CVEMachine) bool { return !filter.keep(m) })
		// The cursor is the last machine of the page before. The list is made anew
		// for each page, so a machine that changed its place can stand twice or be
		// left out, and none is skipped for the others.
		if page.Cursor != "" {
			i := slices.IndexFunc(list, func(m CVEMachine) bool { return m.Machine.ID == page.Cursor })
			if i < 0 {
				return Invalidf("cursor", "The position in the list is not valid. Open the list again.")
			}
			list = list[i+1:]
		}
		if n := page.Size(); len(list) > n {
			list = list[:n]
			out.Next = list[n-1].Machine.ID
		}
		if err := withTasks(ctx, r, list); err != nil {
			return err
		}
		out.Items = notNil(list)
		return nil
	})
}

func (s *AttackService) Overview(ctx context.Context, p Principal) (AttackOverview, error) {
	if err := p.Require(RoleViewer); err != nil {
		return AttackOverview{}, err
	}
	out := AttackOverview{LeftOut: LeftOutSources()}
	out.Sources, out.Missing = s.content.AttackSources()
	return out, s.store.View(ctx, func(r Reader) (err error) {
		if out.Counts, err = r.AttackNumbers(ctx); err != nil {
			return err
		}
		if out.Settings, err = StoredAttackSettings(ctx, r); err != nil {
			return err
		}
		changes, err := r.AttackChanges(ctx, "", Page{Limit: 20})
		out.Changes = changes.Items
		return err
	})
}

func (s *AttackService) Changes(ctx context.Context, p Principal, cve string, page Page) (List[AttackChange], error) {
	if err := p.Require(RoleViewer); err != nil {
		return List[AttackChange]{}, err
	}
	id := ""
	if cve != "" {
		var err error
		if id, err = cveOf(cve); err != nil {
			return List[AttackChange]{}, err
		}
		if f, _ := s.content.Flaw(id); f.Through != "" {
			id = f.Through
		}
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[AttackChange], error) { return r.AttackChanges(ctx, id, page) })
}

// StoredAttackSettings reads the settings. Links to threat reports are on until
// an admin switches them off.
func StoredAttackSettings(ctx context.Context, r Reader) (AttackSettings, error) {
	out := AttackSettings{ThreatReports: true}
	x, err := r.Setting(ctx, SettingAttacks)
	if errors.Is(err, ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(x.Value, &out)
}

func (s *AttackService) Settings(ctx context.Context, p Principal) (AttackSettings, error) {
	if err := p.Require(RoleViewer); err != nil {
		return AttackSettings{}, err
	}
	return query(ctx, s.store, StoredAttackSettings)
}

func (s *AttackService) SaveSettings(ctx context.Context, p Principal, in AttackSettings) (AttackSettings, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return in, err
	}
	now := s.now()
	value, err := json.Marshal(in)
	if err != nil {
		return in, err
	}
	changed := false
	if err := s.store.Update(ctx, func(tx Tx) error {
		old, err := StoredAttackSettings(ctx, tx)
		if err != nil || old == in {
			return err
		}
		changed = true
		if err := tx.SetSetting(ctx, Setting{Key: SettingAttacks, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, ActionAttackSettings, Object{Kind: "setting", ID: SettingAttacks, Name: "Attack data"})
		e.Details = map[string]string{"threat_reports": map[bool]string{true: "on", false: "off"}[in.ThreatReports]}
		return tx.AddAudit(ctx, e)
	}); err != nil || !changed {
		return in, err
	}
	// The answers of every flaw can be another one now.
	return in, s.content.SettingsChanged(ctx)
}
