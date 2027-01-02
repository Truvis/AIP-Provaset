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
	compare model.CompareFunc
	now     func() time.Time
}

// NewAttackService makes the service. now may be nil.
func NewAttackService(store Store, content AttackContent, compare model.CompareFunc, now func() time.Time) *AttackService {
	return &AttackService{store: store, content: content, compare: compare, now: clock(now)}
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

// machinesOf answers for every machine, in the order of the page. One that is paused is
// there too: what was found on it is open.
func machinesOf(ctx context.Context, r Reader, content AttackContent, f Flaw, compare model.CompareFunc, now time.Time) (list []CVEMachine, active int64, first *Finding, err error) {
	if v, err := r.ContentVersions(ctx, Page{Limit: 1}); err != nil {
		return nil, 0, nil, err
	} else if len(v.Items) > 0 {
		active = v.Items[0].Version
	}
	rows, err := r.CVEMachines(ctx, f.Detections, f.Sources())
	if err != nil {
		return nil, 0, nil, err
	}
	list = make([]CVEMachine, 0, len(rows))
	for _, m := range rows {
		if m.Finding != nil && (first == nil || m.Finding.FirstSeenAt.Before(first.FirstSeenAt)) {
			first = m.Finding
		}
		list = append(list, f.AnswerFor(m, active, compare, now))
	}
	if err := settle(ctx, r, content, f.ID, list); err != nil {
		return nil, 0, nil, err
	}
	SortCVEMachines(list)
	return list, active, first, nil
}

// settle asks the facts of the machines about which the list of the packages is not
// enough.
func settle(ctx context.Context, r Reader, content AttackContent, cve string, list []CVEMachine) error {
	var ids []string
	for i := range list {
		if list[i].unsure != "" {
			ids = append(ids, list[i].Machine.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sure := map[string]model.Explanation{}
	if e, ok := content.(AttackExplainer); ok {
		some, err := e.Explained(ctx, r, cve, ids)
		if err != nil {
			return err
		}
		// Where another entry stands for the flaw, its answer is the one.
		through := map[string][]string{}
		for id, x := range some {
			if x.Answer == model.AnswerOtherEntry && x.Through != "" && x.Through != cve {
				through[x.Through] = append(through[x.Through], id)
			}
			sure[id] = x
		}
		for entry, ids := range through {
			if some, err = e.Explained(ctx, r, entry, ids); err != nil {
				return err
			}
			for id, x := range some {
				if x.Answer != model.AnswerOtherEntry {
					sure[id] = x
				}
			}
		}
	}
	for i := range list {
		if x, ok := sure[list[i].Machine.ID]; ok {
			list[i].settle(&x)
		} else {
			list[i].settle(nil)
		}
	}
	return nil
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
	if err := p.Require(RoleViewer); err != nil {
		return CVEPage{}, err
	}
	id, err := cveOf(cve)
	if err != nil {
		return CVEPage{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (CVEPage, error) {
		out, _, err := ReadCVE(ctx, r, s.content, s.compare, s.now(), id, nil)
		return out, err
	})
}

// ReadCVE reads the page of a flaw with all its machines from one state of the
// store. keep leaves some of the machines, nil all of them.
func ReadCVE(ctx context.Context, r Reader, content AttackContent, compare model.CompareFunc, now time.Time, id string, keep func(CVEMachine) bool) (CVEPage, []CVEMachine, error) {
	f, known := content.Flaw(id)
	record := content.AttackRecord(id)
	out := CVEPage{ID: id, Title: f.Title, Severity: f.Severity, Package: f.Package, Known: known || record.Answer != AttackNotKnown, Detection: f.Studied, Automatic: f.Automatic, Through: f.Through, ReviewedBy: notNil(f.Reviewed), References: notNil(f.References),
		Attacks: NewAttackRecord(record, f.Severity.Vector), States: map[CVEState]int{}, Made: []CVEReport{}, Changes: []AttackChange{}}
	list, active, first, err := machinesOf(ctx, r, content, f, compare, now)
	if err != nil {
		return out, nil, err
	}
	if keep != nil {
		list = slices.DeleteFunc(list, func(m CVEMachine) bool { return !keep(m) })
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
		return out, nil, err
	}
	out.Fixed = fixedBy(f, list)
	for _, d := range f.Detections {
		changes, err := r.AttackChanges(ctx, d, Page{Limit: 20})
		if err != nil {
			return out, nil, err
		}
		out.Changes = append(out.Changes, changes.Items...)
	}
	made, total, err := r.ReportsNaming(ctx, f.Detections, maxMadeReports)
	if err != nil {
		return out, nil, err
	}
	out.MadeTotal = total
	for _, m := range made {
		out.Made = append(out.Made, CVEReport{ID: m.ID, Title: m.Definition.Title, Type: m.Definition.Type, At: m.CreatedAt})
	}
	products := []string{}
	if f.Package != "" {
		products = append(products, f.Package)
	}
	out.Reports, err = linkedTo(ctx, r, LinkedTo{CVEs: f.Detections, Products: products}, now)
	return out, list, err
}

// maxMadeReports is how many reports of the console the page names.
const maxMadeReports = 3

func (c *CVEPage) count(list []CVEMachine) {
	c.Machines = len(list)
	for _, m := range list {
		if m.Paused {
			if c.Paused++; m.Mark == model.MarkHas {
				c.HavePaused++
			}
		}
		switch m.Mark {
		case model.MarkHas:
			c.Have++
			if m.Late {
				c.Late++
			}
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
		list, _, _, err := machinesOf(ctx, r, s.content, f, s.compare, s.now())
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
