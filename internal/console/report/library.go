package report

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
)

// Templates lists the templates by name.
func (s *Service) Templates(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.ReportTemplate], error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.ReportTemplate]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.ReportTemplate], error) { return r.ReportTemplates(ctx, pg) })
}

// Template returns one template.
func (s *Service) Template(ctx context.Context, p core.Principal, id string) (core.ReportTemplate, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ReportTemplate{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.ReportTemplate, error) { return r.ReportTemplate(ctx, id) })
}

// SaveTemplate makes a template, or changes the one with the ID.
func (s *Service) SaveTemplate(ctx context.Context, p core.Principal, in core.ReportTemplate) (core.ReportTemplate, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return in, err
	}
	now := s.time()
	var problems core.Problems
	in.Name = strings.TrimSpace(in.Name)
	problems.Add(core.CheckReportName(in.Name))
	in.Definition.TemplateID = ""
	problems.Add(in.Definition.Check(now))
	if err := problems.Err(); err != nil {
		return in, err
	}
	in.UpdatedAt = now
	err := s.store.Update(ctx, func(tx core.Tx) error {
		if err := checkReferences(ctx, tx, in.Definition); err != nil {
			return err
		}
		if in.ID == "" {
			in.ID, in.CreatedAt, in.CreatedBy = core.NewID(), now, p.Actor()
		} else {
			old, err := tx.ReportTemplate(ctx, in.ID)
			if err != nil {
				return err
			}
			in.CreatedAt, in.CreatedBy = old.CreatedAt, old.CreatedBy
		}
		if err := tx.SaveReportTemplate(ctx, in); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, actionTemplate, core.Object{Kind: "report_template", ID: in.ID, Name: in.Name}))
	})
	return in, err
}

// DeleteTemplate removes a template that no plan uses.
func (s *Service) DeleteTemplate(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		x, err := tx.ReportTemplate(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteReportTemplate(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionNoTempl, core.Object{Kind: "report_template", ID: id, Name: x.Name}))
	})
}

// Brands lists the brands by name.
func (s *Service) Brands(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.Brand], error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.Brand]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.Brand], error) { return r.Brands(ctx, pg) })
}

// Brand returns one brand.
func (s *Service) Brand(ctx context.Context, p core.Principal, id string) (core.Brand, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.Brand{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.Brand, error) { return r.Brand(ctx, id) })
}

// BrandLogo returns the logo as it was made here, never the bytes that
// somebody uploaded.
func (s *Service) BrandLogo(ctx context.Context, p core.Principal, id string) (data []byte, contentType string, err error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, "", err
	}
	err = s.store.View(ctx, func(r core.Reader) (err error) { data, contentType, err = r.BrandLogo(ctx, id); return err })
	return data, contentType, err
}

// SaveBrand makes a brand, or changes the one with the ID.
func (s *Service) SaveBrand(ctx context.Context, p core.Principal, in core.BrandInput) (core.Brand, error) {
	b := in.Brand
	if err := p.Require(core.RoleOperator); err != nil {
		return b, err
	}
	now := s.time()
	for _, x := range []*string{&b.Name, &b.PreparedFor, &b.PreparedBy, &b.Contact, &b.Footer, &b.Tag} {
		*x = strings.TrimSpace(*x)
	}
	b.Accent = strings.ToLower(strings.TrimSpace(b.Accent))
	var problems core.Problems
	problems.Add(b.Check())
	b.LogoType = ""
	logo := in.Logo
	if len(logo) > 0 {
		data, kind, err := cleanLogo(logo)
		problems.Add(err)
		logo, b.LogoType = data, kind
	}
	if err := problems.Err(); err != nil {
		return b, err
	}
	err := s.store.Update(ctx, func(tx core.Tx) error {
		if b.ID == "" {
			b.ID, b.CreatedAt, b.CreatedBy = core.NewID(), now, p.Actor()
			if logo == nil {
				logo = []byte{}
			}
		} else {
			old, err := tx.Brand(ctx, b.ID)
			if err != nil {
				return err
			}
			b.CreatedAt, b.CreatedBy = old.CreatedAt, old.CreatedBy
		}
		if err := tx.SaveBrand(ctx, b, logo); err != nil {
			return err
		}
		stored, err := tx.Brand(ctx, b.ID)
		if err != nil {
			return err
		}
		b = stored
		return tx.AddAudit(ctx, p.Entry(now, actionBrand, core.Object{Kind: "brand", ID: b.ID, Name: b.Name}))
	})
	return b, err
}

// DeleteBrand removes a brand. Finished reports keep how they look. Templates
// and plans that name it are changed first by a person: a report must not
// lose the name of its sender without a word.
func (s *Service) DeleteBrand(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		x, err := tx.Brand(ctx, id)
		if err != nil {
			return err
		}
		var users []string
		err = each(ctx, func(pg core.Page) (core.List[core.ReportTemplate], error) { return tx.ReportTemplates(ctx, pg) }, func(t core.ReportTemplate) error {
			if t.Definition.BrandID == id {
				users = append(users, "the template "+core.Visible(t.Name, 60))
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = each(ctx, func(pg core.Page) (core.List[core.ReportPlan], error) { return tx.ReportPlans(ctx, pg) }, func(t core.ReportPlan) error {
			if t.TemplateID == "" && t.Definition.BrandID == id {
				users = append(users, "the planned report "+core.Visible(t.Name, 60))
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(users) > 0 {
			more := ""
			if len(users) > 5 {
				users, more = users[:5], " and others"
			}
			return core.Conflictf("This brand is still used by %s%s.", strings.Join(users, ", "), more)
		}
		if err := tx.DeleteBrand(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionNoBrand, core.Object{Kind: "brand", ID: id, Name: x.Name}))
	})
}

// Plans lists the planned reports by name.
func (s *Service) Plans(ctx context.Context, p core.Principal, pg core.Page) (core.List[core.ReportPlan], error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.List[core.ReportPlan]{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.List[core.ReportPlan], error) { return r.ReportPlans(ctx, pg) })
}

// Plan returns one planned report.
func (s *Service) Plan(ctx context.Context, p core.Principal, id string) (core.ReportPlan, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ReportPlan{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.ReportPlan, error) { return r.ReportPlan(ctx, id) })
}

// SavePlan makes a planned report, or changes the one with the ID.
func (s *Service) SavePlan(ctx context.Context, p core.Principal, in core.ReportPlan) (core.ReportPlan, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return in, err
	}
	now := s.time()
	in.Name = strings.TrimSpace(in.Name)
	if in.Destinations == nil {
		in.Destinations = []string{}
	}
	if err := in.Check(now); err != nil {
		return in, err
	}
	in.NextRunAt = time.Time{}
	if in.Cadence != nil && in.Enabled {
		next, err := in.Cadence.Next(now)
		if err != nil {
			return in, err
		}
		in.NextRunAt = next
	}
	err := s.store.Update(ctx, func(tx core.Tx) error {
		if in.TemplateID == "" {
			if err := checkReferences(ctx, tx, in.Definition); err != nil {
				return err
			}
		}
		if err := checkDestinations(ctx, tx, in); err != nil {
			return err
		}
		if in.ID == "" {
			in.ID, in.CreatedAt, in.CreatedBy, in.LastRunAt = core.NewID(), now, p.Actor(), time.Time{}
		} else {
			old, err := tx.ReportPlan(ctx, in.ID)
			if err != nil {
				return err
			}
			in.CreatedAt, in.CreatedBy, in.LastRunAt = old.CreatedAt, old.CreatedBy, old.LastRunAt
		}
		if err := tx.SaveReportPlan(ctx, in); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(now, actionPlan, core.Object{Kind: "report_plan", ID: in.ID, Name: in.Name}))
	})
	return in, err
}

// Destinations names the destinations that a plan can send to.
func (s *Service) Destinations(ctx context.Context, p core.Principal) ([]core.DestinationRef, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	out := []core.DestinationRef{}
	err := s.store.View(ctx, func(r core.Reader) error {
		settings, err := readSettings(ctx, r)
		if err != nil {
			return err
		}
		for page := (core.Page{Limit: core.MaxPageSize}); ; {
			list, err := r.Destinations(ctx, page)
			if err != nil {
				return err
			}
			for _, d := range list.Items {
				out = append(out, core.DestinationRef{ID: d.ID, Name: d.Name, Kind: d.Kind, Enabled: d.Enabled,
					Files: d.Kind == core.DestinationSMTP && !slices.ContainsFunc(d.Recipients, func(to string) bool { return !settings.AllowsAttachment(to) })})
			}
			if page.Cursor = list.Next; page.Cursor == "" {
				return nil
			}
		}
	})
	return out, err
}

// checkDestinations looks up the destinations of a plan. Files go only to mail
// addresses in domains that an admin has allowed. The sender checks that once
// more when it sends.
func checkDestinations(ctx context.Context, r core.Reader, plan core.ReportPlan) error {
	settings, err := readSettings(ctx, r)
	if err != nil {
		return err
	}
	for _, id := range plan.Destinations {
		d, err := r.Destination(ctx, id)
		if core.AsError(err) != nil && core.AsError(err).Code == core.CodeNotFound {
			return core.Invalidf("destinations", "One of the destinations does not exist, or no longer.")
		}
		if err != nil {
			return err
		}
		if !plan.Attach {
			continue
		}
		if d.Kind != core.DestinationSMTP {
			return core.Invalidf("attach", "%s is no mail destination. Files go by mail only.", core.Visible(d.Name, 60))
		}
		for _, to := range d.Recipients {
			if !settings.AllowsAttachment(to) {
				return core.Invalidf("attach", "%s has a recipient in a domain that may not get files. An admin can allow domains in the settings of the reports.", core.Visible(d.Name, 60))
			}
		}
	}
	return nil
}

// RunPlan makes the reports of a plan now.
func (s *Service) RunPlan(ctx context.Context, p core.Principal, id string) ([]core.Report, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	now := s.time()
	trigger := core.TriggerManual
	if p.Kind == core.KindToken {
		trigger = core.TriggerAPI
	}
	var out []core.Report
	err := s.store.Update(ctx, func(tx core.Tx) error {
		plan, err := tx.ReportPlan(ctx, id)
		if err != nil {
			return err
		}
		out, err = s.runPlan(ctx, tx, p, plan, trigger, plan.NextRunAt, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.wakeUp()
	return out, nil
}

// runPlan queues the reports of a plan and notes when it runs again.
func (s *Service) runPlan(ctx context.Context, tx core.Tx, p core.Principal, plan core.ReportPlan, trigger core.ScanTrigger, next, now time.Time) ([]core.Report, error) {
	def := plan.Definition
	if plan.TemplateID != "" {
		t, err := tx.ReportTemplate(ctx, plan.TemplateID)
		if err != nil {
			return nil, err
		}
		def = t.Definition
		def.TemplateID = t.ID
	}
	def = def.Modern() // a plan of before makes the report of today
	out, err := s.queue(ctx, tx, p, def, trigger, plan.ID, now)
	if err != nil {
		return nil, err
	}
	if err := tx.SetReportPlanRun(ctx, plan.ID, now, next); err != nil {
		return nil, err
	}
	return out, tx.AddAudit(ctx, p.Entry(now, actionRunPlan, core.Object{Kind: "report_plan", ID: plan.ID, Name: plan.Name}))
}

// DeletePlan removes a planned report. The reports that it made stay.
func (s *Service) DeletePlan(ctx context.Context, p core.Principal, id string) error {
	if err := p.Require(core.RoleOperator); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx core.Tx) error {
		x, err := tx.ReportPlan(ctx, id)
		if err != nil {
			return err
		}
		if err := tx.DeleteReportPlan(ctx, id); err != nil {
			return err
		}
		return tx.AddAudit(ctx, p.Entry(s.time(), actionNoPlan, core.Object{Kind: "report_plan", ID: id, Name: x.Name}))
	})
}

// Settings returns what an admin decided about reports.
func (s *Service) Settings(ctx context.Context, p core.Principal) (core.ReportSettings, error) {
	if err := p.Require(core.RoleOperator); err != nil {
		return core.ReportSettings{}, err
	}
	return get(ctx, s, func(r core.Reader) (core.ReportSettings, error) { return readSettings(ctx, r) })
}

func readSettings(ctx context.Context, r core.Reader) (core.ReportSettings, error) {
	out := core.ReportSettings{AttachmentDomains: []string{}}
	x, err := r.Setting(ctx, core.SettingReports)
	if err != nil {
		if core.AsError(err).Code == core.CodeNotFound {
			return out, nil
		}
		return out, err
	}
	err = json.Unmarshal(x.Value, &out)
	return out, err
}

// SaveSettings stores the domains that may get files by mail.
func (s *Service) SaveSettings(ctx context.Context, p core.Principal, in core.ReportSettings) error {
	if err := p.Require(core.RoleAdmin); err != nil {
		return err
	}
	list := []string{}
	for _, d := range in.AttachmentDomains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !slices.Contains(list, d) {
			list = append(list, d)
		}
	}
	slices.Sort(list)
	in.AttachmentDomains = list
	if err := in.Check(); err != nil {
		return err
	}
	value, err := json.Marshal(in)
	if err != nil {
		return err
	}
	now := s.time()
	return s.store.Update(ctx, func(tx core.Tx) error {
		if err := tx.SetSetting(ctx, core.Setting{Key: core.SettingReports, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, actionSettings, core.Object{Kind: "setting", ID: core.SettingReports, Name: "Report settings"})
		e.Details = map[string]string{"attachment_domains": strings.Join(list, ", "), "mark": in.MarkText(), "keep_days": fmt.Sprint(in.KeepDays), "page_size": string(in.PageSize)}
		return tx.AddAudit(ctx, e)
	})
}
