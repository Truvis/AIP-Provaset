package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// ActionAppearance is a change of the appearance for everybody. What somebody
// chooses for the own pages is no matter of the audit log.
const ActionAppearance Action = "setting.appearance"

// settingAppearance is the key of OrganisationAppearance in the settings.
const settingAppearance = "appearance.organisation"

// StylesheetPath is where the stylesheet of the organisation is.
const StylesheetPath = "/appearance/"

// AppearanceService implements Appearances.
type AppearanceService struct {
	UnimplementedAppearances
	store Store
	now   func() time.Time

	mu    sync.Mutex
	sheet struct{ colour, text, file string }
}

// NewAppearanceService makes the service. now may be nil.
func NewAppearanceService(store Store, now func() time.Time) *AppearanceService {
	return &AppearanceService{store: store, now: clock(now)}
}

// sheetOf makes the stylesheet of a colour once. The name of the file follows
// from the contents, so a browser can keep it for good.
func (s *AppearanceService) sheetOf(colour string) (file, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sheet.colour != colour || s.sheet.text == "" {
		theme, _ := OrganisationTheme(colour)
		s.sheet.colour, s.sheet.text = colour, theme.Stylesheet(PaletteOrganisation)
		sum := sha256.Sum256([]byte(s.sheet.text))
		s.sheet.file = "organisation-" + hex.EncodeToString(sum[:8]) + ".css"
	}
	return s.sheet.file, s.sheet.text
}

func organisation(ctx context.Context, r Reader) (OrganisationAppearance, error) {
	var o OrganisationAppearance
	stored, err := r.Setting(ctx, settingAppearance)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return o, err
	}
	if err == nil {
		if err := json.Unmarshal(stored.Value, &o); err != nil {
			return o, err
		}
	}
	return o, o.Check()
}

// usualStart is the first guess for the view that "/" opens
// (audiences.md 1.2).
func usualStart(p Principal, ownsMachines bool) StartView {
	switch {
	case ownsMachines, p.Roles.Has(RoleContributor) && !p.Roles.Has(RoleOperator):
		return StartWork
	case p.Roles.Has(RoleAdmin):
		return StartProgramme
	case p.Roles.HasAny(RoleOperator, RoleReviewer):
		return StartSecurity
	case p.Roles.Has(RoleAuditor):
		return StartAudit
	}
	return StartManagement
}

func (s *AppearanceService) State(ctx context.Context, p Principal) (AppearanceState, error) {
	return query(ctx, s.store, func(ctx context.Context, r Reader) (AppearanceState, error) { return s.state(ctx, r, p) })
}

func (s *AppearanceService) state(ctx context.Context, r Reader, p Principal) (AppearanceState, error) {
	var out AppearanceState
	o, err := organisation(ctx, r)
	if err != nil {
		return out, err
	}
	owns := false
	if p.UserID != "" {
		if out.Own, err = r.Appearance(ctx, p.UserID); err != nil {
			return out, err
		}
		if owns, err = r.OwnsMachines(ctx, p.UserID); err != nil {
			return out, err
		}
	}
	out.Usual = Appearance{Palette: o.Palette, Mode: o.Mode, Density: DensityComfortable, Start: usualStart(p, owns)}
	out.Palettes = slices.DeleteFunc(Palettes(), func(x Palette) bool {
		return x == PaletteOrganisation && o.Colour == "" || o.Fixed && x != o.Palette && x != PaletteContrast
	})
	if o.Colour != "" {
		file, _ := s.sheetOf(o.Colour)
		out.Name, out.Stylesheet = o.Name, StylesheetPath+file
		if out.Name == "" {
			out.Name = "Your organisation"
		}
	}
	out.Shown = out.Own
	// A theme that somebody chose can be gone: the admin took the colour away or
	// fixed another one.
	if !slices.Contains(out.Palettes, out.Shown.Palette) {
		out.Shown.Palette = out.Usual.Palette
	}
	if out.Shown.Mode == "" {
		out.Shown.Mode = out.Usual.Mode
	}
	if out.Shown.Density == "" {
		out.Shown.Density = out.Usual.Density
	}
	if out.Shown.Start == "" {
		out.Shown.Start = out.Usual.Start
	}
	return out, nil
}

func (s *AppearanceService) Choose(ctx context.Context, p Principal, in AppearanceChange) (AppearanceState, error) {
	if err := p.Require(RoleViewer); err != nil {
		return AppearanceState{}, err
	}
	if p.UserID == "" {
		return AppearanceState{}, &Error{Code: CodeForbidden, Message: "Only a user has an appearance."}
	}
	var out AppearanceState
	err := s.store.Update(ctx, func(tx Tx) error {
		was, err := s.state(ctx, tx, p)
		if err != nil {
			return err
		}
		a := was.Own
		var problems Problems
		if x := in.Palette; x != nil {
			if a.Palette = *x; *x != "" && !slices.Contains(was.Palettes, *x) {
				problems.Addf("palette", "This theme cannot be chosen here: %q.", Visible(string(*x), 40))
			}
		}
		if x := in.Mode; x != nil {
			if a.Mode = *x; *x != "" && !slices.Contains(Modes(), *x) {
				problems.Addf("mode", "The mode is system, light or dark.")
			}
		}
		if x := in.Density; x != nil {
			if a.Density = *x; *x != "" && !slices.Contains(Densities(), *x) {
				problems.Addf("density", "Rows are comfortable or compact.")
			}
		}
		if x := in.Start; x != nil {
			if a.Start = *x; *x != "" && !slices.Contains(StartViews(), *x) {
				problems.Addf("start", "The start view is %s.", join(StartViews()))
			}
		}
		if in.Patterns != nil {
			a.Patterns = *in.Patterns
		}
		if err := problems.Err(); err != nil {
			return err
		}
		if err := tx.SaveAppearance(ctx, p.UserID, a); err != nil {
			return err
		}
		out, err = s.state(ctx, tx, p)
		return err
	})
	return out, err
}

func (s *AppearanceService) Organisation(ctx context.Context, p Principal) (OrganisationAppearance, error) {
	if err := p.Require(RoleViewer); err != nil {
		return OrganisationAppearance{}, err
	}
	return query(ctx, s.store, organisation)
}

func (s *AppearanceService) SetOrganisation(ctx context.Context, p Principal, in OrganisationAppearance) (OrganisationAppearance, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return in, err
	}
	if err := in.Check(); err != nil {
		return in, err
	}
	now := s.now()
	in.UpdatedAt, in.UpdatedBy = now, p.Actor()
	value, err := json.Marshal(in)
	if err != nil {
		return in, err
	}
	return in, s.store.Update(ctx, func(tx Tx) error {
		if err := tx.SetSetting(ctx, Setting{Key: settingAppearance, Value: value, UpdatedAt: now, UpdatedBy: p.Actor()}); err != nil {
			return err
		}
		e := p.Entry(now, ActionAppearance, Object{Kind: "setting", ID: settingAppearance, Name: "Appearance"})
		e.Details = map[string]string{"colour": in.Colour, "theme": string(in.Palette), "mode": string(in.Mode), "fixed": yesNo(in.Fixed)}
		return tx.AddAudit(ctx, e)
	})
}

func (s *AppearanceService) CheckColour(_ context.Context, p Principal, colour string) (ColourCheck, error) {
	if err := p.Require(RoleAdmin); err != nil {
		return ColourCheck{}, err
	}
	c, err := ParseColour(colour)
	if err != nil {
		return ColourCheck{}, err
	}
	_, check := OrganisationTheme(c)
	return check, nil
}

func (s *AppearanceService) Stylesheet(ctx context.Context, file string) (string, error) {
	gone := NotFoundf("This stylesheet does not exist, or no longer.")
	o, err := query(ctx, s.store, organisation)
	if err != nil {
		return "", err
	}
	if o.Colour == "" {
		return "", gone
	}
	if name, text := s.sheetOf(o.Colour); name == file {
		return text, nil
	}
	return "", gone
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// join writes a list of words for a message: "a, b or c".
func join[T ~string](list []T) string {
	words := make([]string, len(list))
	for i, x := range list {
		words[i] = string(x)
	}
	if len(words) < 2 {
		return strings.Join(words, "")
	}
	return strings.Join(words[:len(words)-1], ", ") + " or " + words[len(words)-1]
}
