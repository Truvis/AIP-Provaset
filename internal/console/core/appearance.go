package core

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Palette is a colour theme (CONSOLE_NEXT.md N2). It is the value of the
// attribute data-palette of a page.
type Palette string

const (
	PaletteHarbour  Palette = "harbour"
	PaletteCobalt   Palette = "cobalt"
	PaletteSpruce   Palette = "spruce"
	PaletteMulberry Palette = "mulberry"
	PaletteKiln     Palette = "kiln"
	PaletteGraphite Palette = "graphite"
	PaletteContrast Palette = "contrast"
)

// Palettes returns every theme in the order of the page, that of the
// organisation last. It is there only when an admin has set a colour.
func Palettes() []Palette {
	return []Palette{PaletteHarbour, PaletteCobalt, PaletteSpruce, PaletteMulberry, PaletteKiln, PaletteGraphite, PaletteContrast, PaletteOrganisation}
}

// Mode is light, dark, or what the device asks for.
type Mode string

const (
	ModeSystem Mode = "system"
	ModeLight  Mode = "light"
	ModeDark   Mode = "dark"
)

// Modes returns every mode.
func Modes() []Mode { return []Mode{ModeSystem, ModeLight, ModeDark} }

// Density is the height of rows.
type Density string

const (
	DensityComfortable Density = "comfortable"
	DensityCompact     Density = "compact"
)

// Densities returns every density.
func Densities() []Density { return []Density{DensityComfortable, DensityCompact} }

// Appearance is how pages look for one person. "" in a stored one means "as the
// organisation has it".
type Appearance struct {
	Palette Palette `json:"palette,omitempty"`
	Mode    Mode    `json:"mode,omitempty"`
	Density Density `json:"density,omitempty"`
	// Patterns draws bars with a pattern next to the colour.
	Patterns bool `json:"patterns,omitempty"`
	// Start is the view that "/" opens.
	Start StartView `json:"start,omitempty"`
}

// AppearanceChange is what a person changes. A nil field stays as it is, and a
// pointer to "" goes back to the default.
type AppearanceChange struct {
	Palette  *Palette   `json:"palette,omitempty"`
	Mode     *Mode      `json:"mode,omitempty"`
	Density  *Density   `json:"density,omitempty"`
	Patterns *bool      `json:"patterns,omitempty"`
	Start    *StartView `json:"start,omitempty"`
}

// OrganisationAppearance is what an admin sets for everybody.
type OrganisationAppearance struct {
	// Name is the name of the theme with the colour, for example that of the
	// organisation. Colour is "#rrggbb", "" for none.
	Name   string `json:"name,omitempty"`
	Colour string `json:"colour,omitempty"`
	// Palette and Mode are what somebody gets who has chosen nothing.
	Palette Palette `json:"palette,omitempty"`
	Mode    Mode    `json:"mode,omitempty"`
	// Fixed gives everybody Palette. High contrast can always be chosen: some
	// people need it. Mode, rows and the start view stay a choice of the person.
	Fixed bool `json:"fixed,omitempty"`
	// UpdatedAt and UpdatedBy are filled by the console.
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy Actor     `json:"updated_by,omitzero"`
}

// MaxThemeName is the longest name of the theme of an organisation.
const MaxThemeName = 40

// Check trims the input and fills the defaults.
func (o *OrganisationAppearance) Check() error {
	var p Problems
	if o.Name = strings.TrimSpace(o.Name); utf8.RuneCountInString(o.Name) > MaxThemeName || Visible(o.Name, 0) != o.Name {
		p.Addf("name", "The name is one line of at most %d visible characters.", MaxThemeName)
	}
	if o.Colour != "" {
		c, err := ParseColour(o.Colour)
		p.Add(err)
		o.Colour = c
	}
	if o.Palette == "" {
		o.Palette = PaletteHarbour
	}
	if o.Mode == "" {
		o.Mode = ModeSystem
	}
	switch {
	case !slices.Contains(Palettes(), o.Palette):
		p.Addf("palette", "There is no theme %q.", Visible(string(o.Palette), 40))
	case o.Palette == PaletteOrganisation && o.Colour == "":
		p.Addf("palette", "Set the colour of the organisation first.")
	}
	if !slices.Contains(Modes(), o.Mode) {
		p.Addf("mode", "The mode is system, light or dark.")
	}
	return p.Err()
}

// AppearanceState is everything the frame of a page needs. The server writes it
// into the page, so nothing flashes.
type AppearanceState struct {
	// Shown is what counts: no field of it is empty.
	Shown Appearance `json:"shown"`
	// Own is what the person has chosen, Usual what the person would get
	// without that.
	Own   Appearance `json:"own"`
	Usual Appearance `json:"usual"`
	// Palettes are those that the person can choose.
	Palettes []Palette `json:"palettes"`
	// Name is that of the theme of the organisation, Stylesheet the address of
	// it. Both are "" without a colour. A page links to it only when Shown has
	// that theme, and the page of the appearance always.
	Name       string `json:"name,omitempty"`
	Stylesheet string `json:"stylesheet,omitempty"`
}

// Appearances keeps the appearance of the pages. internal/console/core
// implements it.
//
//console:service
type Appearances interface {
	// State is asked for by every page, also by the login and by those of a
	// user who has to set a password first. It never refuses: without a user
	// it has the defaults of the organisation.
	State(ctx context.Context, p Principal) (AppearanceState, error)
	// Choose changes what the person has chosen. It needs viewer.
	Choose(ctx context.Context, p Principal, in AppearanceChange) (AppearanceState, error)
	// Organisation needs viewer, SetOrganisation and CheckColour need admin.
	Organisation(ctx context.Context, p Principal) (OrganisationAppearance, error)
	SetOrganisation(ctx context.Context, p Principal, in OrganisationAppearance) (OrganisationAppearance, error)
	// CheckColour says what a colour would do, before it is stored.
	CheckColour(ctx context.Context, p Principal, colour string) (ColourCheck, error)
	// Stylesheet is the file behind AppearanceState.Stylesheet, by the last
	// part of its address. It holds nothing but colours and needs no session.
	Stylesheet(ctx context.Context, file string) (string, error)
}

// VisitGap ends a visit: somebody who comes back after a longer pause sees
// what is new since the visit before.
const VisitGap = 30 * time.Minute

// PersonReader reads what belongs to one user next to the account.
type PersonReader interface {
	// Appearance is what a user has chosen, empty for nothing.
	Appearance(ctx context.Context, userID string) (Appearance, error)
	// LastVisit is the end of the visit before the present one, zero for the
	// first visit.
	LastVisit(ctx context.Context, userID string) (time.Time, error)
}

// PersonWriter changes it.
type PersonWriter interface {
	SaveAppearance(ctx context.Context, userID string, a Appearance) error
	// TouchVisit says that the user is here. The service of the sessions calls
	// it together with TouchSession.
	TouchVisit(ctx context.Context, userID string, now time.Time) error
}
