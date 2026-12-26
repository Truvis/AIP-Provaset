package web

import (
	"cmp"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// How the pages look: what a person has chosen, and what an admin has set for
// everybody. The menu in the head of each page has the first three choices too
// (lookSave in frame.go).

// PaletteChoice is one theme in a form.
type PaletteChoice struct {
	Choice
	Palette core.Palette
}

func paletteChoices(form *Form, l Look, list []core.Palette) []PaletteChoice {
	var out []PaletteChoice
	for _, p := range list {
		out = append(out, PaletteChoice{form.Choice("palette", string(p), l.PaletteName(p), "", false), p})
	}
	return out
}

// lookPills are the choices of one line whose effect a script shows at once. Set
// is the attribute of <html> that it changes.
type lookPills struct {
	Legend, Set string
	Items       []Choice
}

func modePills(form *Form, legend string) lookPills {
	return lookPills{legend, "theme", []Choice{form.Choice("mode", string(core.ModeSystem), "As the system", "", true), form.Choice("mode", string(core.ModeLight), "Light", "", false), form.Choice("mode", string(core.ModeDark), "Dark", "", false)}}
}

// appearancePage is the data of pages/appearance.html.
type appearancePage struct {
	Form     *Form
	Palettes []PaletteChoice
	// Fixed is set when an admin has chosen the colours for everybody.
	Fixed          bool
	Modes, Density lookPills
	Starts         []Choice
}

// startViewText says what a start view has first.
var startViewText = map[core.StartView][2]string{
	core.StartManagement: {"Management", "The answer in words, what to decide, the trend"},
	core.StartProgramme:  {"Programme", "What is late and who has it"},
	core.StartSecurity:   {"Security", "The board, what is new, what attackers use"},
	core.StartWork:       {"My work", "Updates of your team with the command and the date"},
	core.StartAudit:      {"Audit", "Population, coverage, own policy, proof"},
}

// whyStart says which view somebody gets who has chosen none, and why.
func whyStart(p core.Principal, usual core.StartView) string {
	role := ""
	for _, x := range []core.Role{core.RoleAdmin, core.RoleOperator, core.RoleReviewer, core.RoleAuditor, core.RoleContributor, core.RoleViewer} {
		if role == "" && slices.Contains(p.Roles, x) {
			role = string(x)
		}
	}
	why := "because you are " + map[bool]string{true: "an ", false: "a "}[strings.ContainsRune("ao", rune(cmp.Or(role, "x")[0]))] + role
	if usual == core.StartWork && role != string(core.RoleContributor) {
		why = "because your team has machines"
	}
	return startViewText[usual][0] + ", " + why
}

func (s *Server) appearance(w http.ResponseWriter, r *Request) error {
	state, err := s.opts.Services.Appearances.State(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	x := state.Shown
	form := NewForm(url.Values{"palette": {string(x.Palette)}, "mode": {string(x.Mode)}, "density": {string(x.Density)}, "start": {string(state.Own.Start)}})
	l := Look{Name: state.Name}
	page := appearancePage{Form: form, Palettes: paletteChoices(form, l, state.Palettes), Fixed: len(state.Palettes) <= 2, Modes: modePills(form, "Light or dark"),
		Density: lookPills{"Rows", "density", []Choice{form.Choice("density", string(core.DensityComfortable), "Roomy", "", true), form.Choice("density", string(core.DensityCompact), "Compact", "", false)}}}
	page.Starts = append(page.Starts, form.Choice("start", "", "As my role", whyStart(r.Principal, state.Usual.Start), true))
	for _, v := range core.StartViews() {
		page.Starts = append(page.Starts, form.Choice("start", string(v), startViewText[v][0], startViewText[v][1], false))
	}
	return s.Render(w, r, http.StatusOK, "appearance", "Appearance", page)
}

// organisationPage is the data of pages/look-org.html.
type organisationPage struct {
	Form     *Form
	Fields   map[string]Field
	Palettes []PaletteChoice
	// PaletteError stands above the themes.
	PaletteError string
	Modes        lookPills
	May          Choice
	// Colour is set when there is one to show. Sheet is the style sheet of a
	// colour that is not stored yet, "" for the stored one.
	Colour bool
	Sheet  string
	Note   *Note
	// Shown is set after "Show the colour": nothing was stored.
	Shown bool
}

const colourPath = "/settings/appearance/colour/"

func (s *Server) organisationLook(w http.ResponseWriter, r *Request) error {
	o, err := s.opts.Services.Appearances.Organisation(r.Context(), r.Principal)
	if err != nil {
		return err
	}
	return s.organisationForm(w, r, http.StatusOK, NewForm(organisationValues(o)).Stored(organisationValues(o), organisationShared(o)), o.Colour, false)
}

func organisationValues(o core.OrganisationAppearance) url.Values {
	v := url.Values{"ocol": {o.Colour}, "oname": {o.Name}, "palette": {string(o.Palette)}, "mode": {string(o.Mode)}}
	if !o.Fixed {
		v.Set("may", "1")
	}
	return v
}

func organisationShared(o core.OrganisationAppearance) []Shared {
	return []Shared{{Key: "ocol", Words: "the colour"}, {Key: "oname", Words: "the name"}, {Key: "palette", ID: "palettes", Words: "the theme", Now: Look{Name: core.Visible(o.Name, core.MaxThemeName)}.PaletteName(o.Palette)}, {Key: "mode", Words: "light or dark"},
		{Key: "may", Words: "whether people may choose", Box: true, Now: map[bool]string{true: "no", false: "yes"}[o.Fixed]}}
}

// colourSays is what the console does with a colour.
func colourSays(c core.ColourCheck) string {
	text := "Links and buttons get it too."
	switch c.Near {
	case core.NearExposed:
		text = "This colour is near to the red of an exposed finding. So links and buttons keep the blue of Harbour, and only the frame has it."
	case core.NearUnknown:
		text = "This colour is near to the amber of what nobody knows. So links and buttons keep the blue of Harbour, and only the frame has it."
	}
	if c.Darkened {
		text += " White text could not be read on it, so the frame is darker: " + c.Frame + "."
	}
	return text + " White text on the frame has " + oneDecimal(c.WhiteText) + " to 1."
}

// organisationForm shows the look for everybody. stored is the colour that is in
// use now.
func (s *Server) organisationForm(w http.ResponseWriter, r *Request, status int, form *Form, stored string, shown bool) error {
	form.Name("ocol", "colour", "the colour")
	form.Name("palettes", "palette", "the theme")
	form.Name("oname", "name", "the name")
	page := organisationPage{Form: form, PaletteError: form.Error("palettes"), Modes: modePills(form, "Light or dark"), Shown: shown,
		May: form.Choice("may", "1", "People may choose their own colours", "High contrast can always be chosen, also when this is off", false),
		Fields: fieldsOf(form, Field{ID: "ocol", Label: "Colour, as #rrggbb", InputClass: "mono short", Plain: true, MaxLength: 7, Autocomplete: "off"},
			Field{ID: "oname", Label: "Name of the organisation", InputClass: "mid2", MaxLength: core.MaxThemeName, Autocomplete: "off", Hint: "The theme with your colour has this name. Whoever finds the address of the console can read it."})}
	page.May.Many = true
	palettes := core.Palettes()
	if colour := form.Get("ocol"); colour != "" && form.Error("ocol") == "" {
		c, err := s.opts.Services.Appearances.CheckColour(r.Context(), r.Principal, colour)
		if err != nil {
			return err
		}
		page.Colour, page.Note = true, &Note{Icon: "bright", Text: colourSays(c), Fact: true}
		if c.Colour != stored {
			page.Sheet = colourPath + strings.TrimPrefix(c.Colour, "#") + ".css"
		}
	} else {
		palettes = slices.DeleteFunc(palettes, func(p core.Palette) bool { return p == core.PaletteOrganisation })
	}
	page.Palettes = paletteChoices(form, Look{Name: core.Visible(form.Get("oname"), core.MaxThemeName)}, palettes)
	return s.Render(w, r, status, "look-org", titleOf(form, "Look of the organisation"), page)
}

func (s *Server) organisationLookSet(w http.ResponseWriter, r *Request) error {
	form, err := FormOf(r)
	if err != nil {
		return err
	}
	ctx, p, looks := r.Context(), r.Principal, s.opts.Services.Appearances
	now, err := looks.Organisation(ctx, p)
	if err != nil {
		return err
	}
	if form.Lead = "Nothing was saved."; !form.Is("do", "show") && !form.Rebase(organisationValues(now), organisationShared(now)) {
		return s.organisationForm(w, r, http.StatusConflict, form, now.Colour, false)
	}
	in := core.OrganisationAppearance{Name: form.Get("oname"), Colour: form.Get("ocol"), Palette: core.Palette(form.Get("palette")), Mode: core.Mode(form.Get("mode")), Fixed: !form.Has("may")}
	if form.Is("do", "show") {
		if form.Lead = "This colour cannot be shown."; in.Colour != "" {
			if _, err := looks.CheckColour(ctx, p, in.Colour); form.Refuse(err) {
				return s.organisationForm(w, r, statusOf(err), form, now.Colour, false)
			} else if err != nil {
				return err
			}
		}
		return s.organisationForm(w, r, http.StatusOK, form, now.Colour, true)
	}
	if in.Colour == "" && in.Palette == core.PaletteOrganisation { // the colour was taken away
		in.Palette = core.PaletteHarbour
	}
	_, err = looks.SetOrganisation(ctx, p, in)
	if form.Refuse(err) {
		return s.organisationForm(w, r, statusOf(err), form, now.Colour, false)
	}
	if err != nil {
		return err
	}
	text := "Everybody who has not chosen gets this."
	if in.Fixed {
		text = "Everybody has these colours now. High contrast can still be chosen."
	}
	return s.Done(w, r, "/settings/appearance", Flash{Lead: "The look is stored.", Text: text})
}

// colourStyle is the theme of a colour that is not stored, for the preview. It
// follows from the address alone.
func (s *Server) colourStyle(w http.ResponseWriter, r *Request) error {
	colour, ok := strings.CutSuffix(r.PathValue("file"), ".css")
	if ok {
		var err error
		if colour, err = core.ParseColour(colour); err != nil {
			ok = false
		}
	}
	if !ok {
		return core.NotFoundf("There is no style sheet of this name.")
	}
	theme, _ := core.OrganisationTheme(colour)
	w.Header().Set("Content-Type", staticTypes[".css"])
	_, err := io.WriteString(w, theme.Stylesheet(core.PaletteOrganisation))
	return ignoreWrite(err)
}
