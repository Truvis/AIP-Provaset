package web

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"provaset/internal/console/core"
)

// How the pages look: what a person has chosen, in the own account, and what an admin has
// set for everybody, in the settings.

// lookForm are the three choices about the look. The script shows a choice at once
// (data-look in script/70_settings.js), and the button stores it for who has none.
type lookForm struct {
	Modes, Colours, Rows []Choice
	// Fixed is set when an admin has chosen the colours for everybody.
	Fixed bool
}

// colours are the ones that somebody can choose, each with the class of its sample. own is
// the colour of the organisation, which no style sheet of a page knows before it is chosen.
func colours(form *Form, l Look, list []core.Palette, own string) []Choice {
	var out []Choice
	for _, p := range offered(list) {
		c := form.Choice("palette", string(p), l.PaletteName(p), "", false)
		if c.Text = accents[p][0]; p == core.PaletteOrganisation {
			c.End = own
		}
		out = append(out, c)
	}
	return out
}

func modes(form *Form) []Choice {
	return []Choice{form.Choice("mode", string(core.ModeLight), "Light", "", false), form.Choice("mode", string(core.ModeDark), "Dark", "dk", false), form.Choice("mode", string(core.ModeSystem), "Same as computer", "sp", true)}
}

// asShown is the colour that stands for a stored one: two of before look like the usual one.
func asShown(p core.Palette) core.Palette {
	if p == core.PaletteCobalt || p == core.PaletteMulberry {
		return core.PaletteHarbour
	}
	return p
}

func newLookForm(state core.AppearanceState, own string) lookForm {
	x := state.Shown
	form := NewForm(url.Values{"palette": {string(asShown(x.Palette))}, "mode": {string(x.Mode)}, "density": {string(x.Density)}})
	return lookForm{Modes: modes(form), Colours: colours(form, Look{Name: core.Visible(state.Name, core.MaxThemeName)}, state.Palettes, own), Fixed: len(state.Palettes) <= 2,
		Rows: []Choice{form.Choice("density", string(core.DensityComfortable), "Roomy", "roomy", true), form.Choice("density", string(core.DensityCompact), "Compact", "compact", false)}}
}

// organisationPage is the data of settings-look.html.
type organisationPage struct {
	Form   *Form
	Fields map[string]Field
	Look   lookForm
	// ColourError stands above the colours.
	ColourError string
	May         Choice
	// Sheet is the style sheet of a colour that is not stored yet, "" for the stored one.
	// Note says what the console makes of it.
	Sheet, Note string
	Own         bool // the organisation has a colour
	// Shown is set after "Show it": nothing was stored.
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
	v := url.Values{"ocol": {o.Colour}, "oname": {o.Name}, "palette": {string(asShown(o.Palette))}, "mode": {string(o.Mode)}}
	if !o.Fixed {
		v.Set("may", "1")
	}
	return v
}

func organisationShared(o core.OrganisationAppearance) []Shared {
	return []Shared{{Key: "ocol", Words: "the own colour"}, {Key: "oname", Words: "the name"}, {Key: "palette", ID: "palettes", Words: "the colour", Now: Look{Name: core.Visible(o.Name, core.MaxThemeName)}.PaletteName(o.Palette)}, {Key: "mode", Words: "light or dark"},
		{Key: "may", Words: "whether people may choose", Box: true, Now: map[bool]string{true: "no", false: "yes"}[o.Fixed]}}
}

// colourSays is what the console does with a colour.
func colourSays(c core.ColourCheck) string {
	text := ""
	switch c.Near {
	case core.NearExposed:
		text = "It is near to the red of a critical severity, so buttons and links stay blue."
	case core.NearUnknown:
		text = "It is near to the yellow of a medium severity, so buttons and links stay blue."
	}
	if c.Darkened {
		text += " White text could not be read on it, so " + c.Frame + " is used."
	}
	return strings.TrimSpace(text)
}

// organisationForm shows the look for everybody. stored is the colour that is in use now.
func (s *Server) organisationForm(w http.ResponseWriter, r *Request, status int, form *Form, stored string, shown bool) error {
	form.Name("ocol", "colour", "the colour")
	form.Name("palettes", "palette", "the theme")
	form.Name("oname", "name", "the name")
	page := organisationPage{Form: form, ColourError: form.Error("palettes"), Shown: shown,
		May: form.Choice("may", "1", "People may choose their own colour", "High contrast can always be chosen", false),
		Fields: fieldsOf(form, Field{ID: "ocol", Label: "Own colour", InputClass: "mono", Plain: true, MaxLength: 7, Placeholder: "#1d5b3a", Autocomplete: "off"},
			Field{ID: "oname", Label: "Its name", MaxLength: core.MaxThemeName, Autocomplete: "off"})}
	page.May.Many = true
	palettes := core.Palettes()
	if colour := form.Get("ocol"); colour != "" && form.Error("ocol") == "" {
		c, err := s.opts.Services.Appearances.CheckColour(r.Context(), r.Principal, colour)
		if err != nil {
			return err
		}
		page.Own, page.Note = true, colourSays(c)
		if c.Colour != stored {
			page.Sheet = colourPath + strings.TrimPrefix(c.Colour, "#") + ".css"
		}
	} else {
		palettes = slices.DeleteFunc(palettes, func(p core.Palette) bool { return p == core.PaletteOrganisation })
	}
	page.Look = lookForm{Modes: modes(form), Colours: colours(form, Look{Name: core.Visible(form.Get("oname"), core.MaxThemeName)}, palettes, form.Get("ocol"))}
	return s.Render(w, r, status, "settings-look", titleOf(form, "Appearance"), page)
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
		text = "Everybody has this colour now."
	}
	return s.Done(w, r, "/settings/appearance", Flash{Lead: "Saved", Text: text})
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
