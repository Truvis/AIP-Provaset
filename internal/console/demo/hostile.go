package demo

import (
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// Hostile is a text as a machine under attack would send it: markup, an end
// of an attribute, a template action, a change of the writing direction, a
// colour for a terminal. A page has to show it as text.
const Hostile = "\"'><img src=x onerror=alert(1)><script>alert(1)</script>{{.}}\u202e\x1b[31m"

// HostileLink is a link that a browser would run.
const HostileLink = "javascript:alert(1)//"

// makeHostile puts Hostile into every text that comes from a machine, from
// the content, from a file that somebody imported or from a person.
func (w *World) makeHostile() {
	for i, m := range w.machines {
		if i%2 == 1 {
			continue // the other half stays readable
		}
		m.Name += Hostile
		m.OS += Hostile
		m.Owner += Hostile
		m.raw += Hostile
		if m.LastError != "" {
			m.LastError += Hostile
		}
		m.Tags = append(m.Tags, "tag"+Hostile)
		m.Target += Hostile
		for k := range m.unknown {
			m.unknown[k].Reason += Hostile
		}
	}
	for _, f := range w.findings {
		f.Title += Hostile
		f.InstalledVersion += Hostile
		f.Work.Note += Hostile
		f.Work.TicketURL = HostileLink
		f.NotCheckedReason += Hostile
		if m := f.machine; m != nil {
			f.Machine.Name, f.OS = m.Name, m.OS
			if f.Owner != "" {
				f.Owner = m.Owner
			}
		}
		for i := range f.events {
			f.events[i].Reason += Hostile
			if f.events[i].By.Name != "" {
				f.events[i].By.Name += Hostile
			}
		}
		if r := f.result; r != nil {
			c := *r
			c.Title, c.Notes = f.Title, append([]string{Hostile}, c.Notes...)
			c.InstalledVersion = f.InstalledVersion
			c.Evidence = nil
			for _, e := range r.Evidence {
				if s, ok := e.Value.(string); ok {
					e.Value = s + Hostile
				}
				c.Evidence = append(c.Evidence, e)
			}
			c.References = append([]model.Reference{{URL: HostileLink, Kind: Hostile}}, r.References...)
			f.result = &c
		}
	}
	for _, x := range w.exceptions {
		x.Reason += Hostile
		x.TicketURL = HostileLink
	}
	for i := range w.reports {
		w.reports[i].Definition.Title += Hostile
	}
	w.makeOfficeHostile()
	w.filters = append(w.filters, core.SavedFilter{ID: ID("filter", "hostile"), Page: core.FilterFindings, Name: "f" + Hostile, Query: "kev=true", Shared: true, Dashboard: true})
}
