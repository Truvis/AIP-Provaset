package rows

import (
	"bytes"
	"maps"

	"provaset/internal/blocks"
	"provaset/internal/model"
	"provaset/internal/windows"
)

// usable returns the rows files that are in use, with the kind of version data each one is.
func (d *Data) usable(yield func(model.DataKind, *Loaded) bool) {
	if d == nil {
		return
	}
	for i := range d.loaded {
		if l := &d.loaded[i]; l.File != nil && l.File.Entry.Kind == model.BundleRows && !yield(model.DataKindOf(l.File.Entry.Distro, l.File.Entry.Feed), l) {
			return
		}
	}
}

// HasKind reports whether the content has any rows of a kind.
func (d *Data) HasKind(kind model.DataKind) bool {
	for k := range d.usable {
		if k == kind {
			return true
		}
	}
	return false
}

// Listed is how many flaws CISA's list of attacked flaws has in this content, 0 without the list.
func (d *Data) Listed() int {
	if d == nil {
		return 0
	}
	return len(d.kev)
}

// Kinds says for every kind what the content holds, also for one that it lacks. It opens
// every file that is about something else than packages, so a caller keeps the result.
func (d *Data) Kinds() []model.DataKindState {
	at, attacked := map[model.DataKind]*model.DataKindState{}, map[model.DataKind]map[ID]struct{}{}
	var out []model.DataKindState
	for _, kind := range model.DataKinds() {
		out = append(out, model.DataKindState{Kind: kind, Words: kind.Words()})
		attacked[kind] = map[ID]struct{}{}
	}
	for i := range out {
		at[out[i].Kind] = &out[i]
	}
	note := func(kind model.DataKind, ids []ID) {
		for _, id := range ids {
			if _, listed := d.kev[id]; listed {
				attacked[kind][id] = struct{}{}
			}
		}
	}
	for kind, l := range d.usable {
		s, e := at[kind], l.File.Entry
		s.Files++
		s.Statements += l.File.Rows
		if s.Oldest.IsZero() || e.FeedTime.Before(s.Oldest) {
			s.Oldest = e.FeedTime
		}
		if e.FeedTime.After(s.Newest) {
			s.Newest = e.FeedTime
		}
		if l.File.other != nil {
			note(kind, l.File.other.affected())
		}
	}
	if d != nil {
		for ids := range maps.Values(d.known) {
			note(model.DataLinux, ids)
		}
	}
	for i := range out {
		out[i].Attacked = len(attacked[out[i].Kind])
	}
	return out
}

// affected returns the flaws that a file calls affected in some version. One can stand there
// more than once.
func (o *other) affected() []ID {
	if o.makers != nil {
		return o.makers.Affected()
	}
	return openWindows(o.windows).Affected()
}

// openWindows reads a file about Windows again that was checked when it was loaded.
func openWindows(kept *blocks.Blocks) *windows.File {
	var raw bytes.Buffer
	for i := range kept.Len() {
		blocks.Each(kept.Open(i), func(_, line []byte) {
			raw.Write(line)
			raw.WriteByte('\n')
		})
	}
	f, err := windows.Parse(raw.Bytes())
	if err != nil {
		panic("rows: a file that was checked cannot be read again: " + err.Error())
	}
	return f
}
