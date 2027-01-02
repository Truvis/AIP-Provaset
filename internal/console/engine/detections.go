package engine

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"provaset/internal/console/core"
	"provaset/internal/content"
	"provaset/internal/eval"
	"provaset/internal/model"
	"provaset/internal/origin"
	"provaset/internal/rows"
)

// searchList is every detection of a content set and every flaw that only its
// version data has, one entry for each id. It is made here, on the machine of
// the customer, from the detections, the catalogue and the bundles
// (docs/CONTENT_LAYOUT.md section 6), and never changed.
type searchList struct {
	// entries have the newest id first.
	entries []searchEntry
	byID    map[string]int
	// platforms, packages, products, groups, types and tags are the names that
	// the entries count into. Each list is sorted.
	platforms, packages, products, groups, types, tags []string
	files                                              []rows.ListedFile
	words                                              *content.Words
	// through has the detection that answers for a CVE among its aliases.
	through map[string]string
}

// searchEntry is one id. There are sixty thousand and more, so it holds
// numbers and not texts.
type searchEntry struct {
	id, title string
	// det is the detection, nil for a flaw of the version data.
	det *model.Detection
	// automatic is set for one from the part that may only add.
	automatic bool
	severity  model.Level
	kev       bool
	what      int16 // place in types, -1 for none
	tags      []uint16
	products  []uint16
	groups    []uint16
	releases  []uint16
	packages  []uint32
	// files are the places in searchList.files whose feed names the flaw.
	files []uint16
	// text is what a search looks into, in lower case, next to the names of
	// the packages.
	text string
	// approved is who approved the batches behind it, for version data.
	approved string
	// through is the detection that answers for the CVE under an alias.
	through string
}

// numbered collects names and gives out their places. The places are those of
// the sorted list once sort has run.
type numbered struct {
	places map[string]int
}

func (n *numbered) add(names ...string) {
	if n.places == nil {
		n.places = map[string]int{}
	}
	for _, s := range names {
		n.places[s] = 0
	}
}

func (n *numbered) sort() []string {
	names := slices.Sorted(maps.Keys(n.places))
	for i, s := range names {
		n.places[s] = i
	}
	return names
}

func places[T ~uint16 | ~uint32](n *numbered, names []string) []T {
	if len(names) == 0 {
		return nil
	}
	out := make([]T, 0, len(names))
	for _, s := range names {
		if i, known := n.places[s]; known { // the place of another name would be a lie
			out = append(out, T(i))
		}
	}
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
}

// place is the one of a single name, -1 when nobody has added it.
func (n *numbered) place(name string) int16 {
	if i, known := n.places[name]; known {
		return int16(i)
	}
	return -1
}

const typeVersion = "version"

// newSearchList builds the list. With the data of all feeds that takes one to
// two seconds, so it is done once for a set and not while somebody waits for
// the content.
func newSearchList(a *activeSet) *searchList {
	listing := a.set.Rows.Listing()
	l := &searchList{byID: map[string]int{}, files: listing.Files, packages: listing.Packages}
	sorted := map[string]content.CatalogueEntry{}
	if a.catalogue != nil {
		l.words = &a.catalogue.Words
		for _, e := range a.catalogue.Entries {
			sorted[e.ID] = e
		}
	}
	// The product of each package. A package can hold only one.
	productOf := make([]string, len(listing.Packages))
	if l.words != nil {
		for i, name := range listing.Packages {
			productOf[i] = l.words.ProductOf(name)
		}
	}
	release := make([]string, len(listing.Files))
	approved := make([]string, len(listing.Files))
	for i, f := range listing.Files {
		release[i] = strings.TrimSpace(f.Distro + " " + f.Release)
	}
	for _, b := range a.bundles {
		if b.Kind == model.BundleRows {
			if i := slices.Index(release, strings.TrimSpace(b.Distro+" "+b.Release)); i >= 0 {
				approved[i] = b.ApprovedBy
			}
		}
	}
	groupsOf := func(products []string) []string {
		var out []string
		if l.words != nil {
			for _, p := range products {
				if g := l.words.Products[p].Group; g != "" {
					out = append(out, g)
				}
			}
		}
		return out
	}

	// Names first, so that every place is known when the entries are made.
	var platforms, products, groups, types, tags, packages numbered
	platforms.add(release...)
	packages.add(listing.Packages...)
	for _, p := range productOf {
		if p != "" {
			products.add(p)
			groups.add(groupsOf([]string{p})...)
		}
	}
	if len(listing.CVEs) > 0 {
		types.add(typeVersion)
	}
	type own struct {
		det                        *model.Detection
		row                        core.DetectionRow
		what                       string
		products, tags, moreInText []string
	}
	owns := map[string]*own{}
	l.through = map[string]string{}
	for i, det := range a.dets {
		o := &own{det: det, row: a.rows[i]}
		if t := det.Taxonomy; t != nil {
			o.what, o.products, o.tags = t.Type, t.Products, t.Tags
		} else if e, ok := sorted[det.ID]; ok {
			o.what, o.products, o.tags = e.Type, e.Products, e.Tags
		}
		o.moreInText = det.Aliases
		owns[det.ID] = o
		for _, id := range det.OtherCVEs() {
			if !a.automatic[det.ID] && l.through[id] == "" { // an automatic one answers for the CVE of its id alone
				l.through[id] = det.ID
			}
		}
		platforms.add(o.row.Platforms...)
		packages.add(o.row.Packages...)
		products.add(o.products...)
		groups.add(groupsOf(o.products)...)
		tags.add(o.tags...)
		if o.what != "" {
			types.add(o.what)
		}
	}
	l.platforms, l.products, l.groups, l.types, l.tags = platforms.sort(), products.sort(), groups.sort(), types.sort(), tags.sort()
	l.packages = packages.sort()

	flaw := func(c rows.ListedCVE) searchEntry {
		e := searchEntry{id: c.ID.String(), severity: model.LevelUnknown, kev: a.set.Rows.Exploited(c.ID), what: types.place(typeVersion), files: c.Files}
		e.title = e.id
		if m, ok := a.set.Rows.MetaOf(c.ID); ok {
			e.title, e.severity = m.Title, m.Severity.Label
		}
		var names, hold []string
		for _, p := range c.Packages {
			names = append(names, listing.Packages[p])
			if productOf[p] != "" {
				hold = append(hold, productOf[p])
			}
		}
		var on, who []string
		for _, f := range c.Files {
			on = append(on, release[f])
			who = append(who, approved[f])
		}
		e.packages, e.products, e.groups, e.releases = places[uint32](&packages, names), places[uint16](&products, hold), places[uint16](&groups, groupsOf(hold)), places[uint16](&platforms, on)
		e.approved = names1(who)
		e.text = strings.ToLower(e.id + "\n" + e.title)
		return e
	}
	study := func(o *own, version *searchEntry) searchEntry {
		e := searchEntry{id: o.det.ID, title: o.det.Title, det: o.det, automatic: a.automatic[o.det.ID], severity: o.det.Severity.Label, kev: a.saysUsed(o.det.ID), what: -1}
		if e.automatic {
			e.title = model.TitleOfUnread(e.id, e.title)
			if version != nil { // the words about the flaw are those of its maker
				e.severity = version.severity
				if version.title != e.id {
					e.title = version.title
				}
			}
		}
		if o.what != "" {
			e.what = types.place(o.what)
		}
		if id, ok := rows.ParseCVE(o.det.ID); ok {
			e.kev = e.kev || a.set.Rows.Exploited(id)
		}
		e.packages, e.products, e.groups = places[uint32](&packages, o.row.Packages), places[uint16](&products, o.products), places[uint16](&groups, groupsOf(o.products))
		e.releases, e.tags = places[uint16](&platforms, o.row.Platforms), places[uint16](&tags, o.tags)
		if version != nil {
			// The rows answer for every package and release that the detection
			// has none for, so the entry can be found by these too.
			e.files = version.files
			e.releases, e.packages = union(e.releases, version.releases), union(e.packages, version.packages)
		}
		e.text = strings.ToLower(strings.Join(append([]string{e.id, e.title}, o.moreInText...), "\n"))
		return e
	}
	l.entries = make([]searchEntry, 0, len(listing.CVEs)+len(owns))
	for _, c := range listing.CVEs {
		e := flaw(c)
		if o := owns[e.id]; o != nil {
			l.entries = append(l.entries, study(o, &e))
			delete(owns, e.id)
			continue
		}
		e.through = l.through[e.id]
		l.entries = append(l.entries, e)
	}
	for _, o := range owns {
		l.entries = append(l.entries, study(o, nil))
	}
	slices.SortFunc(l.entries, func(a, b searchEntry) int { return strings.Compare(b.id, a.id) })
	for i := range l.entries {
		l.byID[l.entries[i].id] = i
	}
	return l
}

// names1 joins different names in the order in which they come first. Names
// that are empty are left out.
func names1(list []string) string {
	var out []string
	for _, s := range list {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

func union[T ~uint16 | ~uint32](a, b []T) []T {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
}

func pick[T ~uint16 | ~uint32](names []string, places []T) []string {
	out := make([]string, len(places))
	for i, p := range places {
		out[i] = names[p]
	}
	return out
}

// row is an entry as a page shows it.
func (l *searchList) row(e *searchEntry, open int) core.DetectionRow {
	r := core.DetectionRow{ID: e.id, Title: e.title, Severity: e.severity, KEV: e.kev, Tier: model.TierT2, Origin: core.OriginFeed, ApprovedBy: e.approved,
		Platforms: pick(l.platforms, e.releases), Packages: pick(l.packages, e.packages), Products: pick(l.products, e.products), Groups: pick(l.groups, e.groups), Tags: pick(l.tags, e.tags), OpenFindings: open, AnsweredBy: e.through}
	if e.what >= 0 {
		r.Type = l.types[e.what]
	}
	if d := e.det; d != nil {
		r.Origin, r.Tier, r.ApprovedBy = core.OriginDetection, d.Validation.Tier, ""
		r.Reviewed, r.ReviewedBy, r.Automatic = d.Provenance.Reviewed(), d.Provenance.ReviewedBy, e.automatic
		r.SaysExploited = e.automatic && d.KEV && !e.kev
		r.Conditions, r.Probe, r.Mitigations = d.Exposure != nil || len(d.Mitigations) > 0, len(d.Probes) > 0, len(d.Mitigations)
	}
	return r
}

// test compiles a filter into a function over the entries. ok is false when
// nothing can match.
func (l *searchList) test(f core.DetectionFilter) (match func(e *searchEntry) bool, ok bool, err error) {
	if f.Severity != "" && !f.Severity.Valid() {
		return nil, false, core.Invalidf("severity", "There is no severity %q.", core.Visible(string(f.Severity), 40))
	}
	ok = true
	place := func(names []string, word string) int {
		if word == "" {
			return -1
		}
		i, found := slices.BinarySearch(names, word)
		ok = ok && found
		return i
	}
	platform, product, group, tag, what := place(l.platforms, f.Platform), place(l.products, f.Product), place(l.groups, f.Group), place(l.tags, f.Tag), place(l.types, f.Type)
	if !ok {
		return nil, false, nil
	}
	has := func(places []uint16, p int) bool {
		if p < 0 {
			return true
		}
		_, found := slices.BinarySearch(places, uint16(p))
		return found
	}
	is := func(want *bool, have bool) bool { return want == nil || *want == have }
	query := strings.ToLower(strings.TrimSpace(f.Query))
	// The names of the packages are looked through once and not once for each
	// of the entries that have them.
	var named map[uint32]bool
	if query != "" {
		named = map[uint32]bool{}
		for i, name := range l.packages {
			if strings.Contains(strings.ToLower(name), query) {
				named[uint32(i)] = true
			}
		}
	}
	return func(e *searchEntry) bool {
		d := e.det
		if !is(f.KEV, e.kev) || f.Severity != "" && e.severity != f.Severity || what >= 0 && int(e.what) != what ||
			!has(e.releases, platform) || !has(e.products, product) || !has(e.groups, group) || !has(e.tags, tag) {
			return false
		}
		switch f.Origin {
		case core.OriginDetection:
			if d == nil {
				return false
			}
		case core.OriginFeed:
			if d != nil {
				return false
			}
		}
		tier := model.TierT2
		if d != nil {
			tier = d.Validation.Tier
		}
		if f.Tier != "" && tier != f.Tier || !is(f.Reviewed, d != nil && d.Provenance.Reviewed()) || !is(f.Probe, d != nil && len(d.Probes) > 0) ||
			!is(f.Conditions, d != nil && (d.Exposure != nil || len(d.Mitigations) > 0)) {
			return false
		}
		return query == "" || strings.Contains(e.text, query) || slices.ContainsFunc(e.packages, func(p uint32) bool { return named[p] })
	}, true, nil
}

// openCounts keeps the number of open findings of every detection until the
// database changes. Reading them again for every page takes longer than the
// search itself.
type openCounts struct {
	mu    sync.Mutex
	known bool
	at    uint64
	n     map[string]int
}

// writes is implemented by a store that counts its changes.
type writes interface{ Writes() uint64 }

func (c *Content) openFindings(ctx context.Context) (map[string]int, error) {
	counter, counts := c.opts.Store.(writes)
	o := &c.open
	o.mu.Lock()
	defer o.mu.Unlock()
	var at uint64
	if counts {
		if at = counter.Writes(); o.known && o.at == at {
			return o.n, nil
		}
	}
	var n map[string]int
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { n, err = r.OpenDetections(ctx); return err }); err != nil {
		return nil, err
	}
	o.known, o.at, o.n = counts, at, n
	return n, nil
}

// found is an entry that a filter leaves, with its open findings.
type found struct {
	at, open int
	hits     bool // a machine has it, also when another detection says so
}

// matches returns the entries that a filter leaves: those with the most open
// findings first, then the newest id.
func (c *Content) matches(ctx context.Context, f core.DetectionFilter) (*searchList, []found, error) {
	a := c.active.Load()
	if a == nil {
		return nil, nil, nil
	}
	l := a.list()
	match, some, err := l.test(f)
	if err != nil || !some {
		return l, nil, err
	}
	open, err := c.openFindings(ctx)
	if err != nil {
		return nil, nil, err
	}
	attacks := c.marker(a)
	var hit, rest []found
	for i := range l.entries {
		if i%4096 == 0 && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		e := &l.entries[i]
		if !match(e) {
			continue
		}
		if f.Attacks != "" && attacks.of(e) != f.Attacks {
			continue
		}
		n := open[e.id]
		hits := n > 0 || e.through != "" && open[e.through] > 0
		if f.Found != nil && *f.Found != hits {
			continue
		}
		// The entries are in the second order already.
		if n > 0 {
			hit = append(hit, found{i, n, hits})
		} else {
			rest = append(rest, found{i, 0, hits})
		}
	}
	slices.SortStableFunc(hit, func(a, b found) int { return cmp.Compare(b.open, a.open) })
	return l, append(hit, rest...), nil
}

// Detections implements core.Content.
func (c *Content) Detections(ctx context.Context, p core.Principal, f core.DetectionFilter, page core.Page) (core.List[core.DetectionRow], error) {
	out := core.List[core.DetectionRow]{Items: []core.DetectionRow{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	l, list, err := c.matches(ctx, f)
	if err != nil {
		return out, err
	}
	start := 0
	if page.Cursor != "" {
		after, err := readDetectionCursor(page.Cursor)
		if err != nil {
			return out, err
		}
		i, same := slices.BinarySearchFunc(list, after, func(x found, after core.DetectionRow) int {
			return cmp.Or(cmp.Compare(after.OpenFindings, x.open), strings.Compare(after.ID, l.entries[x.at].id))
		})
		if start = i; same {
			start++
		}
	}
	end := min(start+page.Size(), len(list))
	if start < end {
		attacks := c.marker(c.active.Load())
		for _, x := range list[start:end] {
			r := l.row(&l.entries[x.at], x.open)
			r.Attacks = attacks.of(&l.entries[x.at])
			out.Items = append(out.Items, r)
		}
	}
	if end < len(list) {
		out.Next = detectionCursor(out.Items[len(out.Items)-1])
	}
	return out, nil
}

// Counts implements core.Content.
func (c *Content) Counts(ctx context.Context, p core.Principal, f core.DetectionFilter) (core.DetectionCounts, error) {
	n := core.DetectionCounts{Platforms: map[string]int{}, Groups: map[string]int{}, Products: map[string]int{}, Types: map[string]int{}, Tags: map[string]int{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return n, err
	}
	l, list, err := c.matches(ctx, f)
	if err != nil || l == nil {
		return n, err
	}
	releases, groups, products, tags, types := make([]int, len(l.platforms)), make([]int, len(l.groups)), make([]int, len(l.products)), make([]int, len(l.tags)), make([]int, len(l.types))
	packages := make([]bool, len(l.packages))
	count := func(into []int, places []uint16) {
		for _, p := range places {
			into[p]++
		}
	}
	hit := map[string]bool{}
	for _, x := range list {
		e := &l.entries[x.at]
		n.All++
		if e.kev {
			n.KEV++
		}
		if d := e.det; d != nil {
			n.Studied++
			for _, y := range []struct {
				is bool
				n  *int
			}{{d.Provenance.Reviewed(), &n.Reviewed}, {d.Exposure != nil || len(d.Mitigations) > 0, &n.Conditions}, {len(d.Probes) > 0, &n.Probe}} {
				if y.is {
					*y.n++
				}
			}
		}
		if x.hits {
			n.Found++
			hit[e.id] = x.open > 0
			if e.through != "" {
				hit[e.through] = true
			}
		}
		if e.what >= 0 {
			types[e.what]++
		}
		count(releases, e.releases)
		count(groups, e.groups)
		count(products, e.products)
		count(tags, e.tags)
		for _, p := range e.packages {
			packages[p] = true
		}
	}
	for _, x := range []struct {
		into   map[string]int
		names  []string
		counts []int
	}{{n.Platforms, l.platforms, releases}, {n.Groups, l.groups, groups}, {n.Products, l.products, products}, {n.Tags, l.tags, tags}, {n.Types, l.types, types}} {
		for i, k := range x.counts {
			if k > 0 {
				x.into[x.names[i]] = k
			}
		}
	}
	for _, used := range packages {
		if used {
			n.Packages++
		}
	}
	if n.Found == 0 {
		return n, nil
	}
	err = c.opts.Store.View(ctx, func(r core.Reader) (err error) {
		n.Machines, err = r.MachinesWith(ctx, func(id string) bool { return hit[id] })
		return err
	})
	return n, err
}

// Words implements core.Content.
func (c *Content) Words(ctx context.Context, p core.Principal) (core.DetectionWords, error) {
	out := core.DetectionWords{Groups: []core.DetectionWord{}, Products: []core.DetectionWord{}, Types: []core.DetectionWord{}, Tags: []core.DetectionWord{}, Platforms: []core.DetectionWord{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	a := c.active.Load()
	if a == nil {
		return out, nil
	}
	return a.words(), nil
}

// makeWords counts the entries of each word once for a set.
func makeWords(l *searchList) core.DetectionWords {
	count := func(n int, of func(e *searchEntry) []uint16) []int {
		out := make([]int, n)
		for i := range l.entries {
			for _, p := range of(&l.entries[i]) {
				out[p]++
			}
		}
		return out
	}
	list := func(names []string, counts []int, label func(string) core.DetectionWord) []core.DetectionWord {
		out := []core.DetectionWord{}
		for i, name := range names {
			w := label(name)
			if w.Word, w.Detections = name, counts[i]; w.Label == "" {
				w.Label = name
			}
			out = append(out, w)
		}
		slices.SortStableFunc(out, func(a, b core.DetectionWord) int {
			return strings.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
		})
		return out
	}
	words := l.words
	if words == nil {
		words = &content.Words{}
	}
	return core.DetectionWords{
		Groups: list(l.groups, count(len(l.groups), func(e *searchEntry) []uint16 { return e.groups }), func(s string) core.DetectionWord {
			return core.DetectionWord{Label: words.Groups[s]}
		}),
		Products: list(l.products, count(len(l.products), func(e *searchEntry) []uint16 { return e.products }), func(s string) core.DetectionWord {
			return core.DetectionWord{Label: words.Products[s].Label, Group: words.Products[s].Group}
		}),
		Types: list(l.types, count(len(l.types), func(e *searchEntry) []uint16 {
			if e.what < 0 {
				return nil
			}
			return []uint16{uint16(e.what)}
		}), func(s string) core.DetectionWord {
			return core.DetectionWord{Label: words.Types[s].Label, Meaning: words.Types[s].Meaning}
		}),
		Tags: list(l.tags, count(len(l.tags), func(e *searchEntry) []uint16 { return e.tags }), func(s string) core.DetectionWord {
			return core.DetectionWord{Label: words.Tags[s].Label}
		}),
		Platforms: list(l.platforms, count(len(l.platforms), func(e *searchEntry) []uint16 { return e.releases }), func(s string) core.DetectionWord {
			distro, release, ok := strings.Cut(s, " ")
			if label := words.Platforms[distro].Label; ok && label != "" {
				return core.DetectionWord{Label: label + " " + release}
			}
			return core.DetectionWord{}
		}),
	}
}

// Detection implements core.Content. The embedded tests of a detection run
// again: they take a few milliseconds and show what it does.
func (c *Content) Detection(ctx context.Context, p core.Principal, id string) (core.DetectionDetail, error) {
	if err := p.Require(core.RoleViewer); err != nil {
		return core.DetectionDetail{}, err
	}
	a := c.active.Load()
	if a == nil {
		return core.DetectionDetail{}, core.NotFoundf("There is no detection content yet.")
	}
	l := a.list()
	i, ok := l.byID[id]
	if by := l.through[id]; !ok && by != "" {
		// No version data names the CVE. The detection is all there is.
		id = by
		i, ok = l.byID[id]
	}
	if !ok {
		if a.catalogue != nil {
			for _, t := range a.catalogue.TakenBack {
				if t.ID == id && t.TakesBack != "row" {
					return core.DetectionDetail{}, core.NotFoundf("This detection was taken back on %s. %s", t.Date, core.Visible(t.Note, 300))
				}
			}
		}
		return core.DetectionDetail{}, core.NotFoundf("The content that is in use has no such detection.")
	}
	e := &l.entries[i]
	var open map[string]int
	var systems []core.SystemMachines
	var first, changed *core.ContentMark
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) {
		if open, err = r.OpenBySystem(ctx, id); err != nil {
			return err
		}
		if systems, err = r.Systems(ctx); err != nil || e.det == nil {
			return err
		}
		first, changed, err = r.DetectionVersions(ctx, id)
		return err
	}); err != nil {
		return core.DetectionDetail{}, err
	}
	all := 0
	for _, n := range open {
		all += n
	}
	d := core.DetectionDetail{Row: l.row(e, all), Detection: e.det, Tests: []model.TestResult{}, Severity: model.Severity{Label: e.severity}, References: []model.Reference{}, Platforms: []core.DetectionPlatform{}, First: first, Changed: changed}
	d.Row.Attacks = c.marker(a).of(e)
	add := func(row model.Row, x core.DetectionPlatform) {
		x.Row = row
		if row.Distro != "" {
			for _, s := range systems {
				if onRelease(s.System, row.Distro, row.Release) {
					x.Machines += s.Machines
					x.Open += open[s.System]
				}
			}
		}
		d.Platforms = append(d.Platforms, x)
	}
	if det := e.det; det != nil {
		d.Tests, d.Severity, d.Summary, d.SHA256 = eval.RunTests(det), det.Severity, det.Summary, a.entries[id].SHA256
		d.References = append(d.References, det.References...)
		for _, r := range det.Applicability.Rows {
			add(r, core.DetectionPlatform{Listed: true})
		}
	} else if m, ok := a.set.Rows.Meta(id); ok {
		d.Severity = m.Severity
		d.References = append(d.References, m.References...)
	}
	named := map[string]bool{}
	for _, s := range a.set.Rows.Statements(id) {
		named[s.Row.Distro+" "+s.Row.Release] = true
		// A detection decides about the packages it has rows for.
		if e.det != nil && !e.automatic && slices.ContainsFunc(e.det.Applicability.Rows, func(r model.Row) bool {
			return r.Distro == s.Row.Distro && r.Release == s.Row.Release && r.Package == s.Row.Package
		}) {
			continue
		}
		add(s.Row, core.DetectionPlatform{Listed: true, ReadAt: s.FeedTime, Subscription: s.Subscription, Undetermined: s.Undetermined})
	}
	if e.det == nil {
		// A release whose feed says nothing is an answer too.
		for _, f := range l.files {
			if !named[f.Distro+" "+f.Release] {
				add(model.Row{Distro: f.Distro, Release: f.Release, Source: model.RowSource{Name: f.Feed, URL: model.BundleURL(f.URL, id), Licence: f.Licence}}, core.DetectionPlatform{ReadAt: f.FeedTime})
			}
		}
	}
	return d, nil
}

// onRelease reports whether a system, "debian 12", is one that rows for a
// release are about.
func onRelease(system, distro, release string) bool {
	id, version, _ := strings.Cut(system, " ")
	return id == distro && model.ReleaseMatches(release, version)
}

// Coverage implements core.Content.
func (c *Content) Coverage(ctx context.Context, p core.Principal) (core.Coverage, error) {
	out := core.Coverage{Platforms: []core.PlatformCoverage{}, Products: []core.ProductCoverage{}, Without: []core.SystemMachines{}}
	if err := p.Require(core.RoleViewer); err != nil {
		return out, err
	}
	a := c.active.Load()
	if a == nil {
		return out, nil
	}
	l := a.list()
	var systems []core.SystemMachines
	if err := c.opts.Store.View(ctx, func(r core.Reader) (err error) { systems, err = r.Systems(ctx); return err }); err != nil {
		return out, err
	}
	open, err := c.openFindings(ctx)
	if err != nil {
		return out, err
	}
	covered := map[string]bool{}
	for _, f := range l.files {
		x := core.PlatformCoverage{Platform: strings.TrimSpace(f.Distro + " " + f.Release), Distro: f.Distro, Release: f.Release, FixKnown: f.Fixed, Exploited: f.Exploited, Packages: f.Packages,
			Source: model.RowSource{Name: f.Feed, URL: f.URL, Licence: f.Licence}, ReadAt: f.FeedTime}
		if f.Lists {
			x.NoFix = &f.Unfixed
		}
		for _, s := range systems {
			if onRelease(s.System, f.Distro, f.Release) {
				x.Machines += s.Machines
				covered[s.System] = true
			}
		}
		out.Platforms = append(out.Platforms, x)
	}
	slices.SortStableFunc(out.Platforms, func(a, b core.PlatformCoverage) int { return cmp.Compare(b.Machines, a.Machines) })
	for _, s := range systems {
		if covered[s.System] {
			out.Covered += s.Machines
			continue
		}
		for _, det := range a.set.Detections {
			if slices.ContainsFunc(det.Applicability.Rows, func(r model.Row) bool { return onRelease(s.System, r.Distro, r.Release) }) {
				s.Studied++
			}
		}
		out.Without = append(out.Without, s)
	}
	products := make([]core.ProductCoverage, len(l.products))
	for i, name := range l.products {
		products[i].Name = name
		if l.words != nil && l.words.Products[name].Label != "" {
			products[i].Name = l.words.Products[name].Label
		}
	}
	hit := make([]map[string]bool, len(l.products))
	for i := range l.entries {
		e := &l.entries[i]
		for _, p := range e.products {
			x := &products[p]
			if e.det == nil {
				x.ByVersion++
			} else {
				x.Studied++
				if e.det.Exposure != nil || len(e.det.Mitigations) > 0 {
					x.Conditions++
				}
				x.Probe = x.Probe || len(e.det.Probes) > 0
			}
			if open[e.id] > 0 {
				if hit[p] == nil {
					hit[p] = map[string]bool{}
				}
				hit[p][e.id] = true
			}
		}
	}
	err = c.opts.Store.View(ctx, func(r core.Reader) error {
		for i := range products {
			if hit[i] == nil {
				continue
			}
			var err error
			if products[i].Machines, err = r.MachinesWith(ctx, func(id string) bool { return hit[i][id] }); err != nil {
				return err
			}
		}
		return nil
	})
	out.Products = append(out.Products, products...)
	return out, err
}

// feedsOf sums the bundles up by feed, for the page of the content.
func feedsOf(bundles []model.BundleInfo) []core.FeedStatus {
	by := map[string]*core.FeedStatus{}
	var order []string
	for _, b := range bundles {
		f := by[b.Feed]
		if f == nil {
			f = &core.FeedStatus{Feed: b.Feed, Kinds: []model.BundleKind{}, URL: b.URL, Licence: b.Licence, ApprovedBy: []string{}, Platforms: []string{}, Problems: []string{}}
			by[b.Feed] = f
			order = append(order, b.Feed)
		}
		if f.Files++; !slices.Contains(f.Kinds, b.Kind) {
			f.Kinds = append(f.Kinds, b.Kind)
		}
		f.Rows += b.Rows
		f.Skipped += len(b.Skipped)
		problem := func(text string) {
			if len(f.Problems) < core.MaxFeedProblems {
				f.Problems = append(f.Problems, core.Visible(text, 500))
			}
		}
		// A file that is not in use comes first, so that no list of small things hides it.
		first := func(text string) {
			f.Problems = slices.Insert(f.Problems, min(f.Missing+f.Old-1, len(f.Problems)), core.Visible(text, 500))
			f.Problems = f.Problems[:min(len(f.Problems), core.MaxFeedProblems)]
		}
		switch b.Status {
		case model.BundleMissing:
			f.Missing++
			first(b.Path + " cannot be used, and there is no older copy: " + b.Reason)
			continue // nothing else is known about it
		case model.BundleLastGood:
			f.Old++
			first(b.Path + " is an older copy, because the newer file was refused: " + b.Reason)
		}
		if f.Oldest.IsZero() || b.FeedTime.Before(f.Oldest) {
			f.Oldest = b.FeedTime
		}
		if b.FeedTime.After(f.Newest) {
			f.Newest = b.FeedTime
		}
		switch {
		case b.ApprovedBy == "":
			if b.Kind == model.BundleRows { // nobody approves the lists about attacks
				f.Unapproved++
			}
		case !slices.Contains(f.ApprovedBy, b.ApprovedBy):
			f.ApprovedBy = append(f.ApprovedBy, b.ApprovedBy)
		}
		if b.Kind == model.BundleRows {
			if !origin.Developing(b.Release) { // no machine runs the line that a distribution develops on
				release := b.Release
				if release == model.ReleaseAll {
					release = "" // one file has every version of a program or a system
				}
				f.Platforms = append(f.Platforms, strings.TrimSpace(b.Distro+" "+release))
			}
			// What holds for every file of a feed is said once, and not for each of a hundred files.
			once := func(text string) {
				if !slices.Contains(f.Problems, text) {
					problem(text)
				}
			}
			switch {
			case rows.FixesOnly(b.Feed):
				once("it names only flaws that an update repairs. A machine can have flaws without an update, and no list here has them")
			case b.Release == model.ReleaseAll || strings.HasPrefix(b.Distro, "windows-"):
				once("it does not say which flaws have no repair yet. A machine can have flaws that no list here has")
			case !readInFull(bundles, b):
				problem(b.Path + ": the feed was not read in full, so a flaw without a row can still affect a machine")
			}
		}
		for _, s := range b.Skipped {
			name := s.Name
			if name == "" {
				name = "a line without a name"
			}
			problem(b.Path + ": " + name + " was left out: " + s.Reason)
		}
	}
	out := []core.FeedStatus{}
	for _, name := range order {
		out = append(out, *by[name])
	}
	slices.SortStableFunc(out, func(a, b core.FeedStatus) int {
		return cmp.Or(cmp.Compare(len(b.Platforms), len(a.Platforms)), strings.Compare(a.Feed, b.Feed))
	})
	return out
}

// readInFull reports whether a flaw that no row names is none on the release of b. A file
// for a minor release has the rows that differ, and the one of its major release says that
// for both.
func readInFull(bundles []model.BundleInfo, b model.BundleInfo) bool {
	return slices.ContainsFunc(bundles, func(x model.BundleInfo) bool {
		return x.Kind == model.BundleRows && x.Status != model.BundleMissing && x.Complete != nil && *x.Complete && x.Distro == b.Distro && model.ReleaseMatches(x.Release, b.Release)
	})
}

// rowsStatus is the short form of all feeds, nil without version data.
func rowsStatus(bundles []model.BundleInfo) *core.RowsStatus {
	var out *core.RowsStatus
	var who []string
	for _, b := range bundles {
		if b.Kind != model.BundleRows || b.Status == model.BundleMissing {
			continue
		}
		if out == nil {
			out = &core.RowsStatus{}
		}
		if !origin.Developing(b.Release) {
			out.Platforms++
		}
		who = append(who, b.ApprovedBy)
		if out.ReadAt.IsZero() || b.FeedTime.Before(out.ReadAt) {
			out.ReadAt = b.FeedTime
		}
	}
	if out != nil && !slices.Contains(who, "") {
		out.ApprovedBy = names1(who)
	}
	return out
}

// catalogueOf fetches or loads the catalogue of a set. A set without one is
// used all the same.
func (c *Content) catalogueOf(set *content.Set, get func() (*content.Catalogue, error)) *content.Catalogue {
	cat, err := get()
	switch {
	case err == nil:
		return cat
	case errors.Is(err, content.ErrNoCatalogue):
		c.log.Info("the content has no catalogue, so detections cannot be filtered by product group", "reason", err.Error())
	default:
		c.log.Warn("the catalogue of the content is not used", "error", err)
	}
	return nil
}
