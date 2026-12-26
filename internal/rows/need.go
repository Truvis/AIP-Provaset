package rows

import (
	"bytes"
	"cmp"
	"compress/flate"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"

	"provaset/internal/model"
	"provaset/internal/origin"
)

// A content set has the rows of every distribution, more than ten million, and
// a machine asks for those of its own packages. So a file is read and checked in
// full when the content is loaded, and then put on the shelf: its lines are
// packed in blocks, sorted by package, with what all files say together, and the
// memory of the parsed lines is given back. A block is opened when a package in
// it is asked for. With 10.4 million rows a scan of a small Debian 12 needs 250 MB
// instead of 740.
//
// Nothing changes in what a file says or in which files are refused. There is no
// way to see a file on the shelf as an empty one: every reader goes through
// table.at, File.each or File.about, and these open the blocks.

// blockBytes is the text in one block. A line that is longer has a block of its own.
const blockBytes = 64 << 10

// Shelf collects the rows files of one content set while they are loaded. It is
// safe for concurrent use.
type Shelf struct {
	back takenBack

	mu    sync.Mutex
	known map[string][]ID
	named map[ID]struct{}
	// binaries are the binary packages that a file of a distribution has a line about.
	binaries map[string]map[string]struct{}
}

// NewShelf returns an empty shelf for the files of an index.
func NewShelf(idx *model.Index) *Shelf {
	return &Shelf{back: backOf(idx), known: map[string][]ID{}, named: map[ID]struct{}{}, binaries: map[string]map[string]struct{}{}}
}

// blocks are the lines of a file on the shelf. A line stands behind its package
// name and a zero byte, and all lines about one name are in one block.
type blocks struct {
	first  []string // the first name of each block
	packed [][]byte
	size   []int // of the text
	back   takenBack
}

// Put takes a rows file whose lines were read, with the text of the bundle that it was
// read from. Files of another kind stay as they are, and without a shelf every file does.
func (s *Shelf) Put(f *File, raw []byte) {
	if s == nil || f.Entry.Kind != model.BundleRows || f.shelf != nil {
		return
	}
	shelf := f.pack(raw, s.back) // before anything is taken back: the text still has it
	s.back.from(f)
	known, named, tells := map[string][]ID{}, map[ID]struct{}{}, f.tellsKnown()
	var binaries []string
	for key, lines := range f.packages {
		if lines[0].binary {
			binaries = append(binaries, lines[0].name)
		}
		for _, line := range lines {
			for _, id := range line.all {
				named[id] = struct{}{}
			}
			if ids := line.affected(); tells && len(ids) > 0 {
				known[key] = append(known[key], ids...)
			}
		}
	}
	for key, ids := range known {
		slices.Sort(ids)
		known[key] = slices.Compact(ids)
	}
	f.shelf, f.packages = shelf, nil

	s.mu.Lock()
	defer s.mu.Unlock()
	maps.Copy(s.named, named)
	for key, ids := range known {
		s.known[key] = union(s.known[key], ids)
	}
	s.binary(f.Entry.Distro, binaries)
}

func (s *Shelf) binary(distro string, names []string) {
	if s.binaries[distro] == nil && len(names) > 0 {
		s.binaries[distro] = map[string]struct{}{}
	}
	for _, name := range names {
		s.binaries[distro][name] = struct{}{}
	}
}

// pack writes the usable lines of a file into blocks.
func (f *File) pack(raw []byte, back takenBack) *blocks {
	bad := map[int]bool{}
	for _, s := range f.Skipped {
		bad[s.Line] = true
	}
	// The lines are in the order of their names, and so are these.
	names := make([]string, 0, f.Entry.Records)
	for _, lines := range f.packages {
		for _, line := range lines {
			names = append(names, line.name)
		}
	}
	slices.Sort(names)
	out := &blocks{back: back}
	var text, packed bytes.Buffer
	first := ""
	w, _ := flate.NewWriter(nil, flate.BestSpeed) // the level is a valid one
	shut := func() {
		if text.Len() == 0 {
			return
		}
		packed.Reset()
		w.Reset(&packed)
		w.Write(text.Bytes()) // a buffer takes everything
		w.Close()
		out.first, out.packed, out.size = append(out.first, first), append(out.packed, bytes.Clone(packed.Bytes())), append(out.size, text.Len())
		text.Reset()
	}
	_, rest, _ := bytes.Cut(raw, []byte{'\n'})
	last, at := "", 0
	_ = eachLine(rest, func(number int, line []byte) error { // the function never returns an error
		if bad[number] {
			return nil
		}
		name := names[at]
		at++
		if name != last && text.Len() > 0 && text.Len()+len(line) > blockBytes {
			shut()
		}
		if text.Len() == 0 {
			first = name
		}
		last = name
		text.WriteString(name)
		text.WriteByte(0)
		text.Write(line)
		text.WriteByte('\n')
		return nil
	})
	shut()
	return out
}

var inflaters = sync.Pool{New: func() any { return flate.NewReader(nil) }}

// open returns the text of a block. The blocks were made in this process from a
// file that was checked, so a mistake here means that the memory was changed, and
// no answer is better than a wrong one: the scan of the target fails.
func (b *blocks) open(i int) []byte {
	r := inflaters.Get().(io.ReadCloser)
	defer inflaters.Put(r)
	text := make([]byte, b.size[i])
	if err := r.(flate.Resetter).Reset(bytes.NewReader(b.packed[i]), nil); err != nil {
		panic("rows: a block cannot be opened: " + err.Error())
	}
	if _, err := io.ReadFull(r, text); err != nil {
		panic("rows: a block cannot be opened: " + err.Error())
	}
	return text
}

// read parses the lines of a text for which want is true.
func (b *blocks) read(f *File, text []byte, want func(name, line []byte) bool) []*packageLine {
	p := lineParser{scheme: f.ecosystem.Scheme(), checked: map[string]error{}, trusted: true}
	var out []*packageLine
	for len(text) > 0 {
		var line []byte
		line, text, _ = bytes.Cut(text, []byte{'\n'})
		name, line, _ := bytes.Cut(line, []byte{0})
		if !want(name, line) {
			continue
		}
		pl, err := p.parse(line)
		if err != nil {
			panic("rows: a line that was checked cannot be read again: " + err.Error())
		}
		b.back.line(f.Entry, pl)
		out = append(out, pl)
	}
	return out
}

// about returns the lines about a package name, source and binary. open gives the
// text of a block.
func (b *blocks) about(f *File, name string, open func(i int) []byte) []*packageLine {
	i, exact := slices.BinarySearch(b.first, name)
	if !exact {
		i--
	}
	if i < 0 {
		return nil
	}
	return b.read(f, open(i), func(n, _ []byte) bool { return string(n) == name })
}

// each calls fn for every package of a file with its lines, by lineKey.
func (f *File) each(fn func(lines []*packageLine)) {
	f.some(func(_, _ []byte) bool { return true }, func([]byte) bool { return true }, fn)
}

// about calls fn for every package of a file with a line that names a CVE. Such a
// line can have lost it, when the index takes the CVE back.
func (f *File) about(id ID, fn func(lines []*packageLine)) {
	text := []byte(`"` + strings.TrimPrefix(id.String(), "CVE-") + `"`)
	f.some(func(_, line []byte) bool { return bytes.Contains(line, text) }, func(block []byte) bool { return bytes.Contains(block, text) }, fn)
}

func (f *File) some(line func(name, line []byte) bool, block func([]byte) bool, fn func(lines []*packageLine)) {
	if f.shelf == nil {
		for _, lines := range f.packages {
			fn(lines)
		}
		return
	}
	for i := range f.shelf.packed {
		text := f.shelf.open(i)
		if !block(text) {
			continue
		}
		found := f.shelf.read(f, text, line)
		for len(found) > 0 { // one name: the lines about the source, then those about the binary package
			n := 1
			for n < len(found) && found[n].name == found[0].name {
				n++
			}
			var source, binary []*packageLine
			for _, l := range found[:n] {
				if l.binary {
					binary = append(binary, l)
				} else {
					source = append(source, l)
				}
			}
			for _, lines := range [][]*packageLine{source, binary} {
				if len(lines) > 0 {
					fn(lines)
				}
			}
			found = found[n:]
		}
	}
}

// at returns the lines of a table about one package, by lineKey.
func (t *table) at(key string) []*packageLine {
	f := t.File
	if f.shelf == nil {
		return f.packages[key]
	}
	name, binary := strings.CutPrefix(key, lineKey("", true))
	read := func(open func(i int) []byte) [2][]*packageLine {
		var out [2][]*packageLine
		for _, l := range f.shelf.about(f, name, open) {
			if l.binary {
				out[1] = append(out[1], l)
			} else {
				out[0] = append(out[0], l)
			}
		}
		return out
	}
	var have [2][]*packageLine
	if t.asked != nil {
		have = t.asked.lines(name, f.shelf, read)
	} else {
		have = read(f.shelf.open)
	}
	if binary {
		return have[1]
	}
	return have[0]
}

// asked keeps the lines that one machine has asked for, by package name. A second
// question gets the same lines, not a copy. The packages of a machine are asked for in
// the order of their names, so the block that was opened last often has the next one.
type asked struct {
	mu   sync.Mutex
	have map[string][2][]*packageLine
	last int // the open block, counted from 1
	text []byte
}

func (a *asked) lines(name string, shelf *blocks, read func(open func(i int) []byte) [2][]*packageLine) [2][]*packageLine {
	a.mu.Lock()
	defer a.mu.Unlock()
	lines, ok := a.have[name]
	if !ok {
		lines = read(func(i int) []byte {
			if a.last != i+1 {
				a.text, a.last = shelf.open(i), i+1
			}
			return a.text
		})
		a.have[name] = lines
	}
	return lines
}

// For returns the data to use for one machine. The lines that it asks for stay in
// memory as long as the result does, and nothing else of the files.
func (d *Data) For(os *model.OSFact) *Data {
	if d == nil || os == nil || !slices.ContainsFunc(d.byDistro[os.ID], func(t *table) bool { return t.File.shelf != nil && t.asked == nil }) {
		return d
	}
	out := *d
	out.byDistro, out.tables = maps.Clone(d.byDistro), slices.Clone(d.tables)
	own := map[*table]*table{}
	list := make([]*table, len(d.byDistro[os.ID]))
	for i, t := range d.byDistro[os.ID] {
		x := *t
		x.asked = &asked{have: map[string][2][]*packageLine{}}
		list[i], own[t] = &x, &x
	}
	out.byDistro[os.ID] = list
	for i, t := range out.tables {
		if x := own[t]; x != nil {
			out.tables[i] = x
		}
	}
	return &out
}

// union joins two sorted lists without duplicates. The result has no room to
// spare, because it stays as long as the content.
func union(a, b []ID) []ID {
	if len(a) == 0 {
		return slices.Clip(slices.Clone(b))
	}
	n, i, j := 0, 0, 0
	for ; i < len(a) && j < len(b); n++ {
		x, y := a[i], b[j]
		if x <= y {
			i++
		}
		if y <= x {
			j++
		}
	}
	if n += len(a) - i + len(b) - j; n == len(a) {
		return a
	}
	out := make([]ID, 0, n)
	for i, j = 0, 0; i < len(a) && j < len(b); {
		x, y := a[i], b[j]
		out = append(out, min(x, y))
		if x <= y {
			i++
		}
		if y <= x {
			j++
		}
	}
	return append(append(out, a[i:]...), b[j:]...)
}

// tellsKnown reports whether the affected rows of a file count for the CVEs
// that a package is known to have (Data.index).
func (f *File) tellsKnown() bool {
	return f.packageKind == model.PackageSource && !origin.Developing(f.Entry.Release)
}

// affected returns the ids of the statements "affected" of a line. An id with
// several ranges can stand there more than once.
func (l *packageLine) affected() []ID {
	var out []ID
	for _, g := range l.groups {
		if g.kind != groupNotAffected && g.kind != groupUndetermined {
			out = append(out, g.ids...)
		}
	}
	return out
}

// takenBack are the CVEs and the single rows that an index takes back.
type takenBack struct {
	ids   map[ID]bool
	rows  map[rowKey]bool
	names map[string]bool // the packages of rows
}

func backOf(idx *model.Index) takenBack {
	b := takenBack{ids: map[ID]bool{}, rows: map[rowKey]bool{}, names: map[string]bool{}}
	if idx == nil {
		return b
	}
	for _, w := range idx.Withdrawn {
		if id, ok := ParseCVE(w.ID); ok {
			b.ids[id] = true
		}
	}
	for _, r := range idx.RevokedRows {
		if id, ok := ParseCVE(r.ID); ok {
			b.rows[rowKey{r.Distro, r.Release, r.Package, r.Module, id}] = true
			b.names[r.Package] = true
		}
	}
	return b
}

// from takes them out of the lines of a file.
func (b *takenBack) from(f *File) {
	if len(b.ids) == 0 && len(b.rows) == 0 {
		return
	}
	for _, lines := range f.packages {
		for _, line := range lines {
			f.Rows -= b.line(f.Entry, line)
		}
	}
}

// line takes them out of one line and returns the number of statements that went.
func (b *takenBack) line(e model.Bundle, line *packageLine) (n int) {
	byRow := b.names[line.name] // a row is taken back for a source and a binary package alike
	if len(b.ids) == 0 && !byRow {
		return 0
	}
	gone := func(id ID) bool {
		return b.ids[id] || byRow && b.rows[rowKey{e.Distro, e.Release, line.name, line.module, id}]
	}
	if !slices.ContainsFunc(line.all, gone) {
		return 0
	}
	line.all = slices.DeleteFunc(line.all, gone)
	for i := range line.groups {
		was := len(line.groups[i].ids)
		line.groups[i].ids = slices.DeleteFunc(line.groups[i].ids, gone)
		n += was - len(line.groups[i].ids)
	}
	return n
}

// byPlace puts the more specific release of a distribution first.
func byPlace(a, b *table) int {
	return cmp.Or(strings.Compare(a.File.Entry.Distro, b.File.Entry.Distro),
		-cmp.Compare(len(a.File.Entry.Release), len(b.File.Entry.Release)),
		strings.Compare(a.File.Entry.Release, b.File.Entry.Release))
}
