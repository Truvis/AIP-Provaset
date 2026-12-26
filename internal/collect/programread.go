package collect

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// --- the directories -----------------------------------------------------------------------

// installation is a directory that has a program in it.
type installation struct {
	e    *programEntry
	dir  string
	real string // where the directory lies
	try  []choice
	pids []string // the processes that led to it
}

// choice is a file that can say the version of an installation. The first one that does
// counts.
type choice struct {
	file *versionFile
	path string
	from string // where it lies
}

func (e *programEntry) marks() string {
	if e.mark != "" {
		return e.mark
	}
	return e.files[0].file
}

// look finds out which of the directories hold a program, and reads its version.
func (p *programs) look() {
	var ask []string
	for _, e := range p.entries {
		for _, dir := range p.dirs[e] {
			ask = append(ask, dir+"/"+e.marks())
			for _, f := range e.files {
				if !f.inName && !f.ofDir && f.file != e.marks() {
					ask = append(ask, dir+"/"+f.file)
				}
			}
		}
	}
	p.c.look(p.ctx, ask)
	var found []*installation
	for _, e := range p.entries {
		denied := map[string]error{}
		here := 0
		for _, dir := range p.dirs[e] {
			ok, _, err := p.c.exists(p.ctx, dir+"/"+e.marks())
			switch {
			case err != nil:
				denied[dir] = err
			case !ok && e.mark == "" && len(e.files) > 1:
				// Another of its files can be there.
				ok = slices.ContainsFunc(e.files[1:], func(f versionFile) bool {
					there, _, _ := p.c.exists(p.ctx, dir+"/"+f.file)
					return !f.inName && there
				})
			}
			if ok {
				here++
				found = append(found, &installation{e: e, dir: dir})
			}
		}
		for _, dir := range shortest(denied) {
			here++
			if e.web {
				p.unsure("", "web applications can be in %s, and nobody could look: %s", hideHome(dir), cause(denied[dir]))
				continue
			}
			p.refused(e.name, dir, denied[dir]) // the reason is without the name, so that a report has one line for a directory
		}
		if here == 0 && len(p.runs[e]) > 0 && !slices.ContainsFunc(p.out, func(x model.Part) bool { return x.Name == e.name }) {
			p.unsure(e.name, "a process of %s runs, and the file that says its version is in none of the directories that its command line names", e.title)
		}
	}
	p.read(found)
}

// shortest leaves out the directories that lie in another one of the list.
func shortest(dirs map[string]error) []string {
	var out []string
	for _, dir := range sortedKeys(dirs) {
		if !slices.ContainsFunc(out, func(o string) bool { return strings.HasPrefix(dir, o+"/") }) {
			out = append(out, dir)
		}
	}
	return out
}

func (p *programs) read(found []*installation) {
	if len(found) == 0 {
		return
	}
	bad := p.choices(found)
	p.resolve(found)
	seen, others := map[string]bool{}, map[string]bool{}
	led := map[string][]string{} // a process can lead to a link, and a usual directory to where it lies
	for _, in := range found {
		if !in.e.part && in.e.inside == nil {
			others[in.real] = true
		}
		key := in.e.name + "\x00" + in.real
		led[key] = append(led[key], p.led[in.e][in.dir]...)
	}
	var good []*installation
	for _, in := range found {
		key := in.e.name + "\x00" + in.real
		if seen[key] || in.e.part && others[in.real] {
			continue
		}
		seen[key] = true
		in.pids = uniqueStrings(led[key]...)
		good = append(good, in)
	}
	p.renewed(good)
	owners, ownWhy := p.owners(good)
	parts := map[*installation]*model.Part{}
	left := good
	for n := 0; len(left) > 0; n++ {
		texts := p.contents(left, n)
		var again []*installation
		for _, in := range left {
			part, ours := in.answer(n, texts, bad[in])
			if !ours {
				continue // a sister product has the same file
			}
			if len(in.try) > n {
				from := in.try[n].from
				if part.Package = owners[from]; part.Package != "" && in.e.shipped != nil && in.e.shipped.MatchString(part.Package) {
					part.Package = ""
				}
				if part.Version != "" && part.Package == "" && ownWhy != "" && packaged(from) {
					part.Version, part.Why, part.Patches = "", "whether it belongs to a package of the distribution is not known: "+ownWhy, nil
				}
			}
			if first := parts[in]; first == nil || part.Version != "" {
				parts[in] = part // of several files without a version the first one is named
			}
			if part.Version == "" && len(in.try) > n+1 {
				again = append(again, in)
			}
		}
		left = again
	}
	// An installation without a process is one that nobody uses, as far as every process of
	// the program was found to belong to another one.
	placed := map[*programEntry][]string{}
	for _, in := range found {
		placed[in.e] = append(placed[in.e], p.led[in.e][in.dir]...)
	}
	for _, in := range good {
		if part := parts[in]; part != nil && in.e.runs != nil && p.saw {
			if used := len(in.pids) > 0; used || len(uniqueStrings(placed[in.e]...)) == len(p.runs[in.e]) {
				part.Open = model.Bool(used)
			}
		}
		if part := parts[in]; part != nil && (part.Package == "" || !p.packageOf(in.e, part.Package)) {
			p.out = append(p.out, *part)
		} // else the package of the maker is in the list already
	}
}

// renewed says of which programs the process is older than the files in its directory:
// somebody has put a new version there and has not started it again, and the old one with its
// flaws still runs. What a file says is then not what runs.
func (p *programs) renewed(found []*installation) {
	var pids, files []string
	for _, in := range found {
		if pids = append(pids, in.pids...); len(in.pids) == 0 {
			continue
		}
		for _, t := range in.try {
			if t.from != "" && !t.file.last && !t.file.ofDir { // a log is written while the program runs
				files = append(files, t.from)
			}
		}
	}
	if len(pids) == 0 {
		return
	}
	begun := p.s.started(p.ctx, uniqueStrings(pids...))
	ids := p.c.identify(p.ctx, uniqueStrings(files...))
	_, links, _ := p.s.about(p.ctx, nil)
	for _, in := range found {
		for _, pid := range in.pids {
			open, err := p.s.open(p.ctx, pid)
			gone := slices.ContainsFunc(open, func(f string) bool {
				name, gone := strings.CutSuffix(f, goneMark)
				return gone && programFileRE.MatchString(name) && in.holds(name)
			}) || in.holds(links[pid+"/exe"+goneMark])
			for _, t := range in.try {
				id, at := ids[t.from], begun[pid]
				// A program that starts can give its files to an account of its own, which changes the
				// time of the rights. So that time counts only when nobody can look at what is open.
				if at > 0 && (id.mtime > at+2 || err != nil && !isNotExist(err) && id.ctime > at+2) {
					gone = true
				}
			}
			if gone {
				p.unsure(in.e.name, "the files of %s in %s are newer than its process, which can still be the old version. Start it again and scan once more", in.e.title, hideHome(in.dir))
				break
			}
		}
	}
}

// programFileRE matches the files that make a program, and not its logs and data.
var programFileRE = regexp.MustCompile(`\.(?:[jw]ar|so(?:\.[0-9.]+)?)$`)

// holds reports whether a file lies below the directory of the installation.
func (in *installation) holds(file string) bool {
	return strings.HasPrefix(file, in.dir+"/") || in.real != "" && strings.HasPrefix(file, in.real+"/")
}

// choices finds out which files of the installations can say a version.
func (p *programs) choices(found []*installation) (bad map[*installation]string) {
	bad = map[*installation]string{}
	var names []string // directories whose names have to be listed
	for _, in := range found {
		for i := range in.e.files {
			f := &in.e.files[i]
			switch {
			case f.ofDir:
				if versionOf(f.version, f.form, path.Base(in.dir)) != "" {
					in.try = append(in.try, choice{file: f, path: in.dir})
				}
			case f.inName:
				if len(in.try) == 0 { // a listing costs more than a look
					names = append(names, path.Dir(in.dir+"/"+f.file))
				}
			default:
				if ok, isDir, err := p.c.exists(p.ctx, in.dir+"/"+f.file); err != nil {
					bad[in] = why(err)
				} else if ok && !isDir {
					in.try = append(in.try, choice{file: f, path: in.dir + "/" + f.file})
				}
			}
		}
	}
	if len(names) == 0 {
		return bad
	}
	tree, err := p.c.listDirs(p.ctx, uniqueStrings(names...))
	if err != nil {
		tree = map[string][]DirEntry{}
	}
	for _, in := range found {
		if len(in.try) > 0 {
			continue
		}
		for i := range in.e.files {
			f := &in.e.files[i]
			full := in.dir + "/" + f.file
			var match []string
			for _, e := range tree[path.Dir(full)] {
				if ok, _ := path.Match(path.Base(full), e.Name); f.inName && ok && e.IsDir == f.ofSub {
					match = append(match, path.Dir(full)+"/"+e.Name)
				}
			}
			if len(match) > 1 {
				bad[in] = fmt.Sprintf("%d files name a version", len(match))
			} else if len(match) == 1 {
				in.try = append(in.try, choice{file: f, path: match[0]})
			}
		}
	}
	return bad
}

// contents reads the files that are the choice number n of the installations.
func (p *programs) contents(list []*installation, n int) map[string]answer[[]byte] {
	size := map[string]int64{}
	files := []string{}
	for _, in := range list {
		if len(in.try) <= n || in.try[n].file.inName || in.try[n].file.ofDir || !in.inside(in.try[n]) {
			continue
		}
		t := in.try[n]
		files = append(files, t.from)
		size[t.from] = maxVersionBytes
		if t.file.last {
			size[t.from] = maxLogBytes + 1
		}
	}
	return p.c.beginnings(p.ctx, uniqueStrings(files...), func(f string) int64 { return size[f] })
}

// answer makes the part that the choice number n of an installation tells about. ours is
// false when the file belongs to another program.
func (in *installation) answer(n int, texts map[string]answer[[]byte], bad string) (part *model.Part, ours bool) {
	part = &model.Part{Kind: model.PartProgram, Name: in.e.name, Place: hideHome(in.dir), Found: "version-file"}
	if len(in.try) <= n {
		if part.Why = bad; bad == "" {
			part.Why = "no file in its directory says a version"
		}
		return part, true
	}
	t := in.try[n]
	part.Found = t.file.found
	switch {
	case !in.inside(t):
		part.Why = path.Base(t.path) + " is a link that leads out of the directory of the program, and was not read"
	case t.file.inName, t.file.ofDir:
		part.Version = versionOf(t.file.version, t.file.form, path.Base(t.path))
	default:
		got := texts[t.from]
		if got.err != nil {
			part.Why = path.Base(t.path) + ": " + cause(got.err)
			break
		}
		if t.file.of != nil && !t.file.of.Match(got.value) {
			return nil, false
		}
		if part.Version, part.Why = t.file.read(got.value); part.Version != "" && in.e.patches != nil {
			part.Patches = in.e.patches(string(got.value))
		}
	}
	if part.Version == "" && part.Why == "" {
		part.Why = path.Base(t.path) + " holds no version in the form that the engine knows"
	}
	return part, true
}

// read finds the version in the content of a file, or says why there is none.
func (f *versionFile) read(data []byte) (version, why string) {
	text := string(data)
	switch {
	case f.member != "":
		read := zipMember
		if len(data) >= maxVersionBytes {
			read = firstMember
		}
		member, err := read(data, f.member)
		if err != nil {
			return "", path.Base(f.file) + ": " + printable(err.Error(), 100)
		}
		text = string(member)
	case f.last:
		if len(data) > maxLogBytes {
			return "", path.Base(f.file) + " is longer than what is read of a log"
		}
		if all := f.version.FindAllString(text, -1); len(all) > 0 {
			text = all[len(all)-1]
		}
	}
	return versionOf(f.version, f.form, text), ""
}

// zipMember returns a small file of an archive.
func zipMember(data []byte, name string) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("it is no archive that can be read")
	}
	for _, f := range z.File {
		if f.Name == name {
			r, err := f.Open()
			if err != nil {
				return nil, errors.New("its content cannot be read")
			}
			defer r.Close()
			out, err := io.ReadAll(io.LimitReader(r, maxVersionBytes))
			if err != nil {
				return nil, errors.New("its content cannot be read")
			}
			return out, nil
		}
	}
	return nil, errors.New("it has no " + name)
}

// firstMember returns a small file of an archive of which only the beginning was read. It
// goes from one entry to the next, as they stand in the file.
func firstMember(data []byte, name string) ([]byte, error) {
	const head = 30
	for range 200 {
		if len(data) < head || string(data[:4]) != "PK\x03\x04" {
			break
		}
		flags, method := binary.LittleEndian.Uint16(data[6:]), binary.LittleEndian.Uint16(data[8:])
		size := int(binary.LittleEndian.Uint32(data[18:]))
		names, extra := int(binary.LittleEndian.Uint16(data[26:])), int(binary.LittleEndian.Uint16(data[28:]))
		if len(data) < head+names+extra {
			break
		}
		here := string(data[head : head+names])
		data = data[head+names+extra:]
		r := bytes.NewReader(data)
		switch {
		case here == name && method == zip.Deflate:
			out, err := io.ReadAll(io.LimitReader(flate.NewReader(r), maxVersionBytes))
			if err != nil {
				return nil, errors.New(name + " is not in its beginning")
			}
			return out, nil
		case here == name && method == zip.Store && flags&8 == 0 && size <= len(data):
			return data[:size], nil
		case here == name:
			return nil, errors.New(name + " cannot be read")
		case flags&8 == 0 && size <= len(data):
			data = data[size:]
		case flags&8 != 0 && method == zip.Deflate:
			// The size stands behind the content. bytes.Reader is read byte by byte, so it
			// stops where the content ends.
			if _, err := io.Copy(io.Discard, flate.NewReader(r)); err != nil {
				return nil, errors.New(name + " is not in its beginning")
			}
			data = data[len(data)-r.Len():]
			if len(data) >= 4 && string(data[:4]) == "PK\x07\x08" {
				data = data[4:]
			}
			if len(data) < 12 {
				return nil, errors.New(name + " is not in its beginning")
			}
			data = data[12:]
		default:
			return nil, errors.New(name + " is not in its beginning")
		}
	}
	return nil, errors.New(name + " is not in its beginning")
}

// packageOf reports whether a package is the one of the maker of a program.
func (p *programs) packageOf(e *programEntry, name string) bool {
	return slices.ContainsFunc(e.packages, func(mp makerPackage) bool {
		return mp.name.MatchString(name) && versionOf(mp.version, mp.form, p.c.facts.Pkg[name].Version) != ""
	})
}

// inside reports whether a file lies in the directory of the program.
func (in *installation) inside(t choice) bool {
	return in.real != "" && (strings.HasPrefix(t.from, in.real+"/") || t.file.ofDir) && !model.DeniedPath(t.from)
}

// resolve follows the links of the directories and of the files with a version.
// whereTheyLie follows the links in paths. A path that cannot be followed is missing.
func (c *collector) whereTheyLie(ctx context.Context, paths []string) map[string]string {
	paths = uniqueStrings(paths...)
	real := map[string]string{}
	if r, ok := c.t.(interface {
		resolveMany(ctx context.Context, paths []string) map[string]string
	}); ok {
		real = r.resolveMany(ctx, paths)
	}
	for _, x := range paths {
		if real[x] == "" {
			if to, err := resolveVia(ctx, c.t, x); err == nil {
				real[x] = to
			}
		}
	}
	return real
}

func (p *programs) resolve(found []*installation) {
	var paths []string
	for _, in := range found {
		paths = append(paths, in.dir)
		for _, t := range in.try {
			paths = append(paths, t.path)
		}
	}
	real := p.c.whereTheyLie(p.ctx, paths)
	for _, in := range found {
		in.real = real[in.dir]
		for i := range in.try {
			in.try[i].from = real[in.try[i].path]
		}
	}
}

// beginnings returns the first bytes of files. Only plain files are read.
func (c *collector) beginnings(ctx context.Context, files []string, most func(string) int64) map[string]answer[[]byte] {
	out := map[string]answer[[]byte]{}
	c.look(ctx, files)
	var plain []string
	for _, f := range files {
		c.trace(f)
		switch fi, err := c.stat(ctx, f); {
		case err != nil:
			out[f] = answer[[]byte]{err: err}
		case fi.IsDir || fi.Special:
			out[f] = answer[[]byte]{err: errNotRegular}
		default:
			plain = append(plain, f)
		}
	}
	if bulk, ok := c.t.(processBulk); ok {
		groups := map[int64][]string{}
		for _, f := range plain {
			groups[most(f)] = append(groups[most(f)], f)
		}
		for n, some := range groups {
			for i := 0; i < len(some); i += bulkSize {
				for f, data := range bulk.headMany(ctx, some[i:min(len(some), i+bulkSize)], n) {
					out[f] = answer[[]byte]{value: data}
				}
			}
		}
	}
	for _, f := range plain {
		if _, ok := out[f]; !ok {
			data, err := c.beginning(ctx, f, most(f))
			out[f] = answer[[]byte]{value: data, err: err}
		}
	}
	return out
}

// beginning returns the first bytes of one file.
func (c *collector) beginning(ctx context.Context, f string, n int64) ([]byte, error) {
	if o, ok := c.t.(fileOpener); ok {
		r, _, err := o.openFile(ctx, f)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		return io.ReadAll(io.LimitReader(r, n))
	}
	data, err := c.t.ReadFile(ctx, f, 4<<20)
	if err != nil {
		return nil, err
	}
	return data[:min(int64(len(data)), n)], nil
}

var homeRE = regexp.MustCompile(`^(?:/usr|/export|/var)?/home[0-9]?/[^/]+`)

// hideHome writes ~ for a home directory: its name is mostly that of a person.
func hideHome(p string) string {
	for i := range programTable {
		for _, dir := range programTable[i].usual {
			if p == dir || strings.HasPrefix(p, dir+"/") {
				return p // the maker's own account, "papercut"
			}
		}
	}
	return homeRE.ReplaceAllString(p, "~")
}
