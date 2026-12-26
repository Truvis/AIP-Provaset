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
	file *versionFile
	path string // of the file with the version
	from string // where that file lies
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
			p.unsure(e.name, "%s can be in %s, and nobody could look: %s", e.title, hideHome(dir), cause(denied[dir]))
		}
		if here == 0 && p.runs[e] && !slices.ContainsFunc(p.out, func(x model.Part) bool { return x.Name == e.name }) {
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
	bad := map[*installation]string{}
	var names []string // directories whose names have to be listed
	for _, in := range found {
		for i := range in.e.files {
			f := &in.e.files[i]
			switch {
			case in.file != nil:
			case f.ofDir:
				if versionOf(f.version, f.form, path.Base(in.dir)) != "" {
					in.file, in.path = f, in.dir
				}
			case f.inName:
				names = append(names, path.Dir(in.dir+"/"+f.file))
			default:
				if ok, isDir, err := p.c.exists(p.ctx, in.dir+"/"+f.file); err != nil {
					bad[in] = why(err)
				} else if ok && !isDir {
					in.file, in.path = f, in.dir+"/"+f.file
				}
			}
		}
	}
	tree := map[string][]DirEntry{}
	if len(names) > 0 {
		if some, err := p.c.listDirs(p.ctx, uniqueStrings(names...)); err == nil {
			tree = some
		}
	}
	for _, in := range found {
		for i := range in.e.files {
			f := &in.e.files[i]
			if !f.inName || in.file != nil {
				continue
			}
			full := in.dir + "/" + f.file
			var match []string
			for _, e := range tree[path.Dir(full)] {
				if ok, _ := path.Match(path.Base(full), e.Name); ok && !e.IsDir {
					match = append(match, path.Dir(full)+"/"+e.Name)
				}
			}
			if len(match) > 1 {
				bad[in] = fmt.Sprintf("%d files name a version", len(match))
			} else if len(match) == 1 {
				in.file, in.path = f, match[0]
			}
		}
	}
	p.resolve(found)
	seen, others := map[string]bool{}, map[string]bool{}
	for _, in := range found {
		if !in.e.part {
			others[in.real] = true
		}
	}
	var good []*installation
	for _, in := range found {
		if in.e.part && others[in.real] {
			continue
		}
		key := in.e.name + "\x00" + in.real
		if seen[key] {
			continue
		}
		seen[key] = true
		good = append(good, in)
	}
	owners, ownWhy := p.owners(good)
	files := []string{}
	for _, in := range good {
		if in.file != nil && !in.file.inName && !in.file.ofDir && in.inside() && owners[in.from] == "" {
			files = append(files, in.from)
		}
	}
	texts := p.c.beginnings(p.ctx, uniqueStrings(files...), func(f string) int64 {
		if slices.ContainsFunc(good, func(in *installation) bool { return in.from == f && in.file.last }) {
			return maxLogBytes + 1
		}
		return maxVersionBytes
	})
	for _, in := range good {
		part := model.Part{Kind: model.PartProgram, Name: in.e.name, Place: hideHome(in.dir), Found: "version-file"}
		if in.file != nil {
			part.Found = in.file.found
		}
		switch {
		case in.file == nil && bad[in] != "":
			part.Why = bad[in]
		case in.file == nil:
			part.Why = "no file in its directory says a version"
		case !in.inside():
			part.Why = path.Base(in.path) + " is a link that leads out of the directory of the program, and was not read"
		case owners[in.from] != "":
			part.Package = owners[in.from]
		case ownWhy != "" && packaged(in.from):
			part.Why = "whether it belongs to a package of the distribution is not known: " + ownWhy
		case in.file.inName, in.file.ofDir:
			part.Version = versionOf(in.file.version, in.file.form, path.Base(in.path))
		default:
			text, err := texts[in.from].value, texts[in.from].err
			if err != nil {
				part.Why = path.Base(in.path) + ": " + cause(err)
				break
			}
			if in.file.of != nil && !in.file.of.Match(text) {
				continue // a sister product
			}
			part.Version, part.Why = in.file.read(text)
			if part.Version != "" && in.e.patches != nil {
				part.Patches = in.e.patches(string(text))
			}
		}
		if part.Version == "" && part.Why == "" && part.Package == "" {
			part.Why = path.Base(in.path) + " holds no version in the form that the engine knows"
		}
		if part.Package != "" && p.packageOf(in.e, part.Package) {
			continue // the package of the maker is in the list
		}
		p.out = append(p.out, part)
	}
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

// inside reports whether the file with the version lies in the directory of the program.
func (in *installation) inside() bool {
	return in.real != "" && (strings.HasPrefix(in.from, in.real+"/") || in.file.ofDir) && !model.DeniedPath(in.from)
}

// resolve follows the links of the directories and of the files with the version.
func (p *programs) resolve(found []*installation) {
	var paths []string
	for _, in := range found {
		paths = append(paths, in.dir)
		if in.path != "" {
			paths = append(paths, in.path)
		}
	}
	paths = uniqueStrings(paths...)
	real := map[string]string{}
	if r, ok := p.c.t.(interface {
		resolveMany(ctx context.Context, paths []string) map[string]string
	}); ok {
		real = r.resolveMany(p.ctx, paths)
	}
	for _, x := range paths {
		if real[x] == "" {
			if to, err := resolveVia(p.ctx, p.c.t, x); err == nil {
				real[x] = to
			}
		}
	}
	for _, in := range found {
		in.real, in.from = real[in.dir], real[in.path]
		if in.path == "" {
			in.from = ""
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
