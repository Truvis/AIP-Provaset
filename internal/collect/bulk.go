package collect

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// On a remote target every look at a file costs one or more commands. A
// configuration of many small files, such as the modules of a web server, is
// therefore read in batches, and what was read is remembered for the length
// of one collection. Neither changes an answer: a batch that does not go
// through is dropped, and the files are read one by one.

// fileMemo remembers files that collectors chose themselves. Files under /proc
// change and are never remembered.
type fileMemo struct {
	stats map[string]answer[FileInfo]
	dirs  map[string]answer[[]DirEntry]
	files map[string][]byte
	bytes int
	real  map[string]string // where a requested path leads, asked for many at once (ahead)
	ids   map[string]fileID // zero for a path without an answer
}

// maxMemoBytes bounds the content that is kept.
const maxMemoBytes = 32 << 20

func remembers(p string) bool { return !strings.HasPrefix(p, "/proc/") }

// trace notes a path for whoever wants to know what a reader looked at.
func (c *collector) trace(p string) {
	if c.traced != nil {
		c.traced[p] = true
	}
}

func (c *collector) stat(ctx context.Context, p string) (FileInfo, error) {
	c.trace(p)
	if !remembers(p) {
		return c.t.Stat(ctx, p)
	}
	return remembered(&c.memo.stats, p, func() (FileInfo, error) { return c.t.Stat(ctx, p) })
}

func (c *collector) readDir(ctx context.Context, p string) ([]DirEntry, error) {
	c.trace(p)
	if !remembers(p) {
		return c.t.ReadDir(ctx, p)
	}
	return remembered(&c.memo.dirs, p, func() ([]DirEntry, error) {
		if known, ok := c.memo.stats[p]; ok && isNotExist(known.err) {
			return nil, known.err // stat has said so
		}
		return c.t.ReadDir(ctx, p)
	})
}

func (c *collector) keepFile(p string, data []byte) {
	if !remembers(p) || c.memo.bytes+len(data) > maxMemoBytes {
		return
	}
	if c.memo.files == nil {
		c.memo.files = map[string][]byte{}
	}
	if _, ok := c.memo.files[p]; !ok {
		c.memo.bytes += len(data)
		c.memo.files[p] = data
	}
}

// bulkReader is implemented by transports for which one command for many
// files is much cheaper than one command per file.
type bulkReader interface {
	// readMany returns the content of those of the files that it could read
	// in full, by the path that was asked for. It leaves out every file on
	// the deny list, by its own name or by the name it resolves to.
	readMany(ctx context.Context, paths []string, maxBytes int64) map[string][]byte
}

// bulkSize is the number of files of one batch. It stays below maxArgs.
const bulkSize = 50

// prefetch reads files that are about to be read one after the other.
func (c *collector) prefetch(ctx context.Context, paths []string) {
	bulk, ok := c.t.(bulkReader)
	if !ok {
		return
	}
	var want []string
	for _, p := range paths {
		if _, have := c.memo.files[p]; !have && remembers(p) && p == cleanAbs(p) && !model.DeniedPath(p) {
			want = append(want, p)
		}
	}
	for len(want) > 1 {
		n := min(len(want), bulkSize)
		for p, data := range bulk.readMany(ctx, want[:n], DefaultMaxFileBytes) {
			c.keepFile(p, data)
			if c.memo.stats == nil {
				c.memo.stats = map[string]answer[FileInfo]{}
			}
			if _, have := c.memo.stats[p]; !have {
				c.memo.stats[p] = answer[FileInfo]{value: FileInfo{Size: int64(len(data))}}
			}
		}
		want = want[n:]
	}
}

// fewFiles is how many requested files are asked for one after the other. More are looked at
// together first.
const fewFiles = 2

// ahead looks at the files that requests name, all of them in a few commands, and reads those
// whose content is asked for. One by one each of them costs two or three. What does not come
// back is asked for alone afterwards, so this changes no answer.
func (c *collector) ahead(ctx context.Context, reqs []model.FactRequest) {
	bulk, ok := c.t.(interface {
		realPaths(ctx context.Context, paths []string) []string
	})
	if !ok || !c.live {
		return
	}
	content := map[string]bool{}
	var paths []string
	for _, r := range reqs {
		switch r.Fact {
		case model.FactFile, model.FactKV, model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
			if _, twice := content[r.Path]; !twice && model.ValidatePath(r.Path) == nil && remembers(r.Path) && r.Path == cleanAbs(r.Path) {
				paths = append(paths, r.Path)
			}
			content[r.Path] = content[r.Path] || r.Fact != model.FactFile
		}
	}
	if len(paths) <= fewFiles {
		return
	}
	c.look(ctx, paths)
	paths = slices.DeleteFunc(paths, func(p string) bool {
		known, ok := c.memo.stats[p]
		return !ok || known.err != nil || c.memo.real[p] != ""
	})
	if c.memo.real == nil {
		c.memo.real = map[string]string{}
	}
	var asked, read []string
	for len(paths) > 0 {
		batch := paths[:min(len(paths), bulkSize)]
		paths = paths[len(batch):]
		for i, p := range bulk.realPaths(ctx, batch) {
			if checkTargetPath(p) != nil || p != path.Clean(p) {
				continue
			}
			if c.memo.real[batch[i]] = p; content[batch[i]] && mayLeadTo(batch[i], p) == nil {
				asked, read = append(asked, batch[i]), append(read, p)
			}
		}
	}
	c.prefetch(ctx, read)
	for i, p := range read {
		if data, ok := c.memo.files[p]; ok { // some readers go by the name that was asked for
			c.memo.files[asked[i]] = data
		}
	}
}

// requestedFile reads a file whose path resolveRequested gave.
func (c *collector) requestedFile(ctx context.Context, resolved string) ([]byte, error) {
	if data, ok := c.memo.files[resolved]; ok {
		c.fromMemory(resolved, len(data))
		return data, nil
	}
	return c.t.ReadFile(ctx, resolved, DefaultMaxFileBytes)
}

// readMany implements bulkReader with three commands: readlink -f, stat -L and
// head, each with all paths. Any output that does not have the expected form
// ends the batch without a result.
func (r remoteFS) readMany(ctx context.Context, paths []string, maxBytes int64) map[string][]byte {
	lines := func(argv []string) []string {
		res, err := r.run(ctx, argv, DefaultCommandTimeout, 0)
		if err != nil || res.ExitCode != 0 {
			return nil
		}
		out := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
		if len(out) != len(argv)-optionCount(argv) {
			return nil
		}
		return out
	}
	resolved := r.realPaths(ctx, paths)
	if resolved == nil {
		return nil
	}
	var asked, files []string
	for i, p := range resolved {
		if checkTargetPath(p) == nil && p == path.Clean(p) && !model.DeniedPath(paths[i]) && !model.DeniedPath(p) {
			asked, files = append(asked, paths[i]), append(files, p)
		}
	}
	if len(files) == 0 {
		return nil
	}
	stats := lines(append([]string{"stat", "-L", "-c", "%s %f", "--"}, files...))
	if stats == nil {
		return nil
	}
	var sizes []int
	var names, read []string
	total := int64(0)
	for i, line := range stats {
		size, mode, _ := strings.Cut(line, " ")
		n, err1 := strconv.ParseInt(size, 10, 64)
		m, err2 := strconv.ParseUint(mode, 16, 32)
		if err1 != nil || err2 != nil {
			return nil
		}
		if uint32(m)&sIFMT != sIFREG || n <= 0 || n > maxBytes || total+n > DefaultMaxOutputBytes {
			continue // read on its own, with its own error
		}
		total += n + int64(len(files[i])) + 16
		sizes, names, read = append(sizes, int(n)), append(names, asked[i]), append(read, files[i])
	}
	if len(read) < 2 {
		return nil
	}
	res, err := r.run(ctx, append([]string{"head", "-v", "-c", strconv.FormatInt(maxBytes+1, 10), "--"}, read...), DefaultCommandTimeout, total+1024)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	return splitHeads(res.Stdout, names, read, sizes)
}

// realPaths follows the links of many paths. The answer has one path for each,
// also for one whose last part is not there, or is nil.
//
// "readlink" of BusyBox takes one path only. Its "realpath" takes many, and
// takes "--" for one of them. Every path begins with "/", so none is an option.
func (r remoteFS) realPaths(ctx context.Context, paths []string) []string {
	for _, command := range [][]string{{"readlink", "-f", "--"}, {"realpath"}} {
		res, err := r.run(ctx, append(command, paths...), DefaultCommandTimeout, 0)
		if err != nil || res.ExitCode != 0 {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		out := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
		if len(out) == len(paths) && !slices.ContainsFunc(out, func(p string) bool { return !strings.HasPrefix(p, "/") }) {
			return out
		}
	}
	return nil
}

// optionCount is the number of words in front of the paths, "--" included.
func optionCount(argv []string) int {
	for i, a := range argv {
		if a == "--" {
			return i + 1
		}
	}
	return len(argv)
}

// splitHeads takes the output of "head -v" for several files apart. The sizes
// are known, so a file that looks like a heading cannot confuse it. A file
// that changed its size in the meantime ends the batch.
func splitHeads(out []byte, names, files []string, sizes []int) map[string][]byte {
	result := map[string][]byte{}
	for i, file := range files {
		heading := fmt.Sprintf("==> %s <==\n", file)
		if i > 0 {
			heading = "\n" + heading
		}
		rest, ok := bytes.CutPrefix(out, []byte(heading))
		if !ok || len(rest) < sizes[i] {
			return nil
		}
		result[names[i]] = bytes.Clone(rest[:sizes[i]])
		out = rest[sizes[i]:]
	}
	if len(out) != 0 {
		return nil
	}
	return result
}
