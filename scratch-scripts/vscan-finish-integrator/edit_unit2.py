p = "internal/collect/unit.go"
text = open(p).read()
start = text.index("// unitFiles remembers directory listings")
end = text.index("func (c *collector) unitDir(ctx")
text = text[:start] + '''// unitFiles remembers directory listings, link targets and resolved paths for
// the length of one collection. Every unit is looked up in the same
// directories, and on a remote target each listing costs two commands. "Does
// not exist" is an answer and is kept too. Any other failure is not: the read
// is tried again for the next unit.
type unitFiles struct {
	dirs    map[string]answer[[]DirEntry]
	links   map[string]answer[string]
	real    map[string]answer[string]
	systemd bool // a systemd unit directory was found
}

type answer[T any] struct {
	value T
	err   error // nil or an error that matches fs.ErrNotExist
}

// remembered returns the answer kept for key, or reads it.
func remembered[T any](kept *map[string]answer[T], key string, read func() (T, error)) (T, error) {
	if a, ok := (*kept)[key]; ok {
		return a.value, a.err
	}
	v, err := read()
	if err == nil || isNotExist(err) {
		if *kept == nil {
			*kept = map[string]answer[T]{}
		}
		(*kept)[key] = answer[T]{v, err}
	}
	return v, err
}

''' + text[end:]
open(p, "w").write(text)
