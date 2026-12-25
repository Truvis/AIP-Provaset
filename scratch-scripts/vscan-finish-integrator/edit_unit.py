def sub(path, pairs):
    text = open(path).read()
    for old, new, count in pairs:
        assert text.count(old) == count, (path, text.count(old), old[:80])
        text = text.replace(old, new)
    open(path, "w").write(text)

sub("internal/collect/collector.go", [(
"""	procs     *procSnapshot
	procsErr  string
	procsDone bool
}
""",
"""	procs     *procSnapshot
	procsErr  string
	procsDone bool

	// units remembers what the unit collector read from the systemd
	// directories, which are the same for every unit.
	units unitFiles
}
""", 1)])

sub("internal/collect/unit.go", [
("""// collectUnit fills facts.Unit[name].""",
"""// unitFiles remembers directory listings, link targets and resolved paths for
// the length of one collection. Every unit is looked up in the same
// directories, and on a remote target each listing costs two commands. Only
// answers are kept: a read that failed is tried again for the next unit.
type unitFiles struct {
	dirs    map[string][]DirEntry
	links   map[string]string
	real    map[string]string
	systemd bool // a systemd unit directory was found
}

// remembered returns the value kept for key, or reads it and keeps it when
// the read succeeds.
func remembered[T any](kept *map[string]T, key string, read func() (T, error)) (T, error) {
	if v, ok := (*kept)[key]; ok {
		return v, nil
	}
	v, err := read()
	if err != nil {
		return v, err
	}
	if *kept == nil {
		*kept = map[string]T{}
	}
	(*kept)[key] = v
	return v, nil
}

func (c *collector) unitDir(ctx context.Context, dir string) ([]DirEntry, error) {
	return remembered(&c.units.dirs, dir, func() ([]DirEntry, error) { return c.t.ReadDir(ctx, dir) })
}

func (c *collector) unitLink(ctx context.Context, p string) (string, error) {
	return remembered(&c.units.links, p, func() (string, error) { return c.t.ReadLink(ctx, p) })
}

func (c *collector) unitRealDir(ctx context.Context, dir string) (string, error) {
	return remembered(&c.units.real, dir, func() (string, error) { return resolveVia(ctx, c.t, dir) })
}

// hasSystemdDirs reports whether the target has a systemd unit directory.
func (c *collector) hasSystemdDirs(ctx context.Context) (bool, error) {
	if c.units.systemd {
		return true, nil
	}
	have, err := c.anyExists(ctx, systemdUnitDirs...)
	c.units.systemd = have
	return have, err
}

// collectUnit fills facts.Unit[name].""", 1),
("""	hasSystemd, err := c.anyExists(ctx, systemdUnitDirs...)
""", """	hasSystemd, err := c.hasSystemdDirs(ctx)
""", 1),
("""	entries, err := c.t.ReadDir(ctx, systemdEtcDir)
""", """	entries, err := c.unitDir(ctx, systemdEtcDir)
""", 1),
("""			sub, err := c.t.ReadDir(ctx, systemdEtcDir+"/"+e.Name)
""", """			sub, err := c.unitDir(ctx, systemdEtcDir+"/"+e.Name)
""", 1),
("""			target, err := c.t.ReadLink(ctx, systemdEtcDir+"/"+e.Name)
""", """			target, err := c.unitLink(ctx, systemdEtcDir+"/"+e.Name)
""", 1),
("""		real, err := resolveVia(ctx, c.t, dir)
""", """		real, err := c.unitRealDir(ctx, dir)
""", 1),
("""		entries, err := c.t.ReadDir(ctx, dir)
""", """		entries, err := c.unitDir(ctx, dir)
""", 1),
("""			sub, err := c.t.ReadDir(ctx, dir+"/"+e.Name)
""", """			sub, err := c.unitDir(ctx, dir+"/"+e.Name)
""", 1),
])
