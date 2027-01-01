package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/advice"
	"provaset/internal/model"
)

// Where dnf, dnf5 and yum keep what they have loaded. All of it is readable by
// every account.
const (
	dnfCache  = "/var/cache/dnf"
	dnf5Cache = "/var/cache/libdnf5"
	yumCache  = "/var/cache/yum"
	repoDir   = "/etc/yum.repos.d"
)

const (
	maxRepoDirs   = 128
	maxRepoFiles  = 64
	maxRepoFile   = 1 << 20
	maxIndexBytes = 1 << 20
)

// Advisories reads the advisories that the package manager of the target keeps on
// disk and adds what is about installed packages to facts. facts must hold os and
// pkg. It is for the distributions of model.AsksItself and does nothing on others.
//
// Without a copy the fact is unknown. That is never a list without entries: a
// machine that has not asked its repositories for a year has no advisories either.
func Advisories(ctx context.Context, t Transport, facts *model.Facts) error {
	if facts == nil {
		return errors.New("collect.Advisories: no facts to extend")
	}
	if err := checkCall("collecting facts", ctx, t, nil); err != nil {
		return err
	}
	if facts.OS == nil || facts.Pkg == nil || facts.Advisories != nil || !model.AsksItself(facts.OS.ID) {
		return nil
	}
	c := &collector{t: t, live: t.Live(), facts: facts}
	fact, err := c.advisories(ctx)
	if err := c.lost(ctx); err != nil {
		return fmt.Errorf("collecting facts: %w", err)
	}
	if err != nil {
		c.unknown(model.UnknownAdvisories, why(err))
		return nil
	}
	facts.Advisories = fact
	return nil
}

// copyOf is the copy of one repository on the target.
type copyOf struct {
	id, dir string
	index   advice.Index
}

func (c *collector) advisories(ctx context.Context) (*model.AdvisoriesFact, error) {
	copies, err := c.repoCopies(ctx)
	if err != nil {
		return nil, err
	}
	if len(copies) == 0 {
		return nil, errors.New("the package manager keeps no copy of its repositories on this machine, so it has nothing to say about flaws")
	}
	enabled, err := c.repoSettings(ctx)
	if err != nil {
		return nil, err
	}
	list := advice.New(func(name string) (arch, module string, ok bool) {
		p, ok := c.facts.Pkg[name]
		return p.Arch, p.Module, ok
	})
	out := &model.AdvisoriesFact{Repos: []model.AdvisoryRepo{}, Pinned: c.pinned(ctx)}
	without := 0
	for _, repo := range copies {
		if on, known := enabled[repo.id]; known && !on || !known && len(enabled) > 0 {
			continue // left over from a repository that is not in use any more
		}
		text, err := c.readFile(ctx, repo.dir+"/repomd.xml", maxIndexBytes)
		if err == nil {
			repo.index, err = advice.ReadIndex(text)
		}
		if err != nil {
			return nil, fmt.Errorf("the copy of the repository %s: %w", repo.id, err)
		}
		if repo.index.File == "" {
			without++
			continue
		}
		if err := c.readAdvisories(ctx, repo, list); err != nil {
			return nil, fmt.Errorf("the advisories of the repository %s: %w", repo.id, err)
		}
		out.Repos = append(out.Repos, model.AdvisoryRepo{ID: repo.id, Time: repo.index.Time})
	}
	if len(out.Repos) == 0 {
		return nil, fmt.Errorf("none of the %d repositories of this machine has advisories", without)
	}
	for id, on := range enabled {
		if on && !slices.ContainsFunc(copies, func(r copyOf) bool { return r.id == id }) {
			out.Missing = append(out.Missing, id)
		}
	}
	slices.Sort(out.Missing)
	out.Missing = out.Missing[:min(len(out.Missing), maxRepoDirs)]
	out.Packages = list.Packages()
	return out, nil
}

// readAdvisories reads the file that the table of contents names. yum gives it
// another name, and dnf5 can keep the second packing of Fedora.
func (c *collector) readAdvisories(ctx context.Context, repo copyOf, list *advice.List) error {
	names := []string{repo.index.File}
	if at := strings.Index(repo.index.File, "updateinfo.xml"); at >= 0 {
		names = append(names, repo.index.File[at:])
	}
	entries, err := c.readDir(ctx, repo.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir && strings.Contains(e.Name, "updateinfo.xml") && !slices.Contains(names, e.Name) {
			names = append(names, e.Name)
		}
	}
	for _, name := range names {
		if !slices.ContainsFunc(entries, func(e DirEntry) bool { return e.Name == name && !e.IsDir }) {
			continue
		}
		raw, err := c.readFile(ctx, repo.dir+"/"+name, advice.MaxPacked)
		if err != nil {
			return err
		}
		text, err := advice.Unpack(raw)
		if err != nil {
			return err
		}
		return list.Read(ctx, text)
	}
	return errors.New("the package manager has not loaded them")
}

// cacheDirRE is the name of the copy of a repository: its id and a hash of its
// address.
var cacheDirRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.:@+-]{0,110})-[0-9a-f]{16}$`)

var repoIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}$`)

// repoCopies lists the copies of repositories.
func (c *collector) repoCopies(ctx context.Context) ([]copyOf, error) {
	var out []copyOf
	add := func(id, dir string) error {
		have, _, err := c.exists(ctx, dir+"/repomd.xml")
		if err != nil {
			return err
		}
		if have {
			if out = append(out, copyOf{id: id, dir: dir}); len(out) > maxRepoDirs {
				return fmt.Errorf("the package manager keeps more than %d repositories", maxRepoDirs)
			}
		}
		return nil
	}
	for _, base := range []string{dnfCache, dnf5Cache} {
		entries, err := c.list(ctx, base)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if m := cacheDirRE.FindStringSubmatch(e.Name); m != nil && e.IsDir {
				if err := add(m[1], base+"/"+e.Name+"/repodata"); err != nil {
					return nil, err
				}
			}
		}
	}
	// yum: /var/cache/yum/x86_64/2/amzn2-core
	if len(out) == 0 {
		dirs := []string{yumCache}
		for level := 0; level < 3; level++ {
			var next []string
			for _, dir := range dirs {
				entries, err := c.list(ctx, dir)
				if err != nil {
					return nil, err
				}
				for _, e := range entries {
					if e.IsDir && repoIDRE.MatchString(e.Name) {
						next = append(next, dir+"/"+e.Name)
					}
				}
			}
			if dirs = next; len(dirs) > maxRepoDirs {
				return nil, fmt.Errorf("the package manager keeps more than %d repositories", maxRepoDirs)
			}
		}
		for _, dir := range dirs {
			if err := add(path.Base(dir), dir); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// list is readDir for a directory that may be missing.
func (c *collector) list(ctx context.Context, dir string) ([]DirEntry, error) {
	entries, err := c.readDir(ctx, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}

// repoSettings says which repositories are switched on. Nothing else of these files
// is kept: an address can hold a password.
func (c *collector) repoSettings(ctx context.Context) (map[string]bool, error) {
	entries, err := c.list(ctx, repoDir)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	n := 0
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".repo") {
			continue
		}
		if n++; n > maxRepoFiles {
			return nil, fmt.Errorf("%s has more than %d files", repoDir, maxRepoFiles)
		}
		text, err := c.readFile(ctx, repoDir+"/"+e.Name, maxRepoFile)
		if err != nil {
			return nil, err
		}
		readRepoFile(string(text), out)
	}
	return out, nil
}

// readRepoFile notes for each section of a .repo file whether it is enabled, which
// is the default.
func readRepoFile(text string, out map[string]bool) {
	id := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			id = ""
			if end := strings.IndexByte(line, ']'); end > 0 && repoIDRE.MatchString(line[1:end]) && line[1:end] != "main" {
				id = line[1:end]
				out[id] = true
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if ok && id != "" && strings.EqualFold(strings.TrimSpace(name), "enabled") {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "0", "no", "false", "off":
				out[id] = false
			default:
				out[id] = true
			}
		}
	}
}

// pinned returns the release that the repositories of Amazon Linux 2023 are held at.
// The system asks for the updates of the release that is installed until somebody
// names another one, so its list has no fix of a later release.
func (c *collector) pinned(ctx context.Context) string {
	if c.facts.OS.ID != "amzn" || c.facts.OS.VersionID != "2023" {
		return ""
	}
	for _, file := range []string{"/etc/dnf/vars/releasever", "/etc/yum/vars/releasever"} {
		if text, err := c.readFile(ctx, file, 256); err == nil {
			if value := strings.TrimSpace(string(text)); value == "latest" {
				return ""
			} else if repoIDRE.MatchString(value) && len(value) <= 64 {
				return value
			}
		}
	}
	version, _, _ := strings.Cut(c.facts.Pkg["system-release"].Version, "-")
	if len(version) > 64 {
		return ""
	}
	return version
}
