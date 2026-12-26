package collect

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"provaset/internal/model"
)

// --- packages of the distribution ----------------------------------------------------------

// packaged reports whether a package manager puts files into the directory of a path.
// Policy of Debian (9.1.2) and of the FHS keeps /usr/local, /opt and /srv free of the
// packages of a distribution. Those of makers go to /opt, and are asked for too when the
// answer costs nothing more.
func packaged(p string) bool {
	return strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/") || strings.HasPrefix(p, "/lib") || strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/var/lib/")
}

var (
	dpkgOwnerRE = regexp.MustCompile(`^([a-z0-9][a-z0-9.+-]*)(?::[a-z0-9]+)?(?:, [^/]*)?: (/.*)$`)
	apkOwnerRE  = regexp.MustCompile(`^(/.*) is owned by (.+)-[0-9][^-]*-r[0-9]+$`)
)

// owners asks for the files of installations.
func (p *programs) owners(found []*installation) (owner map[string]string, reason string) {
	var files []string
	managed := false
	for _, in := range found {
		for _, t := range in.try {
			if t.from != "" {
				files = append(files, t.from)
				managed = managed || packaged(t.from) || len(in.e.packages) > 0
			}
		}
	}
	if !managed {
		return map[string]string{}, ""
	}
	return p.c.owners(p.ctx, files)
}

// owners asks the package manager which of the files belong to a package. reason is why it
// could not be asked.
func (c *collector) owners(ctx context.Context, files []string) (owner map[string]string, reason string) {
	owner = map[string]string{}
	files = uniqueStrings(files...)
	if len(files) == 0 {
		return owner, ""
	}
	manager := ""
	for _, f := range c.facts.Pkg {
		manager = f.Manager
		break
	}
	if manager == "" {
		return owner, "the list of packages cannot be read"
	}
	if !c.live {
		if manager == model.ManagerDpkg {
			return c.dpkgLists(ctx, files)
		}
		return owner, "offline rootfs: no commands can run"
	}
	for len(files) > 0 && ctx.Err() == nil {
		batch := files[:min(len(files), bulkSize)]
		files = files[len(batch):]
		var res *CommandResult
		var err error
		switch manager {
		case model.ManagerDpkg:
			res, err = c.run(ctx, append([]string{"dpkg-query", "-S", "--"}, batch...)...)
		case model.ManagerRPM:
			res, err = c.run(ctx, append([]string{"rpm", "-qf", "--queryformat", `%{NAME}\n`, "--"}, batch...)...)
		default:
			res, err = c.run(ctx, append([]string{"apk", "info", "-W", "--"}, batch...)...)
		}
		if err != nil {
			return owner, why(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n")
		switch manager {
		case model.ManagerDpkg:
			for _, line := range lines {
				if m := dpkgOwnerRE.FindStringSubmatch(line); m != nil {
					owner[m[2]] = m[1]
				}
			}
			if res.ExitCode > 1 {
				return owner, fmt.Sprintf("dpkg-query ended with %d", res.ExitCode)
			}
		case model.ManagerRPM:
			// One line for each file, "file /x is not owned by any package" among them.
			if len(lines) != len(batch) {
				return owner, "rpm gave an answer that cannot be read"
			}
			for i, line := range lines {
				if !strings.Contains(line, " ") {
					owner[batch[i]] = line
				}
			}
		default:
			for _, line := range lines {
				if m := apkOwnerRE.FindStringSubmatch(line); m != nil {
					owner[m[1]] = m[2]
				}
			}
		}
	}
	return owner, ""
}

// dpkgLists looks into the lists of files that dpkg keeps. It is for a file system that
// lies on the scanner itself.
func (c *collector) dpkgLists(ctx context.Context, files []string) (map[string]string, string) {
	owner := map[string]string{}
	files = slices.DeleteFunc(slices.Clone(files), func(f string) bool { return !packaged(f) })
	if len(files) == 0 {
		return owner, ""
	}
	const dir = "/var/lib/dpkg/info"
	entries, err := c.t.ReadDir(ctx, dir)
	if err != nil {
		return owner, reasonAt(dir, err)
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name, ".list")
		if !ok || ctx.Err() != nil {
			continue
		}
		data, err := c.t.ReadFile(ctx, dir+"/"+e.Name, 16<<20)
		if err != nil {
			return owner, reasonAt(dir+"/"+e.Name, err)
		}
		text := "\n" + string(data) + "\n"
		for _, f := range files {
			if strings.Contains(text, "\n"+f+"\n") || strings.HasPrefix(f, "/usr/lib/") && strings.Contains(text, "\n"+strings.TrimPrefix(f, "/usr")+"\n") {
				owner[f], _, _ = strings.Cut(name, ":")
			}
		}
	}
	return owner, ""
}
