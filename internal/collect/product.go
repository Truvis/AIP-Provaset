package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"provaset/internal/model"
)

// productProbe is the fixed way to ask one product for its version.
type productProbe struct {
	// program is its name in the catalogue of the fact instances.
	program string
	// commands are tried in order until one is found on the target. Each
	// only prints a version and exits.
	commands [][]string
	// version extracts the version from the combined stderr and stdout.
	version *regexp.Regexp
	// other matches output of a compatible product with its own version
	// numbers, which must not be reported under this product's name.
	other *regexp.Regexp
}

// productProbes is the closed table behind the product fact. The names are
// model.KnownProducts.
//
// "sshd -V" prints the version on every OpenSSH release: as its answer since
// 9.2, and before that as the first line of the usage text it prints for an
// option it does not know. Both end without starting a daemon.
var productProbes = map[string]productProbe{
	model.ProductNginx: {
		program:  "nginx",
		commands: [][]string{{"nginx", "-v"}, {"/usr/local/nginx/sbin/nginx", "-v"}},
		version:  nginxVersionRE,
		other:    nginxOtherRE,
	},
	model.ProductOpenSSH: {
		program:  "sshd",
		commands: [][]string{{"sshd", "-V"}},
		version:  regexp.MustCompile(`(?m)^OpenSSH_([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:p[0-9]+)?)`),
	},
	model.ProductHTTPD: {
		program:  "httpd",
		commands: [][]string{{"httpd", "-v"}, {"apache2", "-v"}, {"/usr/local/apache2/bin/httpd", "-v"}},
		version:  regexp.MustCompile(`(?m)^Server version: Apache/([0-9]+\.[0-9]+\.[0-9]+)`),
	},
}

// productFiles holds the full names under which a product command can be found
// in commandPath. The product collector runs them when a target has more than
// one of them.
var productFiles = func() map[string]bool {
	out := map[string]bool{}
	for _, probe := range productProbes {
		for _, argv := range probe.commands {
			if !strings.HasPrefix(argv[0], "/") {
				for _, dir := range strings.Split(commandPath, ":") {
					out[path.Join(dir, argv[0])] = true
				}
			}
		}
	}
	return out
}()

// collectProduct fills facts.Product[name] with the version the product
// reports about itself.
//
// The version is that of the first program in the search order. Programs of
// the same product in the other places go to Others (otherPrograms).
//
// A product whose command is not on the target has no entry: it is known
// not to be installed in any location the engine looks at. A command that
// runs and gives no usable version is unknown. Offline no command can run,
// so the engine looks for the binaries on disk instead (offlineProduct).
func (c *collector) collectProduct(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactProduct); err != nil {
		return err
	}
	unknownPath := model.UnknownProduct(r.Name)
	if r.Name == model.ProductTomcat {
		return c.collectTomcat(ctx)
	}
	probe, ok := productProbes[r.Name]
	if !ok {
		// ValidateRequest only lets known products through, so this is a
		// table that is out of step with the catalogue.
		c.unknown(unknownPath, "the engine has no version command for this product")
		return nil
	}
	ensure := func() {
		if c.facts.Product == nil {
			c.facts.Product = map[string]model.ProductFact{}
		}
	}
	if !c.live {
		found, err := c.offlineProduct(ctx, probe)
		switch {
		case err != nil:
			c.unknown(unknownPath, "offline rootfs: "+why(err))
		case len(found) > 0:
			c.unknown(unknownPath, fmt.Sprintf(reasonOfflineProduct, found[0].path))
			if len(found) > 1 {
				c.unknown(model.UnknownProductOthers(r.Name), fmt.Sprintf("offline rootfs: %s is there next to %s and its version command cannot run", found[1].path, found[0].path))
			}
		default:
			ensure()
		}
		return nil
	}
	for _, argv := range probe.commands {
		res, err := c.run(ctx, argv...)
		if errors.Is(err, ErrCommandNotFound) {
			continue
		}
		if err != nil {
			c.unknown(unknownPath, argv[0]+" "+argv[1]+": "+why(err))
			return nil
		}
		out := string(res.Stderr) + "\n" + string(res.Stdout)
		if m := probe.version.FindStringSubmatch(out); m != nil && productVerRE.MatchString(m[1]) {
			others, asked, err := c.otherPrograms(ctx, probe, m[1])
			if err != nil {
				c.unknown(model.UnknownProductOthers(r.Name), why(err))
			}
			if reason, idle := c.otherBuild(ctx, probe.program, argv[0], asked); reason != "" && !(idle && err != nil) {
				c.unknown(unknownPath, reason)
				if idle {
					c.unknown(model.UnknownProductOthers(r.Name), reason)
				}
				return nil
			}
			ensure()
			c.facts.Product[r.Name] = model.ProductFact{Version: m[1], Others: others}
			return nil
		}
		if probe.other != nil {
			if m := probe.other.FindStringSubmatch(out); m != nil {
				c.unknown(unknownPath, "the binary reports "+m[1]+", which has its own version numbers")
				return nil
			}
		}
		c.unknown(unknownPath, argv[0]+" "+argv[1]+" printed no version this engine recognises")
		return nil
	}
	// None of the commands exists: not installed.
	ensure()
	return nil
}

// maxProductPrograms bounds the programs of one product that are asked.
const maxProductPrograms = 16

// otherPrograms asks the further programs of a product for their version. A
// hand-built nginx in /usr/local is often still next to the package of the
// distribution, or the other way round, and only one of them is first in the
// search order. It returns the versions that differ from first, sorted, and the
// program files that gave a version, links followed.
//
// A program that gives no version is an error: the answer about this product
// is then not complete.
func (c *collector) otherPrograms(ctx context.Context, probe productProbe, first string) ([]string, map[string]bool, error) {
	programs, err := c.productPrograms(ctx, probe)
	if err != nil {
		return nil, nil, err
	}
	if len(programs) < 2 {
		return nil, nil, nil // nothing but the program that has answered
	}
	seen, asked := map[string]bool{first: true}, map[string]bool{}
	var out []string
	var failed error
	for _, program := range programs {
		p := program.path
		argv := []string{p, probe.commands[0][1]}
		res, err := c.run(ctx, argv...)
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			failed = fmt.Errorf("%s %s: %w", printable(p, 120), argv[1], err)
			continue
		}
		text := string(res.Stderr) + "\n" + string(res.Stdout)
		m := probe.version.FindStringSubmatch(text)
		if m == nil || !productVerRE.MatchString(m[1]) {
			if probe.other != nil && probe.other.MatchString(text) {
				asked[program.file] = true
				continue // a compatible product with its own version numbers
			}
			failed = fmt.Errorf("%s %s printed no version this engine recognises", printable(p, 120), argv[1])
			continue
		}
		asked[program.file] = true
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out, asked, failed
}

// offlineProduct returns the programs of a product that exist on a target
// where nothing can run. See productPrograms.
func (c *collector) offlineProduct(ctx context.Context, probe productProbe) ([]productProgram, error) {
	return c.productPrograms(ctx, probe)
}

// productProgram is one binary of a product: the name under which it was found and
// the file that this leads to.
type productProgram struct{ path, file string }

// productPrograms returns the binaries of a product that exist on the target,
// in the order in which a command would be found, each file once.
//
// It looks in the places where a live target would find the command: every
// directory of commandPath for a plain name, and the fixed install locations
// as they are. "Not there" therefore means the same offline as live, and has
// the same limit: a build installed anywhere else is not seen. Offline the
// version of a binary that is there stays unknown, because only running it
// would tell. A place that cannot be checked is an error, never an absence.
//
// Two names for one file count once: /sbin is /usr/sbin on most systems.
func (c *collector) productPrograms(ctx context.Context, probe productProbe) ([]productProgram, error) {
	var out []productProgram
	seen := map[string]bool{}
	for _, argv := range probe.commands {
		candidates := []string{argv[0]}
		if !strings.HasPrefix(argv[0], "/") {
			candidates = candidates[:0]
			for _, dir := range strings.Split(commandPath, ":") {
				candidates = append(candidates, path.Join(dir, argv[0]))
			}
		}
		for _, p := range candidates {
			found, isDir, err := c.exists(ctx, p)
			if err != nil {
				return nil, err
			}
			if !found || isDir {
				continue
			}
			file, err := resolveVia(ctx, c.t, p)
			if err != nil {
				return nil, err
			}
			if !seen[file] && len(out) < maxProductPrograms {
				seen[file] = true
				out = append(out, productProgram{path: p, file: file})
			}
		}
	}
	return out, nil
}
