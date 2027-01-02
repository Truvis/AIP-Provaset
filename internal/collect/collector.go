package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"provaset/internal/model"
)

// Reasons used for facts that an offline target cannot have.
const (
	reasonOfflineRuntime = "offline rootfs: no runtime state"
	reasonOfflineProduct = "offline rootfs: %s is there and its version command cannot run"
)

// Limits that keep one hostile or broken target from exhausting the scanner.
const (
	// maxGlobMatches caps the files one include pattern may expand to.
	maxGlobMatches = 1024
	// maxReasonLen keeps reasons well inside the schema limit of 500.
	maxReasonLen = 300
)

// Package database caps. They are variables so that tests can lower them.
var (
	// maxPkgDBBytes caps a text package database (dpkg status, apk
	// installed) and the output of "rpm -qa".
	maxPkgDBBytes int64 = 64 << 20
	// maxRPMDBBytes caps a binary rpm database copied for go-rpmdb.
	maxRPMDBBytes int64 = 512 << 20
)

// errDenied marks a file the deny list forbids, by its own name or by the
// name a symbolic link resolves to.
var errDenied = errors.New("path is on the deny list")

// errLinkLeaves marks a requested path whose symbolic link leads outside the
// directories a request may read.
var errLinkLeaves = errors.New("symbolic link leads outside the allowed paths")

// now is replaced in tests.
var now = func() time.Time { return time.Now().UTC() }

// collector is the state of one Collect call.
type collector struct {
	t     Transport
	live  bool
	facts *model.Facts

	// procs caches the process list, which is read once per collection.
	procs     *procSnapshot
	procsErr  string
	procsDone bool

	// units remembers what the unit collector read from the systemd
	// directories, which are the same for every unit.
	units unitFiles

	// kmods holds what the kmod collector read, which is the same for every
	// module.
	kmods kmodState

	// memo holds the files this collection has read.
	memo fileMemo

	// spent is what the request that is being served has used up.
	spent spending

	// traced collects the paths that were looked at, when somebody wants to
	// know them.
	traced map[string]bool

	// found is what the instances collector found out about the target, which
	// is the same for every program.
	found *discovery

	// log is that of the transport, nil when nobody wants one.
	log *model.Tracer
}

// Collect gathers os and pkg, which are always collected, and every
// requested fact. Requests are de-duplicated by FactRequest.ID. Each request
// is checked with ValidateRequest first, and an invalid request is an
// error: nothing is collected for a set that contains one.
//
// A fact that cannot be collected is listed in Facts.Unknown under its
// canonical path with a reason, and collection goes on. Two kv requests for
// one path with different formats make that path unknown. The returned
// document has Target filled in and is normalised (Facts.Normalize).
//
// The error is for failures that leave nothing to report: an invalid
// request, a missing transport, a cancelled context or a connection that was
// lost on the way (ErrConnectionLost).
func Collect(ctx context.Context, t Transport, reqs []model.FactRequest) (*model.Facts, error) {
	if err := checkCall("collecting facts", ctx, t, reqs); err != nil {
		return nil, err
	}
	kind := t.Kind()
	id := printable(t.ID(), 256)
	if id == "" {
		id = kind
	}
	c := &collector{
		t:    t,
		live: t.Live(),
		log:  tracerOf(t),
		facts: &model.Facts{
			Target: &model.TargetInfo{ID: id, Transport: kind, CollectedAt: now().Truncate(time.Second)},
		},
	}

	for _, always := range []struct {
		fact string
		read func(context.Context)
	}{{model.FactOS, c.collectOS}, {model.FactPkg, c.collectPkg}} {
		b := c.beginFact(always.fact)
		always.read(ctx)
		c.endFact(b, always.fact, model.FactRequest{Fact: always.fact})
	}
	if err := c.lost(ctx); err != nil {
		return nil, fmt.Errorf("collecting facts: %w", err)
	}
	if err := c.serve("collecting facts", ctx, reqs); err != nil {
		return nil, err
	}
	return c.facts, nil
}

// Extend collects more facts from the target that facts came from and adds
// them to facts. It is for a caller that decides what to ask next from what
// is known already: Collect with no requests gives os and pkg, Extend adds
// the rest. The rules are those of Collect.
//
// Two kv requests for one path with different formats are only seen as a
// conflict inside one call, so all kv requests belong in the same call.
//
// On an error facts may hold a part of what was asked for and must not be
// used.
func Extend(ctx context.Context, t Transport, facts *model.Facts, reqs []model.FactRequest) error {
	if facts == nil {
		return errors.New("collect.Extend: no facts to extend")
	}
	if err := checkCall("collecting facts", ctx, t, reqs); err != nil {
		return err
	}
	c := &collector{t: t, live: t.Live(), facts: facts, log: tracerOf(t)}
	return c.serve("collecting facts", ctx, reqs)
}

// checkCall is the part of Collect and Extend that runs before anything
// touches the target. caller names the function in errors.
func checkCall(caller string, ctx context.Context, t Transport, reqs []model.FactRequest) error {
	for _, r := range reqs {
		if err := ValidateRequest(r); err != nil {
			return err
		}
	}
	if t == nil {
		return errors.New(caller + ": no transport")
	}
	if err := ctxErr(ctx); err != nil {
		return fmt.Errorf("%s: %w", caller, err)
	}
	switch kind := t.Kind(); kind {
	case model.TransportLocal, model.TransportRootfs, model.TransportSSH, model.TransportDocker:
		return nil
	default:
		return fmt.Errorf("%s: transport kind %q is not one this package knows", caller, printable(kind, 32))
	}
}

// serve collects every distinct request into c.facts and normalises them.
func (c *collector) serve(caller string, ctx context.Context, reqs []model.FactRequest) error {
	unique, conflict := dedupeRequests(reqs)
	for _, r := range unique {
		if r.Fact == model.FactKmod {
			if c.kmods.wanted == nil {
				c.kmods.wanted = map[string]bool{}
			}
			c.kmods.wanted[moduleName(r.Name)] = true
		}
	}
	c.ahead(ctx, unique)
	for _, r := range unique {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%s: %w", caller, err)
		}
		if conflict[r.ID()] {
			for _, path := range r.UnknownPaths() {
				c.unknown(path, "requested with two different formats, and both cannot hold: the fact is keyed by path alone")
			}
			continue
		}
		name := FactName(r)
		b := c.beginFact(name)
		if err := c.collectOne(ctx, r); err != nil {
			return err
		}
		c.endFact(b, name, r)
		if err := c.lost(ctx); err != nil {
			return fmt.Errorf("%s: %w", caller, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", caller, err)
	}
	c.facts.Normalize()
	return nil
}

// dedupeRequests keeps the first request of each ID, in order, and reports
// the IDs that were requested with more than one format. Requests that name
// settings are joined: one read of a file serves the keys of all of them, and
// no key is lost.
func dedupeRequests(reqs []model.FactRequest) ([]model.FactRequest, map[string]bool) {
	index := map[string]int{}
	conflict := map[string]bool{}
	var unique []model.FactRequest
	for _, r := range reqs {
		id := r.ID()
		if i, ok := index[id]; ok {
			if unique[i].Format != r.Format {
				conflict[id] = true
			}
			unique[i].Keys = unique[i].Keys.Merge(r.Keys)
			continue
		}
		index[id] = len(unique)
		unique = append(unique, r)
	}
	return unique, conflict
}

// collectOne serves one request. Every collector validates its request
// again before using a parameter, so that no code path reaches a transport
// with an unchecked name, key or path. The error is only for a request that
// fails that check.
func (c *collector) collectOne(ctx context.Context, r model.FactRequest) error {
	if err := validateServed(r); err != nil {
		return err
	}
	c.spent = spending{}
	switch r.Fact {
	case model.FactUnit:
		return c.collectUnit(ctx, r)
	case model.FactListeners:
		return c.collectListeners(ctx, r)
	case model.FactSSHD:
		return c.collectSSHD(ctx, r)
	case model.FactNginx:
		return c.collectNginx(ctx, r)
	case model.FactKV:
		return c.collectKV(ctx, r)
	case model.FactFile:
		return c.collectFile(ctx, r)
	case model.FactSysctl:
		return c.collectSysctl(ctx, r)
	case model.FactProc:
		return c.collectProc(ctx, r)
	case model.FactProduct:
		return c.collectProduct(ctx, r)
	case model.FactKernel:
		return c.collectKernel(ctx, r)
	case model.FactKmod:
		return c.collectKmod(ctx, r)
	case model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		return c.collectConf(ctx, r)
	case model.FactHTTPD:
		return c.collectHTTPD(ctx, r)
	case model.FactPHP:
		return c.collectPHP(ctx, r)
	case model.FactInstances:
		return c.collectInstances(ctx, r)
	}
	return fmt.Errorf("invalid fact request: fact %q has no collector", r.Fact)
}

// validateServed is ValidateRequest for a request that dedupeRequests made.
// It may hold more keys than one entry of a detection may list.
func validateServed(r model.FactRequest) error {
	keys := r.Keys.List()
	for len(keys) > model.MaxKeys {
		part := r
		part.Keys = model.Keys(keys[:model.MaxKeys]...)
		if err := ValidateRequest(part); err != nil {
			return err
		}
		keys = keys[model.MaxKeys:]
	}
	r.Keys = model.Keys(keys...)
	return ValidateRequest(r)
}

// recheck is the validation every collector runs on its own request. want is
// the fact the collector serves.
func recheck(r model.FactRequest, want string) error {
	if r.Fact != want {
		return fmt.Errorf("invalid fact request: collector for %q was given %q", want, r.Fact)
	}
	return validateServed(r)
}

// unknown records a fact that could not be collected.
func (c *collector) unknown(path, reason string) {
	reason = printable(reason, maxReasonLen)
	if reason == "" {
		reason = "not collected"
	}
	c.facts.AddUnknown(path, reason)
}

// why turns a transport error into a short reason: the cause, with the path
// when the error names one. The text never carries file content.
func why(err error) string {
	reason := cause(err)
	var pe *fs.PathError
	if errors.As(err, &pe) && strings.HasPrefix(pe.Path, "/") && !strings.Contains(reason, pe.Path) {
		return pe.Path + ": " + reason
	}
	return reason
}

// reasonAt is why with the path p in front, unless the reason already starts
// with it.
func reasonAt(p string, err error) string {
	reason := why(err)
	if strings.HasPrefix(reason, p+": ") {
		return reason
	}
	return p + ": " + reason
}

// cause names the kind of failure.
func cause(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrOffline):
		return "offline rootfs: no commands can run"
	case errors.Is(err, ErrCommandNotFound):
		return "the command is not installed on the target"
	case errors.Is(err, ErrTooLarge):
		return "the source is larger than the size cap"
	case errors.Is(err, errDenied):
		return "the file is on the deny list"
	case errors.Is(err, errLinkLeaves):
		return "a symbolic link leads outside the allowed paths"
	case errors.Is(err, errSymlinkLoop):
		return "too many levels of symbolic links"
	case errors.Is(err, errNotRegular):
		return "not a regular file"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, errTooSlow):
		return errTooSlow.Error()
	case errors.Is(err, ErrRation):
		return ErrRation.Error()
	case errors.Is(err, ErrOver):
		return ErrOver.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case isNotExist(err):
		return "does not exist"
	case errors.Is(err, errInvalidArgv):
		return "a name or path has characters that cannot be passed to the target safely"
	}
	return printable(err.Error(), 200)
}

// commands is the closed set of programs collectors may run, together with
// productFiles. Transports use a few more for file access (stat, head, find,
// readlink), which never pass through here.
var commands = map[string]bool{
	"systemctl":  true,
	"rc-service": true,
	"ss":         true,
	"sshd":       true,
	"nginx":      true,
	"httpd":      true,
	"apache2":    true,
	"rpm":        true,
	"ps":         true,
	"dpkg-query": true, // which package a file belongs to
	"apk":        true, // the same
	"find":       true, // names below a directory. It hands them to stat, and in running.go to cat, awk and grep
	"getcap":     true, // which programs have rights of their own
	"tail":       true, // the end of an archive, where the names of its files stand
	"cut":        true, // the first column of the list of the parts of the kernel
	"dumpe2fs":   true, // with -h alone: the features of a disk with ext4
	"ip":         true, // "xfrm state count" and "xfrm policy count" alone
	// Fixed install locations of source builds, tried when the name is not
	// in the command path.
	"/usr/local/nginx/sbin/nginx":  true,
	"/usr/local/apache2/bin/httpd": true,
}

// run executes one of the fixed commands. argv is assembled inside this
// package. Parameters from content reach it only after validation and only
// as separate arguments.
func (c *collector) run(ctx context.Context, argv ...string) (*CommandResult, error) {
	if len(argv) == 0 || !commands[argv[0]] && !productFiles[argv[0]] {
		return nil, fmt.Errorf("%w: command is not in the collector's list", errInvalidArgv)
	}
	if err := validateArgv(argv); err != nil {
		return nil, err
	}
	if !c.live {
		return nil, ErrOffline
	}
	return c.t.Run(ctx, argv, DefaultCommandTimeout)
}

// runBig is run with a larger output cap, for package lists.
func (c *collector) runBig(ctx context.Context, maxOut int64, argv ...string) (*CommandResult, error) {
	if cr, ok := c.t.(cappedRunner); ok && c.live && len(argv) > 0 && commands[argv[0]] {
		if err := validateArgv(argv); err != nil {
			return nil, err
		}
		return cr.runCapped(ctx, argv, maxOut)
	}
	return c.run(ctx, argv...)
}

// readFile reads a file that a collector chose itself: a fixed path, or a
// path named by the target's own configuration (an Include line). The deny
// list applies to the path as written and to the path it resolves to.
func (c *collector) readFile(ctx context.Context, p string, maxBytes int64) ([]byte, error) {
	if err := checkTargetPath(p); err != nil {
		return nil, err
	}
	p = cleanAbs(p)
	c.trace(p)
	if model.DeniedPath(p) {
		return nil, fmt.Errorf("%s: %w", p, errDenied)
	}
	if data, ok := c.memo.files[p]; ok {
		c.fromMemory(p, len(data))
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%s: %d bytes, cap %d: %w", p, len(data), maxBytes, ErrTooLarge)
		}
		return data, nil
	}
	if known, ok := c.memo.stats[p]; ok && isNotExist(known.err) {
		return nil, known.err // stat has said so
	}
	resolved, err := resolveVia(ctx, c.t, p)
	if err != nil {
		return nil, err
	}
	if model.DeniedPath(resolved) {
		return nil, fmt.Errorf("%s resolves to %s: %w", p, resolved, errDenied)
	}
	data, err := c.t.ReadFile(ctx, resolved, maxBytes)
	if err == nil {
		c.keepFile(p, data)
	}
	return data, err
}

// linkDestinations are directories a requested path may resolve into in
// addition to the allowlist itself. Distributions keep vendor defaults
// under /usr and generated configuration under /run, and link to both from
// /etc.
var linkDestinations = []string{"/usr/share/", "/usr/lib/", "/usr/etc/", "/lib/", "/run/"}

// linkDenied are directories under linkDestinations that hold secrets.
var linkDenied = []string{"/run/secrets/", "/run/credentials/", "/run/keys/"}

// resolveRequested maps a path from a kv or file request to the real file
// it names. The request path is validated again. The resolved path must not
// be on the deny list and must stay inside the allowlist or one of
// linkDestinations, so a link under /etc cannot be used to read a file the
// allowlist would never grant.
func (c *collector) resolveRequested(ctx context.Context, p string) (string, error) {
	if err := model.ValidatePath(p); err != nil {
		return "", fmt.Errorf("invalid fact request: %w", err)
	}
	if known, ok := c.memo.stats[p]; ok && known.err != nil {
		return "", known.err // a look at many files has said so
	}
	resolved := c.memo.real[p]
	if resolved == "" {
		var err error
		if resolved, err = resolveVia(ctx, c.t, p); err != nil {
			return "", err
		}
	}
	if err := mayLeadTo(p, resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// mayLeadTo says why a requested path must not be read at the place where it leads.
func mayLeadTo(p, resolved string) error {
	if resolved == p {
		return nil
	}
	if model.DeniedPath(resolved) || model.SecretFile(resolved) {
		return fmt.Errorf("%s resolves to %s: %w", p, resolved, errDenied)
	}
	for _, d := range linkDenied {
		if strings.HasPrefix(resolved, d) {
			return fmt.Errorf("%s resolves to %s: %w", p, resolved, errLinkLeaves)
		}
	}
	for _, prefix := range append(model.AllowedPathPrefixes(), linkDestinations...) {
		if strings.HasPrefix(resolved, prefix) && len(resolved) > len(prefix) {
			return nil
		}
	}
	return fmt.Errorf("%s resolves to %s: %w", p, resolved, errLinkLeaves)
}

// exists reports whether a path is there. The error is set when the answer
// could not be obtained (permission, timeout). A path that is not there is
// not an error.
func (c *collector) exists(ctx context.Context, p string) (found, isDir bool, err error) {
	fi, err := c.stat(ctx, p)
	switch {
	case err == nil:
		return true, fi.IsDir, nil
	case isNotExist(err):
		return false, false, nil
	}
	return false, false, fmt.Errorf("%s: %w", p, err)
}

// goPattern writes one component of a glob(3) pattern the way path.Match
// reads it. The two differ inside brackets: glob(3) negates with "!" as well
// as "^" and knows character classes such as [[:alpha:]], which Go has no
// form for. A pattern that uses one is an error, so that the caller does not
// read the wrong files.
func goPattern(seg string) (string, error) {
	out := []byte(seg)
	for i := 0; i < len(out); i++ {
		switch out[i] {
		case '\\':
			i++
		case '[':
			i++
			if i < len(out) && out[i] == '!' {
				out[i] = '^'
			}
			for ; i < len(out) && out[i] != ']'; i++ {
				if out[i] == '\\' {
					i++
				} else if out[i] == '[' && i+1 < len(out) && strings.IndexByte(":.=", out[i+1]) >= 0 {
					return "", errors.New("character classes in brackets are not supported")
				}
			}
		}
	}
	return string(out), nil
}

// withoutEscapes removes the backslash in front of any character.
func withoutEscapes(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// glob expands an absolute pattern with *, ? and [...] in any component,
// using ReadDir. Names that start with a dot match only a component that
// starts with a dot, as in glob(3). The result is sorted. A directory that
// does not exist matches nothing. A directory that cannot be listed is an
// error, because the result would be partial.
func (c *collector) glob(ctx context.Context, pattern string) ([]string, error) {
	if err := checkTargetPath(pattern); err != nil {
		return nil, err
	}
	dirs := []string{"/"}
	// listed holds paths that a listing showed and that are not links, so
	// they are there.
	listed := map[string]bool{}
	for _, seg := range splitPath(pattern) {
		if seg == ".." {
			return nil, fmt.Errorf("pattern %q contains \"..\"", printable(pattern, 120))
		}
		var next []string
		if !hasGlobMeta(seg) {
			seg = withoutEscapes(seg) // glob(3) drops the backslash of "conf\\.d"
			for _, d := range dirs {
				next = append(next, path.Join(d, seg))
			}
			dirs = next
			continue
		}
		match, err := goPattern(seg)
		if err == nil {
			_, err = path.Match(match, "")
		}
		if err != nil {
			return nil, fmt.Errorf("pattern %q: %w", printable(pattern, 120), err)
		}
		for _, d := range dirs {
			entries, err := c.readDir(ctx, d)
			if err != nil {
				if isNotExist(err) {
					continue
				}
				return nil, fmt.Errorf("%s: %w", d, err)
			}
			for _, e := range entries {
				// "\.r*.conf" names the dot too, and "[.]r*.conf" does not.
				if strings.HasPrefix(e.Name, ".") && !strings.HasPrefix(strings.TrimPrefix(seg, `\`), ".") {
					continue
				}
				if ok, _ := path.Match(match, e.Name); ok {
					next = append(next, path.Join(d, e.Name))
					listed[path.Join(d, e.Name)] = !e.IsSymlink
				}
			}
			if len(next) > maxGlobMatches {
				return nil, fmt.Errorf("pattern %q matches more than %d paths", printable(pattern, 120), maxGlobMatches)
			}
		}
		dirs = next
	}
	// Components after the last wildcard were appended unseen. Keep what is
	// there.
	var unseen []string
	for _, d := range dirs {
		if !listed[d] {
			unseen = append(unseen, d)
		}
	}
	c.look(ctx, unseen)
	var out []string
	for _, d := range dirs {
		if listed[d] {
			out = append(out, d)
			continue
		}
		found, _, err := c.exists(ctx, d)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out, nil
}
