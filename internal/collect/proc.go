package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"provaset/internal/model"
)

// commLen is the length the kernel truncates a process name to.
const commLen = 15

// maxProcs bounds the fallback walk of /proc.
const maxProcs = 8192

// maxCmdlineBytes caps one /proc/<pid>/cmdline.
const maxCmdlineBytes = 128 << 10

// psArgvs are tried in order. The first form is POSIX and procps. BusyBox
// builds without -e list every process by default.
var psArgvs = [][]string{
	{"ps", "-e", "-o", "pid=,comm="},
	{"ps", "-o", "pid=,comm="},
}

// procSnapshot is the process list of a target at one moment.
type procSnapshot struct {
	names map[string]bool
	pids  map[string][]string // process ids by name
	// complete is false when the list is known to leave processes out:
	// process 1 is not visible, which happens when /proc is mounted with
	// hidepid for an account that is not root. A name that is in the list
	// is still running. A name that is not might be hidden.
	complete bool
}

// collectProc fills facts.Proc[name]. The name is compared with the kernel's
// process name (comm), which is cut to 15 bytes, so a longer requested name
// matches on its first 15 bytes. A process has the name of the link that it
// was started by, so "not running" is only said when no process has the program
// file of that name either. Offline it is unknown.
func (c *collector) collectProc(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactProc); err != nil {
		return err
	}
	unknownPath := model.UnknownProc(r.Name)
	if !c.live {
		c.unknown(unknownPath, reasonOfflineRuntime)
		return nil
	}
	if c.processSnapshot(ctx) == nil {
		c.unknown(unknownPath, "process list: "+c.procsErr)
		return nil
	}
	want := r.Name
	if len(want) > commLen {
		want = want[:commLen]
	}
	running := c.procs.names[want]
	if d := c.discoverProcesses(ctx); !running {
		reason := ""
		if !c.procs.complete {
			reason = "the process list is incomplete for this account (process 1 is not visible), so a missing name proves nothing"
		}
		switch {
		case d.table != nil:
			var why string
			if running, why = d.runs(r.Name); reason == "" {
				reason = why
			}
		case !isNotExist(d.tableErr):
			reason = d.tableWhy
		}
		if !running && reason != "" {
			c.unknown(unknownPath, reason)
			return nil
		}
	}
	if c.facts.Proc == nil {
		c.facts.Proc = map[string]model.ProcFact{}
	}
	c.facts.Proc[r.Name] = model.ProcFact{Running: running}
	return nil
}

// processes lists process names with ps, or by reading /proc when ps is not
// installed or does not understand the options.
func (c *collector) processes(ctx context.Context) (*procSnapshot, error) {
	var lastErr error
	for _, argv := range psArgvs {
		res, err := c.run(ctx, argv...)
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrCommandNotFound) {
				break
			}
			continue
		}
		if res.ExitCode != 0 {
			lastErr = fmt.Errorf("ps exited with code %d", res.ExitCode)
			continue
		}
		snap, err := parsePS(res.Stdout)
		if err != nil {
			lastErr = err
			continue
		}
		return snap, nil
	}
	snap, err := c.processesFromProc(ctx)
	if err != nil {
		if lastErr != nil {
			return nil, fmt.Errorf("ps: %s; /proc: %s", why(lastErr), why(err))
		}
		return nil, err
	}
	return snap, nil
}

// psArgsArgvs print the full command line of every process and nothing else.
var psArgsArgvs = [][]string{
	{"ps", "-e", "-o", "args="},
	{"ps", "-o", "args="},
}

// commandLines returns the command line of every process this account can
// see, words separated by spaces. The text may hold secrets that were given
// as arguments. Callers look for one program and must not record a line.
func (c *collector) commandLines(ctx context.Context) ([]string, error) {
	for _, argv := range psArgsArgvs {
		res, err := c.run(ctx, argv...)
		if errors.Is(err, ErrCommandNotFound) {
			break
		}
		if err == nil && res.ExitCode == 0 && len(res.Stdout) > 0 {
			return strings.Split(string(res.Stdout), "\n"), nil
		}
	}
	entries, err := c.t.ReadDir(ctx, "/proc")
	if err != nil {
		return nil, err
	}
	var out []string
	count := 0
	for _, e := range entries {
		if !e.IsDir || !isDigits(e.Name) {
			continue
		}
		if count++; count > maxProcs {
			return nil, fmt.Errorf("more than %d processes", maxProcs)
		}
		data, err := c.t.ReadFile(ctx, "/proc/"+e.Name+"/cmdline", maxCmdlineBytes)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue // it ended, or it is not ours to read
		}
		out = append(out, strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " ")))
	}
	if count == 0 {
		return nil, errors.New("/proc lists no process")
	}
	return out, nil
}

var psLineRE = regexp.MustCompile(`^\s*([0-9]+)\s+(\S.*)$`)

// parsePS reads "pid comm" lines. A line of another shape is an error: the
// tool printed something this parser does not understand, and its list
// cannot be trusted to be complete.
func parsePS(out []byte) (*procSnapshot, error) {
	snap := &procSnapshot{names: map[string]bool{}, pids: map[string][]string{}}
	lines := 0
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := psLineRE.FindStringSubmatch(line)
		if m == nil {
			return nil, errors.New("ps printed a line that is not \"pid name\"")
		}
		lines++
		name := strings.TrimSpace(m[2])
		if len(name) > commLen {
			name = name[:commLen]
		}
		snap.names[name] = true
		snap.pids[name] = append(snap.pids[name], m[1])
		if m[1] == "1" {
			snap.complete = true
		}
	}
	if lines == 0 {
		return nil, errors.New("ps printed no process")
	}
	return snap, nil
}

// processesFromProc reads /proc/<pid>/comm for every process directory.
func (c *collector) processesFromProc(ctx context.Context) (*procSnapshot, error) {
	entries, err := c.t.ReadDir(ctx, "/proc")
	if err != nil {
		return nil, err
	}
	snap := &procSnapshot{names: map[string]bool{}, pids: map[string][]string{}}
	count := 0
	for _, e := range entries {
		if !e.IsDir || !isDigits(e.Name) {
			continue
		}
		count++
		if count > maxProcs {
			return nil, fmt.Errorf("more than %d processes", maxProcs)
		}
		data, err := c.t.ReadFile(ctx, "/proc/"+e.Name+"/comm", 4096)
		if err != nil {
			if isNotExist(err) {
				continue // the process ended while the list was read
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		name := strings.TrimSpace(string(data))
		if len(name) > commLen {
			name = name[:commLen]
		}
		if name != "" {
			snap.names[name] = true
			snap.pids[name] = append(snap.pids[name], e.Name)
		}
		if e.Name == "1" {
			snap.complete = true
		}
	}
	if count == 0 {
		return nil, errors.New("/proc lists no process")
	}
	return snap, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
