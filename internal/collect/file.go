package collect

import (
	"context"
	"strings"

	"provaset/internal/model"
)

// maxSysctlBytes caps one /proc/sys value.
const maxSysctlBytes = 64 << 10

// collectFile fills facts.File[path] with metadata: whether the path
// exists, its mode and its size. Symbolic links are followed. Nothing of the
// content is read.
//
// A path that does not exist is known (exists false). A path that cannot be
// examined is unknown. On an offline target a path under /proc is unknown.
func (c *collector) collectFile(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactFile); err != nil {
		return err
	}
	unknownPath := model.UnknownFile(r.Path)
	if !c.live && strings.HasPrefix(r.Path, "/proc/") {
		c.unknown(unknownPath, reasonOfflineRuntime)
		return nil
	}
	set := func(f model.FileFact) {
		if c.facts.File == nil {
			c.facts.File = map[string]model.FileFact{}
		}
		c.facts.File[r.Path] = f
	}
	resolved, err := c.resolveRequested(ctx, r.Path)
	if err != nil {
		if isNotExist(err) {
			set(model.FileFact{Exists: false})
			return nil
		}
		c.unknown(unknownPath, why(err))
		return nil
	}
	known, ok := c.memo.stats[r.Path]
	fi := known.value
	if !ok || fi.Mode == 0 { // the memory of a file that was read has no mode
		if fi, err = c.t.Stat(ctx, resolved); err != nil {
			if isNotExist(err) {
				set(model.FileFact{Exists: false})
				return nil
			}
			c.unknown(unknownPath, why(err))
			return nil
		}
	}
	size := fi.Size
	if size < 0 {
		size = 0
	}
	set(model.FileFact{Exists: true, Mode: octalMode(fi.Mode), Size: size})
	return nil
}

// sysctlPath maps a dotted key to its file under /proc/sys. The key is
// validated again here, so the result can only be a path below /proc/sys.
func sysctlPath(key string) (string, error) {
	if err := model.ValidateSysctlKey(key); err != nil {
		return "", err
	}
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/"), nil
}

// collectSysctl fills facts.Sysctl[key] with the trimmed content of the
// key's file under /proc/sys. A key the kernel does not have is known and
// has no entry. A key that cannot be read is unknown. Offline, every key is
// unknown.
func (c *collector) collectSysctl(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactSysctl); err != nil {
		return err
	}
	unknownPath := model.UnknownSysctl(r.Key)
	if !c.live {
		c.unknown(unknownPath, reasonOfflineRuntime)
		return nil
	}
	p, err := sysctlPath(r.Key)
	if err != nil {
		return err
	}
	data, err := c.t.ReadFile(ctx, p, maxSysctlBytes)
	if err != nil && !isNotExist(err) {
		c.unknown(unknownPath, why(err))
		return nil
	}
	if c.facts.Sysctl == nil {
		c.facts.Sysctl = map[string]string{}
	}
	if err != nil {
		return nil // no such key on this kernel
	}
	c.facts.Sysctl[r.Key] = strings.TrimSpace(printableText(string(data)))
	return nil
}

// printableText replaces control characters other than tab with a space.
func printableText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
