package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"provaset/internal/model"
)

// Limits on one parsed kv file. A file past a limit is unknown.
const (
	maxKVKeys     = 10000
	maxKVKeyLen   = 256
	maxKVTokens   = 1000
	maxKVTokenLen = 1024
)

// errKVShape marks a file that cannot be represented as keys and tokens.
var errKVShape = errors.New("file cannot be parsed as keys and values")

// collectKV fills facts.KV[path] with the keys and token lists of one file.
// The file content itself is never stored.
//
// A file that does not exist is a known, empty map. A link that leads to
// nothing is unknown: the file is on a file system that is not there now. So is
// an empty file of an offline target, because that is what the place of a
// mounted file looks like. A file that exists and cannot be read completely
// (permission, size cap, binary content) is unknown. On an offline target a path under /proc is unknown, because it
// is runtime state.
func (c *collector) collectKV(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactKV); err != nil {
		return err
	}
	unknownPath := model.UnknownKV(r.Path)
	if !c.live && strings.HasPrefix(r.Path, "/proc/") {
		c.unknown(unknownPath, reasonOfflineRuntime)
		return nil
	}
	set := func(m map[string][]string) {
		if c.facts.KV == nil {
			c.facts.KV = map[string]map[string][]string{}
		}
		c.facts.KV[r.Path] = m
	}
	absent := func() {
		if link := c.linkToNothing(ctx, r.Path); link != "" {
			c.unknown(unknownPath, link+" is a link to a file that is not there")
			return
		}
		set(map[string][]string{})
	}
	resolved, err := c.resolveRequested(ctx, r.Path)
	if err != nil {
		if isNotExist(err) {
			absent()
			return nil
		}
		c.unknown(unknownPath, why(err))
		return nil
	}
	data, err := c.t.ReadFile(ctx, resolved, DefaultMaxFileBytes)
	if err != nil {
		if isNotExist(err) {
			absent()
			return nil
		}
		c.unknown(unknownPath, why(err))
		return nil
	}
	if err := c.notMountedHere(data); err != nil {
		c.unknown(unknownPath, reasonAt(r.Path, err))
		return nil
	}
	parsed, err := parseKV(data, r.Format)
	if err != nil {
		c.unknown(unknownPath, why(err))
		return nil
	}
	set(parsed)
	return nil
}

// linkToNothing returns the first name on the way to a path that is a link, ""
// when none is. It is asked for a path that is not there.
func (c *collector) linkToNothing(ctx context.Context, p string) string {
	parts := splitPath(p)
	for i := range parts {
		name := "/" + strings.Join(parts[:i+1], "/")
		if have, _, err := c.exists(ctx, name); err != nil || have {
			continue
		}
		if _, err := c.t.ReadLink(ctx, name); err == nil {
			return name
		}
		return ""
	}
	return ""
}

// errMountedElsewhere marks an empty file in the tree of an offline target. The
// export of a container and an image have such a file in the place of one that
// is mounted when the system runs.
var errMountedElsewhere = errors.New("the file is empty here, as the place of a file that is mounted there looks")

// notMountedHere refuses an empty configuration file of an offline target.
func (c *collector) notMountedHere(data []byte) error {
	if !c.live && len(data) == 0 {
		return errMountedElsewhere
	}
	return nil
}

// parseKV parses a configuration file in one of the two kv formats.
//
//	space:   Key value value        (sshd_config, cups-browsed.conf)
//	equals:  key = value value      (sysctl.conf, ini files, /etc/default/*)
//
// Rules, the same for both formats unless stated:
//
//   - Blank lines and lines starting with "#" or ";" are skipped. A "#"
//     after white space ends a line.
//   - The key is lower-cased. The last assignment of a key wins.
//   - The value is split into tokens on white space and commas. Quote
//     characters around a token are dropped. So `Protocols "a, b"` and
//     `Protocols a b` both give ["a", "b"].
//   - equals: a line "[section]" starts a section. A key in a section is
//     recorded twice, as "key" and as "section.key". A plain key that is set
//     in more than one section (the lines before the first section count as
//     one) has no single value: it keeps the one token model.KVAmbiguous, and
//     an expression that reads it is unknown.
//   - equals: a leading "export " is dropped. A single word without "=" is a
//     key with no tokens. Any other line without "=" is skipped.
//   - space: the key is the first word. An "=" between key and value is
//     accepted, as OpenSSH does.
//   - A key that names a secret (model.SecretKey) keeps one token, Redacted,
//     unless its value is a plain setting such as "off" (model.PlainSetting).
func parseKV(data []byte, format string) (map[string][]string, error) {
	if format != model.KVSpace && format != model.KVEquals {
		return nil, fmt.Errorf("unknown kv format %q: %w", printable(format, 16), errKVShape)
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return nil, fmt.Errorf("not a text file: %w", errKVShape)
	}
	out := map[string][]string{}
	section := ""
	setIn := map[string]string{} // plain key -> the section that set it
	add := func(key string, tokens []string) error {
		if len(key) > maxKVKeyLen {
			return fmt.Errorf("a key is longer than %d bytes: %w", maxKVKeyLen, ErrTooLarge)
		}
		if _, exists := out[key]; !exists && len(out) >= maxKVKeys {
			return fmt.Errorf("more than %d keys: %w", maxKVKeys, ErrTooLarge)
		}
		out[key] = tokens
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		line = stripTrailingComment(line)
		var key, value string
		switch format {
		case model.KVEquals:
			if name, ok := sectionName(line); ok {
				section = name
				continue
			}
			line = strings.TrimPrefix(line, "export ")
			k, v, hasEq := strings.Cut(line, "=")
			key, value = strings.TrimSpace(k), v
			if !hasEq && strings.ContainsAny(key, " \t") {
				// Not an assignment and not a bare flag: a line of
				// another syntax (a shell command, "!includedir").
				// It assigns nothing in this file, so it is skipped.
				continue
			}
		case model.KVSpace:
			end := strings.IndexAny(line, " \t=")
			if end < 0 {
				key = line
			} else {
				key = line[:end]
				value = strings.TrimLeft(line[end:], " \t")
				value = strings.TrimPrefix(value, "=")
			}
		}
		key = strings.ToLower(key)
		if key == "" {
			return nil, fmt.Errorf("a line has no key: %w", errKVShape)
		}
		tokens, err := kvTokens(value)
		if err != nil {
			return nil, err
		}
		tokens = scrubTokens(key, tokens)
		if model.SecretKey(key) && len(tokens) > 0 && !(len(tokens) == 1 && model.PlainSetting(tokens[0])) {
			tokens = []string{Redacted}
		}
		// A combined key that would be too long is left out. Reading it is
		// then unknown, like any other key that is not there.
		if full := section + "." + key; section != "" && len(full) <= maxKVKeyLen {
			if err := add(full, tokens); err != nil {
				return nil, err
			}
		}
		if first, seen := setIn[key]; seen && first != section {
			tokens = []string{model.KVAmbiguous}
		} else {
			setIn[key] = section
		}
		if len(out[key]) == 1 && out[key][0] == model.KVAmbiguous {
			continue
		}
		if err := add(key, tokens); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sectionName reads "[name]". White space inside the brackets is dropped at
// the ends, and quotes around a subsection name are kept out of the key. A
// line that starts with "[" and has no closing bracket is still not an
// assignment. It ends the section before it.
func sectionName(line string) (string, bool) {
	if line[0] != '[' {
		return "", false
	}
	name, _, _ := strings.Cut(line[1:], "]")
	name = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(name, `"`, "")))
	if name == "" {
		name = "[]"
	}
	return name, true
}

// stripTrailingComment cuts a line at a "#" that follows white space.
func stripTrailingComment(line string) string {
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

// scrubTokens removes credentials that stand inside of the value of a key, as scrub does
// for the settings of a program.
func scrubTokens(key string, tokens []string) []string {
	if len(tokens) == 0 {
		return tokens
	}
	out := scrub(key, model.Setting{Value: strings.Join(tokens, " "), Args: tokens}).Args
	for i := range out {
		switch {
		case key == "setenv": // of sshd
			out[i] = scrubSSHD(key, out[i])
		case i > 0 && (key == "machine" || key == "default") && strings.EqualFold(tokens[i-1], "password"):
			out[i] = Redacted // auth.conf of apt, and .netrc
		}
	}
	return out
}

// kvTokens splits a value on white space and commas and drops quote
// characters at the ends of each token.
func kvTokens(value string) ([]string, error) {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ','
	})
	tokens := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.Trim(f, `"'`)
		if f == "" {
			continue
		}
		if len(f) > maxKVTokenLen {
			return nil, fmt.Errorf("a value is longer than %d bytes: %w", maxKVTokenLen, ErrTooLarge)
		}
		tokens = append(tokens, f)
	}
	if len(tokens) > maxKVTokens {
		return nil, fmt.Errorf("a key has more than %d values: %w", maxKVTokens, ErrTooLarge)
	}
	return tokens, nil
}
