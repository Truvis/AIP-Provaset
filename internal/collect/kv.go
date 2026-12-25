package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"vscan/internal/model"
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
// A file that does not exist is a known, empty map. A file that exists and
// cannot be read completely (permission, size cap, binary content) is
// unknown. On an offline target a path under /proc is unknown, because it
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
	resolved, err := c.resolveRequested(ctx, r.Path)
	if err != nil {
		if isNotExist(err) {
			set(map[string][]string{})
			return nil
		}
		c.unknown(unknownPath, why(err))
		return nil
	}
	data, err := c.t.ReadFile(ctx, resolved, DefaultMaxFileBytes)
	if err != nil {
		if isNotExist(err) {
			set(map[string][]string{})
			return nil
		}
		c.unknown(unknownPath, why(err))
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
//   - equals: a line "[section]" is skipped, and section names are not part
//     of the key. A leading "export " is dropped. A single word without "="
//     is a key with no tokens. Any other line without "=" is skipped.
//   - space: the key is the first word. An "=" between key and value is
//     accepted, as OpenSSH does.
//   - A key that names a secret (see secretKey) keeps one token, Redacted.
func parseKV(data []byte, format string) (map[string][]string, error) {
	if format != model.KVSpace && format != model.KVEquals {
		return nil, fmt.Errorf("unknown kv format %q: %w", printable(format, 16), errKVShape)
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return nil, fmt.Errorf("not a text file: %w", errKVShape)
	}
	out := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		line = stripTrailingComment(line)
		var key, value string
		switch format {
		case model.KVEquals:
			if line[0] == '[' {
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
		if len(key) > maxKVKeyLen {
			return nil, fmt.Errorf("a key is longer than %d bytes: %w", maxKVKeyLen, ErrTooLarge)
		}
		tokens, err := kvTokens(value)
		if err != nil {
			return nil, err
		}
		if secretKey(key) && len(tokens) > 0 {
			tokens = []string{Redacted}
		}
		if _, exists := out[key]; !exists && len(out) >= maxKVKeys {
			return nil, fmt.Errorf("more than %d keys: %w", maxKVKeys, ErrTooLarge)
		}
		out[key] = tokens
	}
	return out, nil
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
		tokens = append(tokens, redactURLPassword(f))
	}
	if len(tokens) > maxKVTokens {
		return nil, fmt.Errorf("a key has more than %d values: %w", maxKVTokens, ErrTooLarge)
	}
	return tokens, nil
}
