package core

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Visible prepares text from outside for display: banners, configuration
// values, package names, error text, titles and quotes. Control characters,
// bidirectional controls and other invisible characters are written as their
// code point, for example "[U+202E]", so that text cannot hide or reorder
// itself. Line breaks and tabs become a space. The result has at most max
// characters of the input. A cut is shown as " [...]". max 0 or less means no
// limit.
//
// It does not escape. The template, the CSV or the PDF writer does that.
func Visible(s string, max int) string {
	var b strings.Builder
	n := 0
	for len(s) > 0 {
		if max > 0 && n == max {
			b.WriteString(" [...]")
			break
		}
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "[0x%02X]", s[0])
		} else {
			writeVisible(&b, r)
		}
		s = s[size:]
		n++
	}
	return b.String()
}

func writeVisible(b *strings.Builder, r rune) {
	switch {
	case r == '\n' || r == '\r' || r == '\t':
		b.WriteByte(' ')
	case r == ' ' || unicode.IsPrint(r) && !hidden(r):
		b.WriteRune(r)
	default:
		fmt.Fprintf(b, "[U+%04X]", r)
	}
}

// hidden lists characters that unicode.IsPrint accepts and that draw nothing.
func hidden(r rune) bool {
	switch {
	case r == 0x034F, // combining grapheme joiner
		r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0, // Hangul fillers
		r == 0x17B4, r == 0x17B5, // Khmer inherent vowels
		r == 0x2800,                  // blank Braille pattern
		r >= 0x180B && r <= 0x180F,   // Mongolian variation selectors
		r >= 0xFE00 && r <= 0xFE0F,   // variation selectors
		r >= 0xE0000 && r <= 0xE0FFF: // tags and variation selectors supplement
		return true
	}
	return false
}

// SafeLink returns the URL when it may become a link on a page: https, with a
// host, without a user name, at most 2048 characters and without a character
// that Visible would change. ok is false for everything else, and the URL is
// then shown as text.
func SafeLink(raw string) (link string, ok bool) {
	if len(raw) > 2048 || strings.ContainsAny(raw, " \t\r\n") || Visible(raw, 0) != raw {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	return u.String(), true
}

// WithoutPaths takes the places of files out of a sentence for a reader who may not
// see them. Every word with a slash in it goes, and so does the rest of a name with a
// space in it.
func WithoutPaths(s string) string {
	if !strings.ContainsAny(s, `/\`) {
		return s
	}
	var out []string
	for _, w := range strings.Split(s, " ") {
		if strings.ContainsAny(w, `/\`) {
			end := ""
			if i := len(w) - 1; strings.IndexByte(".,;:)", w[i]) >= 0 {
				end = w[i:]
			}
			if n := len(out); n > 0 && strings.TrimRight(out[n-1], ":") == "file" {
				out[n-1] = "file" + end // one place after the other
				continue
			}
			out = append(out, "a", "file"+end)
			continue
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}
