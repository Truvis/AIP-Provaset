package collect

import (
	"context"
	"fmt"
	"strings"
)

// A target decides what its files say, so a small file must not be able to use
// up the memory or the time of the scanner: one that dies takes the results of
// all other targets with it. Two things grow without bound when nobody counts:
// text that is read again and again (a file that is included 250 times) and
// values that are put together from others (a variable that holds another one
// twice, forty times over). Both are counted here for each request.
const (
	// maxRequestText bounds the text that is parsed for one request. A file
	// counts every time it is read.
	maxRequestText = 16 << 20
	// maxRequestMade bounds the text that variables and tables put into other
	// values for one request.
	maxRequestMade = 4 << 20
)

// spending is what one request has used up.
type spending struct{ text, made int }

// countText notes n bytes that are about to be parsed. It also gives up when
// the time of the target is over.
func (c *collector) countText(ctx context.Context, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.spent.text += n; c.spent.text > maxRequestText {
		return fmt.Errorf("more than %d bytes of configuration: %w", maxRequestText, ErrTooLarge)
	}
	return nil
}

// countMade notes n bytes that an expansion adds.
func (c *collector) countMade(n int) error {
	if c.spent.made += n; c.spent.made > maxRequestMade {
		return fmt.Errorf("variables that hold other variables make more than %d bytes: %w", maxRequestMade, errConfSyntax)
	}
	return nil
}

// readCounted is readFile for text that is parsed.
func (c *collector) readCounted(ctx context.Context, p string, maxBytes int64) ([]byte, error) {
	data, err := c.readFile(ctx, p, maxBytes)
	if err != nil {
		return nil, err
	}
	return data, c.countText(ctx, len(data))
}

// joinContinued adds the following lines to a line for as long as the text so
// far ends with a backslash, which is dropped. clean is applied to every line
// that is added. It returns the index of the last line used. open is true when
// the text ends with a backslash and no line follows; the backslash is dropped
// then, too.
func joinContinued(lines []string, i int, first string, clean func(string) string) (line string, last int, open bool) {
	if !strings.HasSuffix(first, "\\") {
		return first, i, false
	}
	buf := []byte(first)
	for len(buf) > 0 && buf[len(buf)-1] == '\\' {
		buf = buf[:len(buf)-1]
		if i+1 >= len(lines) {
			return string(buf), i, true
		}
		i++
		buf = append(buf, clean(lines[i])...)
	}
	return string(buf), i, false
}

func withoutCR(s string) string { return strings.TrimSuffix(s, "\r") }
