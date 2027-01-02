package advice

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// Unpack returns the text of a file in one of the packings that repositories use.
// The first bytes decide, not the name.
func Unpack(raw []byte) (io.Reader, error) {
	switch {
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		return gzip.NewReader(bytes.NewReader(raw))
	case bytes.HasPrefix(raw, []byte("BZh")):
		return bzip2.NewReader(bytes.NewReader(raw)), nil
	case bytes.HasPrefix(raw, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return newZstd(bytes.NewReader(raw))
	case bytes.HasPrefix(raw, []byte("\x00ZCK1")):
		return unpackChunks(raw)
	case bytes.HasPrefix(bytes.TrimLeft(raw, "\ufeff \t\r\n"), []byte("<")):
		return bytes.NewReader(raw), nil
	}
	return nil, errors.New("the list of advisories is packed in a way that is not known")
}

func newZstd(r io.Reader) (io.Reader, error) {
	d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(256<<20), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return nil, err
	}
	return d.IOReadCloser(), nil
}

// unpackChunks reads a zchunk file, which Fedora uses. It is a table of chunks and
// then the chunks, each a zstd frame. A file with a dictionary has one that all
// chunks need. No repository was seen with one, so it is refused.
// (https://github.com/zchunk/zchunk/blob/main/zchunk_format.txt)
func unpackChunks(raw []byte) (io.Reader, error) {
	bad := func(what string) (io.Reader, error) {
		return nil, fmt.Errorf("the list of advisories is a zchunk file that cannot be read: %s", what)
	}
	c := cursor{raw: raw, at: 5}
	sum := c.number()
	headerSize := c.number()
	length, known := digestLengths[sum]
	if !known {
		return bad("its checksum is of an unknown kind")
	}
	c.skip(length)
	body := c.at + headerSize
	c.skip(length) // of the data
	flags := c.number()
	packing := c.number()
	if c.failed || flags&^1 != 0 || packing != 0 && packing != 2 {
		return bad("its header has parts that are not known")
	}
	c.number() // the size of the table
	each, known := digestLengths[c.number()]
	count := c.number()
	if c.failed || !known || count < 0 || count > 1<<20 {
		return bad("its table of chunks is broken")
	}
	c.skip(each)
	dictionary := c.number()
	c.number()
	if c.failed || dictionary != 0 {
		return bad("it has a dictionary")
	}
	if body < c.at || body > len(raw) {
		return bad("it breaks off")
	}
	// Frames behind each other are one stream.
	if packing == 0 {
		return bytes.NewReader(raw[body:]), nil
	}
	return newZstd(bytes.NewReader(raw[body:]))
}

// digestLengths are the lengths of the kinds of checksum: SHA-1, SHA-256, SHA-512
// and SHA-512 cut to 128 bits.
var digestLengths = map[int]int{0: 20, 1: 32, 2: 64, 3: 16}

// cursor reads the numbers of a zchunk header. They have seven bits in a byte, the
// low ones first, and the last byte has the high bit.
type cursor struct {
	raw    []byte
	at     int
	failed bool
}

func (c *cursor) number() int {
	n := 0
	for shift := 0; shift < 35; shift += 7 {
		if c.at >= len(c.raw) {
			break
		}
		b := c.raw[c.at]
		c.at++
		n |= int(b&0x7f) << shift
		if b&0x80 != 0 {
			return n
		}
	}
	c.failed = true
	return 0
}

func (c *cursor) skip(n int) {
	if n < 0 || c.at+n > len(c.raw) {
		c.failed = true
		return
	}
	c.at += n
}
