// Package blocks keeps lines packed, sorted by a name, so that a reader opens only the
// block that holds the name it asks for. A content set has more than ten million rows,
// and a machine needs those of its own packages and programs.
//
// The blocks are made in this process from a file that was checked. So a mistake while
// one is opened means that the memory was changed, and no answer is better than a wrong
// one: Open panics, and the scan of the target fails.
package blocks

import (
	"bytes"
	"compress/flate"
	"io"
	"slices"
	"sync"
)

// Bytes is the text in one block. A line that is longer has a block of its own, and all
// lines of one name are in one block.
const Bytes = 64 << 10

// Blocks are packed lines. The zero value holds none.
type Blocks struct {
	first  []string // the first name of each block
	packed [][]byte
	size   []int // of the text
}

// Writer packs lines. They have to come in the order of their names.
type Writer struct {
	out          Blocks
	text, packed bytes.Buffer
	first, last  string
	w            *flate.Writer
}

// NewWriter returns a writer without a line.
func NewWriter() *Writer {
	w, _ := flate.NewWriter(nil, flate.BestSpeed) // the level is a valid one
	return &Writer{w: w}
}

// Add takes one line. It must have no line feed, and the name no zero byte.
func (w *Writer) Add(name string, line []byte) {
	if name != w.last && w.text.Len() > 0 && w.text.Len()+len(line) > Bytes {
		w.shut()
	}
	if w.text.Len() == 0 {
		w.first = name
	}
	w.last = name
	w.text.WriteString(name)
	w.text.WriteByte(0)
	w.text.Write(line)
	w.text.WriteByte('\n')
}

func (w *Writer) shut() {
	if w.text.Len() == 0 {
		return
	}
	w.packed.Reset()
	w.w.Reset(&w.packed)
	w.w.Write(w.text.Bytes()) // a buffer takes everything
	w.w.Close()
	w.out.first = append(w.out.first, w.first)
	w.out.packed = append(w.out.packed, bytes.Clone(w.packed.Bytes()))
	w.out.size = append(w.out.size, w.text.Len())
	w.text.Reset()
}

// Close returns the blocks. The writer must not be used afterwards.
func (w *Writer) Close() Blocks {
	w.shut()
	return w.out
}

var inflaters = sync.Pool{New: func() any { return flate.NewReader(nil) }}

// Len returns the number of blocks.
func (b *Blocks) Len() int { return len(b.packed) }

// Packed returns the packed bytes of a block, not a copy. The memory that the lines take
// is theirs, and nobody may write into them.
func (b *Blocks) Packed(i int) []byte { return b.packed[i] }

// Find returns the block that holds a name, if any does.
func (b *Blocks) Find(name string) (i int, ok bool) {
	i, exact := slices.BinarySearch(b.first, name)
	if !exact {
		i--
	}
	return i, i >= 0
}

// Open returns the text of a block. Each reads it.
func (b *Blocks) Open(i int) []byte {
	r := inflaters.Get().(io.ReadCloser)
	defer inflaters.Put(r)
	text := make([]byte, b.size[i])
	if err := r.(flate.Resetter).Reset(bytes.NewReader(b.packed[i]), nil); err != nil {
		panic("blocks: a block cannot be opened: " + err.Error())
	}
	if _, err := io.ReadFull(r, text); err != nil {
		panic("blocks: a block cannot be opened: " + err.Error())
	}
	return text
}

// Each calls fn for every line of an open block. The line has no line feed.
func Each(text []byte, fn func(name, line []byte)) {
	for len(text) > 0 {
		var line []byte
		line, text, _ = bytes.Cut(text, []byte{'\n'})
		name, line, _ := bytes.Cut(line, []byte{0})
		fn(name, line)
	}
}
