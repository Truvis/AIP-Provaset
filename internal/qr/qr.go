// Package qr draws QR codes (ISO/IEC 18004), so that a phone can read the
// secret of a one-time code from the screen. It does what the console needs
// and no more: bytes, error correction level M, versions 1 to 20, which is up
// to 666 bytes.
//
// The picture is made on the server and never by a service somewhere else: the
// text holds a secret.
package qr

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
)

// Code is a QR code. Dark modules are true.
type Code struct {
	Size    int
	modules []bool
	fixed   []bool // patterns that no data goes into
}

// ErrTooLong: the text does not fit into a code of version 20.
var ErrTooLong = errors.New("qr: the text is too long")

const maxVersion = 20

// Tables 1 and 9 and annex E of the standard for level M, by version: all
// codewords, error correction codewords in a block, number of blocks, and the
// centres of the alignment patterns.
var versions = [maxVersion + 1]struct {
	total, correction, blocks int
	centres                   []int
}{
	1: {26, 10, 1, nil}, 2: {44, 16, 1, []int{6, 18}}, 3: {70, 26, 1, []int{6, 22}}, 4: {100, 18, 2, []int{6, 26}}, 5: {134, 24, 2, []int{6, 30}},
	6: {172, 16, 4, []int{6, 34}}, 7: {196, 18, 4, []int{6, 22, 38}}, 8: {242, 22, 4, []int{6, 24, 42}}, 9: {292, 22, 5, []int{6, 26, 46}}, 10: {346, 26, 5, []int{6, 28, 50}},
	11: {404, 30, 5, []int{6, 30, 54}}, 12: {466, 22, 8, []int{6, 32, 58}}, 13: {532, 22, 9, []int{6, 34, 62}}, 14: {581, 24, 9, []int{6, 26, 46, 66}}, 15: {655, 24, 10, []int{6, 26, 48, 70}},
	16: {733, 28, 10, []int{6, 26, 50, 74}}, 17: {815, 28, 11, []int{6, 30, 54, 78}}, 18: {901, 26, 13, []int{6, 30, 56, 82}}, 19: {991, 26, 14, []int{6, 30, 58, 86}}, 20: {1085, 26, 16, []int{6, 34, 62, 90}},
}

// Encode makes the smallest code that holds the text.
func Encode(text string) (*Code, error) {
	for v := 1; v <= maxVersion; v++ {
		data := versions[v].total - versions[v].correction*versions[v].blocks
		count := 8
		if v >= 10 {
			count = 16
		}
		if 4+count+8*len(text) > 8*data {
			continue
		}
		var b bits
		b.add(0b0100, 4) // bytes
		b.add(len(text), count)
		for i := range len(text) {
			b.add(int(text[i]), 8)
		}
		b.add(0, min(4, 8*data-len(b)))
		b.add(0, (8-len(b)%8)%8)
		for pad := 0xec; len(b) < 8*data; pad ^= 0xec ^ 0x11 {
			b.add(pad, 8)
		}
		return draw(v, interleave(v, b.bytes())), nil
	}
	return nil, ErrTooLong
}

type bits []bool

func (b *bits) add(value, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, value>>i&1 == 1)
	}
}

func (b bits) bytes() []byte {
	out := make([]byte, len(b)/8)
	for i, set := range b {
		if set {
			out[i/8] |= 0x80 >> (i % 8)
		}
	}
	return out
}

// interleave cuts the data into blocks, adds the error correction and mixes
// the blocks, so that a stain on the code hits all of them a little.
func interleave(version int, data []byte) []byte {
	v := versions[version]
	short := len(data) / v.blocks
	long := len(data) % v.blocks // the last ones are one byte longer
	var blocks, corrections [][]byte
	for i := range v.blocks {
		n := short
		if i >= v.blocks-long {
			n++
		}
		blocks = append(blocks, data[:n])
		corrections = append(corrections, remainder(data[:n], generator(v.correction)))
		data = data[n:]
	}
	var out []byte
	for i := range short + 1 {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := range v.correction {
		for _, c := range corrections {
			out = append(out, c[i])
		}
	}
	return out
}

// multiply works in the field GF(256) with the polynomial 0x11d.
func multiply(a, b byte) byte {
	var out byte
	for ; b > 0; b >>= 1 {
		if b&1 == 1 {
			out ^= a
		}
		carry := a&0x80 != 0
		if a <<= 1; carry {
			a ^= 0x1d
		}
	}
	return out
}

// generator is the product of (x - 2^i) for i below n, without its first
// coefficient, which is 1.
func generator(n int) []byte {
	g := make([]byte, n)
	g[n-1] = 1
	root := byte(1)
	for range n {
		for j := range g {
			g[j] = multiply(g[j], root)
			if j+1 < n {
				g[j] ^= g[j+1]
			}
		}
		root = multiply(root, 2)
	}
	return g
}

// remainder is what is left of the data after a division by the generator: the
// Reed-Solomon code.
func remainder(data, generator []byte) []byte {
	out := make([]byte, len(generator))
	for _, b := range data {
		factor := b ^ out[0]
		copy(out, out[1:])
		out[len(out)-1] = 0
		for i, g := range generator {
			out[i] ^= multiply(g, factor)
		}
	}
	return out
}

// Dark reports whether a module is dark. Everything outside is light.
func (c *Code) Dark(x, y int) bool {
	return x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.modules[y*c.Size+x]
}

func (c *Code) set(x, y int, dark bool) { c.modules[y*c.Size+x] = dark }

func (c *Code) fix(x, y int, dark bool) {
	if x >= 0 && y >= 0 && x < c.Size && y < c.Size {
		c.set(x, y, dark)
		c.fixed[y*c.Size+x] = true
	}
}

func draw(version int, codewords []byte) *Code {
	size := 17 + 4*version
	c := &Code{Size: size, modules: make([]bool, size*size), fixed: make([]bool, size*size)}
	// Timing patterns, then the three corners with their light border.
	for i := range size {
		c.fix(6, i, i%2 == 0)
		c.fix(i, 6, i%2 == 0)
	}
	for _, at := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(dx, -dx, dy, -dy)
				c.fix(at[0]+dx, at[1]+dy, d != 2 && d != 4)
			}
		}
	}
	centres := versions[version].centres
	for i, y := range centres {
		for j, x := range centres {
			last := len(centres) - 1
			if i == 0 && j == 0 || i == 0 && j == last || i == last && j == 0 {
				continue // a corner is there
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.fix(x+dx, y+dy, max(dx, -dx, dy, -dy) != 1)
				}
			}
		}
	}
	c.format(0) // takes the place, the right one comes with the mask
	if version >= 7 {
		code := version<<12 | divide(version<<12, 0x1f25)
		for i := range 18 {
			dark := code>>i&1 == 1
			c.fix(size-11+i%3, i/3, dark)
			c.fix(i/3, size-11+i%3, dark)
		}
	}
	c.fill(codewords)

	best, least := 0, 0
	for mask := range 8 {
		c.mask(mask)
		c.format(mask)
		if p := c.penalty(); mask == 0 || p < least {
			best, least = mask, p
		}
		c.mask(mask) // takes it back
	}
	c.mask(best)
	c.format(best)
	return c
}

// divide is the remainder of a division of polynomials over GF(2).
func divide(value, by int) int {
	for i := 31; i >= 0; i-- {
		if value>>i == 0 {
			continue
		}
		shift := i
		for b := by; b > 1; b >>= 1 {
			shift--
		}
		if shift < 0 {
			return value
		}
		value ^= by << shift
	}
	return value
}

// format writes the level and the mask twice, next to the corners.
func (c *Code) format(mask int) {
	const levelM = 0
	data := (levelM<<3 | mask) << 10
	code := (data | divide(data, 0x537)) ^ 0x5412
	bit := func(i int) bool { return code>>i&1 == 1 }
	n := c.Size
	for i := range 6 {
		c.fix(8, i, bit(i))
	}
	c.fix(8, 7, bit(6))
	c.fix(8, 8, bit(7))
	c.fix(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.fix(14-i, 8, bit(i))
	}
	for i := range 8 {
		c.fix(n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.fix(8, n-15+i, bit(i))
	}
	c.fix(8, n-8, true)
}

// fill lays the bits in columns of two, up and down from the right, around
// everything that is there.
func (c *Code) fill(codewords []byte) {
	i := 0
	up := true
	for right := c.Size - 1; right > 0; right -= 2 {
		if right == 6 {
			right-- // the timing pattern has the column for itself
		}
		for step := range c.Size {
			y := step
			if up {
				y = c.Size - 1 - step
			}
			for _, x := range []int{right, right - 1} {
				if !c.fixed[y*c.Size+x] && i < 8*len(codewords) {
					c.set(x, y, codewords[i/8]>>(7-i%8)&1 == 1)
					i++
				}
			}
		}
		up = !up
	}
}

// mask turns the data where the pattern says so.
func (c *Code) mask(pattern int) {
	for y := range c.Size {
		for x := range c.Size {
			var turn bool
			switch pattern {
			case 0:
				turn = (x+y)%2 == 0
			case 1:
				turn = y%2 == 0
			case 2:
				turn = x%3 == 0
			case 3:
				turn = (x+y)%3 == 0
			case 4:
				turn = (y/2+x/3)%2 == 0
			case 5:
				turn = x*y%2+x*y%3 == 0
			case 6:
				turn = (x*y%2+x*y%3)%2 == 0
			case 7:
				turn = ((x+y)%2+x*y%3)%2 == 0
			}
			if i := y*c.Size + x; turn && !c.fixed[i] {
				c.modules[i] = !c.modules[i]
			}
		}
	}
}

// penalty says how hard the code is to read: long runs, blocks, patterns that
// look like a corner, and more dark than light or the other way round.
func (c *Code) penalty() int {
	total, dark := 0, 0
	for a := range c.Size {
		for _, at := range []func(i int) bool{func(i int) bool { return c.Dark(i, a) }, func(i int) bool { return c.Dark(a, i) }} {
			run := 0
			window := 0
			for i := range c.Size {
				if i > 0 && at(i) == at(i-1) {
					run++
				} else {
					run = 1
				}
				if run == 5 {
					total += 3
				} else if run > 5 {
					total++
				}
				window = window << 1 & 0x7ff
				if at(i) {
					window |= 1
				}
				if i >= 10 && (window == 0b10111010000 || window == 0b00001011101) {
					total += 40
				}
			}
		}
		for b := range c.Size {
			if c.Dark(a, b) {
				dark++
			}
			if a > 0 && b > 0 {
				if d := c.Dark(a, b); d == c.Dark(a-1, b) && d == c.Dark(a, b-1) && d == c.Dark(a-1, b-1) {
					total += 3
				}
			}
		}
	}
	all := c.Size * c.Size
	off := dark*20 - all*10
	return total + 10*(max(off, -off)/all)
}

// PNG draws the code with its light border, scale pixels for each module.
func (c *Code) PNG(scale int) ([]byte, error) {
	const border = 4
	side := (c.Size + 2*border) * scale
	img := image.NewPaletted(image.Rect(0, 0, side, side), color.Palette{color.White, color.Black})
	for y := range side {
		for x := range side {
			if c.Dark(x/scale-border, y/scale-border) {
				img.SetColorIndex(x, y, 1)
			}
		}
	}
	var b bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&b, img); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
