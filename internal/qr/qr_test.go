package qr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// text has n bytes that are not the same all over.
func text(n int) string {
	const s = "otpauth://totp/Provaset%20scanner.example.com:m.okafor?algorithm=SHA1&digits=6&period=30&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&"
	return strings.Repeat(s, n/len(s)+1)[:n]
}

// TestEveryVersion reads each code back: the place of every bit, the mask, the
// blocks and the error correction have to fit together.
func TestEveryVersion(t *testing.T) {
	seen := map[int]bool{}
	for n := 1; n <= 666; n += 7 {
		want := text(n)
		c, err := Encode(want)
		if err != nil {
			t.Fatal(err)
		}
		seen[(c.Size-17)/4] = true
		if got := decode(t, c); got != want {
			t.Fatalf("%d bytes: read %q", n, got)
		}
	}
	for v := 1; v <= maxVersion; v++ {
		if !seen[v] {
			t.Errorf("version %d was not tried", v)
		}
	}
	if _, err := Encode(text(666)); err != nil {
		t.Errorf("666 bytes: %v", err)
	}
	if _, err := Encode(text(667)); !errors.Is(err, ErrTooLong) {
		t.Errorf("667 bytes: %v", err)
	}
}

// decode reads a code. It takes the fixed places from the code itself and
// everything else from the picture.
func decode(t *testing.T, c *Code) string {
	t.Helper()
	format := 0
	for i := range 6 {
		format |= one(c.Dark(8, i)) << i
	}
	format |= one(c.Dark(8, 7))<<6 | one(c.Dark(8, 8))<<7 | one(c.Dark(7, 8))<<8
	for i := 9; i < 15; i++ {
		format |= one(c.Dark(14-i, 8)) << i
	}
	format ^= 0x5412
	if divide(format, 0x537) != 0 || format>>13 != 0 {
		t.Fatalf("the format is %015b", format)
	}
	plain := &Code{Size: c.Size, modules: append([]bool(nil), c.modules...), fixed: c.fixed}
	plain.mask(format >> 10 & 7)
	var b bits
	up := true
	for right := c.Size - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for step := range c.Size {
			y := step
			if up {
				y = c.Size - 1 - step
			}
			for _, x := range []int{right, right - 1} {
				if !c.fixed[y*c.Size+x] {
					b = append(b, plain.Dark(x, y))
				}
			}
		}
		up = !up
	}
	v := versions[(c.Size-17)/4]
	if len(b)/8 != v.total {
		t.Fatalf("version %d has place for %d codewords, want %d", (c.Size-17)/4, len(b)/8, v.total)
	}
	words := b[:8*v.total].bytes()
	data := v.total - v.correction*v.blocks
	short, long := data/v.blocks, data%v.blocks
	blocks := make([][]byte, v.blocks)
	for i := range short + 1 {
		for j := range blocks {
			if i < short || j >= v.blocks-long {
				blocks[j], words = append(blocks[j], words[0]), words[1:]
			}
		}
	}
	corrections := make([][]byte, v.blocks)
	for range v.correction {
		for j := range corrections {
			corrections[j], words = append(corrections[j], words[0]), words[1:]
		}
	}
	var all []byte
	for j := range blocks {
		// Every root of the generator is a root of a whole block.
		root := byte(1)
		for range v.correction {
			var sum byte
			for _, w := range append(append([]byte(nil), blocks[j]...), corrections[j]...) {
				sum = multiply(sum, root) ^ w
			}
			if sum != 0 {
				t.Fatalf("block %d is damaged", j)
			}
			root = multiply(root, 2)
		}
		all = append(all, blocks[j]...)
	}
	if all[0]>>4 != 0b0100 {
		t.Fatalf("the mode is %04b", all[0]>>4)
	}
	// The text starts in the middle of a byte.
	at := 1
	n := int(all[0]&15)<<4 | int(all[1])>>4
	if (c.Size-17)/4 >= 10 {
		n, at = n<<8|int(all[1]&15)<<4|int(all[2])>>4, 2
	}
	var out bytes.Buffer
	for i := range n {
		out.WriteByte(all[at+i]<<4 | all[at+i+1]>>4)
	}
	return out.String()
}

func one(dark bool) int {
	if dark {
		return 1
	}
	return 0
}

// TestKnownPictures: readers that others have written have read these codes.
// ZXing read all 96 codes that PROVASET_QR_OUT writes into a directory, from
// every version, and OpenCV read 89 of them.
func TestKnownPictures(t *testing.T) {
	for n, want := range map[int]string{
		1: "df9d08e367537cec", 134: "6305eb1675b8f72f", 666: "34cdc7c8807dcfdb",
	} {
		c, err := Encode(text(n))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.New()
		for y := range c.Size {
			for x := range c.Size {
				fmt.Fprint(sum, one(c.Dark(x, y)))
			}
		}
		if got := hex.EncodeToString(sum.Sum(nil)[:8]); got != want {
			t.Errorf("%d bytes: the code is another one, %s", n, got)
		}
	}
	if dir := os.Getenv("PROVASET_QR_OUT"); dir != "" {
		for n := 1; n <= 666; n += 7 {
			c, _ := Encode(text(n))
			data, err := c.PNG(4)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, fmt.Sprintf("%03d", n))
			if err := os.WriteFile(name+".png", data, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name+".txt", []byte(text(n)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestPNG(t *testing.T) {
	c, err := Encode("x")
	if err != nil {
		t.Fatal(err)
	}
	data, err := c.PNG(3)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if side := img.Bounds().Dx(); side != (21+8)*3 || img.Bounds().Dy() != side {
		t.Errorf("%d pixels", side)
	}
	for y := range 29 {
		for x := range 29 {
			r, _, _, _ := img.At(x*3+1, y*3+1).RGBA()
			if (r == 0) != c.Dark(x-4, y-4) {
				t.Fatalf("the pixel at %d, %d is wrong", x, y)
			}
		}
	}
}
