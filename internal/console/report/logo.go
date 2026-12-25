package report

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"

	"provaset/internal/console/core"
)

// Limits of a logo that somebody uploads.
const (
	maxLogoBytes = 1 << 20
	maxLogoSide  = 2000
	// logoSide is the largest side of the stored picture. It is printed less
	// than a centimetre high.
	logoSide = 600
)

// cleanLogo reads a picture and draws it again, so that nothing but its
// points comes into the console and into a report: no comment, no colour
// profile, no script behind the last byte. SVG is not taken, because it can
// hold scripts and links.
func cleanLogo(data []byte) (out []byte, contentType string, err error) {
	bad := func(format string, args ...any) error { return core.Invalidf("logo", format, args...) }
	if len(data) > maxLogoBytes {
		return nil, "", bad("The picture is larger than 1 MiB.")
	}
	// The first bytes decide, not the name of the file.
	var config func([]byte) (image.Config, error)
	var decode func([]byte) (image.Image, error)
	isPNG := bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n"))
	switch {
	case isPNG:
		config = func(b []byte) (image.Config, error) { return png.DecodeConfig(bytes.NewReader(b)) }
		decode = func(b []byte) (image.Image, error) { return png.Decode(bytes.NewReader(b)) }
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		config = func(b []byte) (image.Config, error) { return jpeg.DecodeConfig(bytes.NewReader(b)) }
		decode = func(b []byte) (image.Image, error) { return jpeg.Decode(bytes.NewReader(b)) }
	default:
		return nil, "", bad("The logo must be a PNG or a JPEG picture.")
	}
	// The size is known before the points are unpacked: a small file can hold
	// a picture that fills the memory.
	c, err := config(data)
	if err != nil {
		return nil, "", bad("This picture cannot be read. It is damaged, or no PNG or JPEG.")
	}
	if c.Width < 1 || c.Height < 1 || c.Width > maxLogoSide || c.Height > maxLogoSide {
		return nil, "", bad("The picture has %d by %d points. At most %d by %d are possible.", c.Width, c.Height, maxLogoSide, maxLogoSide)
	}
	img, err := decode(data)
	if err != nil {
		return nil, "", bad("This picture cannot be read. It is damaged, or no PNG or JPEG.")
	}
	small := shrink(img, logoSide)
	var b bytes.Buffer
	if isPNG {
		err, contentType = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&b, small), "image/png"
	} else {
		err, contentType = jpeg.Encode(&b, small, &jpeg.Options{Quality: 90}), "image/jpeg"
	}
	if err != nil {
		return nil, "", err
	}
	return b.Bytes(), contentType, nil
}

// shrink draws a picture again with no side longer than most. A point of the
// result is the mean of the points it stands for.
func shrink(img image.Image, most int) *image.NRGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	nw, nh := w, h
	if s := max(w, h); s > most {
		nw, nh = max(w*most/s, 1), max(h*most/s, 1)
	}
	out := image.NewNRGBA(image.Rect(0, 0, nw, nh))
	for y := range nh {
		y0, y1 := y*h/nh, max((y+1)*h/nh, y*h/nh+1)
		for x := range nw {
			x0, x1 := x*w/nw, max((x+1)*w/nw, x*w/nw+1)
			var r, g, bl, a, n uint64
			for yy := y0; yy < y1; yy++ {
				for xx := x0; xx < x1; xx++ {
					pr, pg, pb, pa := img.At(b.Min.X+xx, b.Min.Y+yy).RGBA()
					r, g, bl, a, n = r+uint64(pr), g+uint64(pg), bl+uint64(pb), a+uint64(pa), n+1
				}
			}
			out.Set(x, y, color.RGBA64{R: uint16(r / n), G: uint16(g / n), B: uint16(bl / n), A: uint16(a / n)})
		}
	}
	return out
}
