// Package ooxml writes the files that Word and PowerPoint read: a ZIP archive of
// XML parts (ECMA-376). It has what docxout and pptxout share and knows nothing
// about reports.
//
// Every text from outside goes through Text. Nothing here writes a field code,
// a macro, an external picture or a link to a template, so text of a machine
// can never become a part of a document that does something.
package ooxml

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// Text escapes a text for the content of an element and for an attribute in
// double quotes. A character that XML 1.0 does not have becomes U+FFFD.
func Text(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || strings.ContainsRune(`<>&"'`, r) || r >= 0xD800 }) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		case r == '"':
			b.WriteString("&#34;")
		case r == '\'':
			b.WriteString("&#39;")
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < ' ' || r == 0xFFFE || r == 0xFFFF || r >= 0xD800 && r < 0xE000:
			b.WriteRune(utf8.RuneError)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Rel is a relationship of a part. An external one is an address on the web.
type Rel struct {
	ID, Type, Target string
	External         bool
}

// The types of relationships.
const (
	Office     = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
	coreProps  = "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"
	Header     = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
	relsType   = "application/vnd.openxmlformats-package.relationships+xml"
	officeType = "application/vnd.openxmlformats-officedocument."
)

// Package collects the parts of a file.
type Package struct {
	at    time.Time
	parts []part
	rels  []Rel
}

type part struct {
	name, kind string
	data       []byte
}

// New makes a package. at is the time that stands in the file, so that the same
// report gives the same bytes.
func New(at time.Time) *Package { return &Package{at: at.UTC()} }

// Add adds a part, for example "word/document.xml". The type is the end of a
// type of Office documents, or a whole one when it has a slash.
func (p *Package) Add(name, kind string, data []byte) {
	if !strings.Contains(kind, "/") {
		kind = officeType + kind
	}
	p.parts = append(p.parts, part{name, kind, data})
}

// Rels adds the relationships of a part, "" for those of the file itself.
func (p *Package) Rels(of string, rels []Rel) {
	if of == "" {
		p.rels = append(p.rels, rels...)
		return
	}
	if len(rels) == 0 {
		return
	}
	dir, name := "", of
	if i := strings.LastIndexByte(of, '/'); i >= 0 {
		dir, name = of[:i+1], of[i+1:]
	}
	p.parts = append(p.parts, part{dir + "_rels/" + name + ".rels", relsType, relsXML(rels)})
}

func relsXML(rels []Rel) []byte {
	var b strings.Builder
	b.WriteString(Header + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for _, r := range rels {
		kind, mode := r.Type, ""
		if !strings.Contains(kind, "://") {
			kind = Office + kind
		}
		if r.External {
			mode = ` TargetMode="External"`
		}
		fmt.Fprintf(&b, `<Relationship Id="%s" Type="%s" Target="%s"%s/>`, r.ID, kind, Text(r.Target), mode)
	}
	b.WriteString(`</Relationships>`)
	return []byte(b.String())
}

// Properties are what the file says about itself.
type Properties struct{ Title, Subject, Author, Program string }

// Write writes the file.
func (p *Package) Write(w io.Writer, x Properties) error {
	stamp := p.at.Format("2006-01-02T15:04:05Z")
	p.Rels("", []Rel{{"rIdCore", coreProps, "docProps/core.xml", false}, {"rIdApp", "extended-properties", "docProps/app.xml", false}})
	p.Add("docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml", []byte(Header+`<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">`+
		`<dc:title>`+Text(x.Title)+`</dc:title><dc:subject>`+Text(x.Subject)+`</dc:subject><dc:creator>`+Text(x.Author)+`</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">`+stamp+`</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">`+stamp+`</dcterms:modified><dc:language>en-GB</dc:language></cp:coreProperties>`))
	p.Add("docProps/app.xml", "extended-properties+xml", []byte(Header+`<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>`+Text(x.Program)+`</Application></Properties>`))

	var types strings.Builder
	types.WriteString(Header + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="` + relsType + `"/><Default Extension="xml" ContentType="application/xml"/>`)
	seen := map[string]bool{"rels": true, "xml": true}
	for _, x := range p.parts {
		ext := x.name[strings.LastIndexByte(x.name, '.')+1:]
		switch {
		case x.kind == relsType:
		case ext == "xml":
			fmt.Fprintf(&types, `<Override PartName="/%s" ContentType="%s"/>`, x.name, x.kind)
		case !seen[ext]:
			seen[ext] = true
			fmt.Fprintf(&types, `<Default Extension="%s" ContentType="%s"/>`, ext, x.kind)
		}
	}
	types.WriteString(`</Types>`)

	z := zip.NewWriter(w)
	var packed bytes.Buffer
	deflate, err := flate.NewWriter(&packed, flate.DefaultCompression)
	if err != nil {
		return err
	}
	// The sizes stand in front of each part. The usual way of archive/zip puts
	// them behind it, and LibreOffice refuses a stored part of that form.
	put := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Store, Modified: p.at, CRC32: crc32.ChecksumIEEE(data), UncompressedSize64: uint64(len(data))}
		if !strings.HasSuffix(name, ".png") && !strings.HasSuffix(name, ".jpeg") && !strings.HasSuffix(name, ".xlsx") {
			packed.Reset()
			deflate.Reset(&packed)
			if _, err := deflate.Write(data); err != nil {
				return err
			}
			if err := deflate.Close(); err != nil {
				return err
			}
			h.Method, data = zip.Deflate, packed.Bytes()
		}
		h.CompressedSize64 = uint64(len(data))
		f, err := z.CreateRaw(h)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}
	// The list of types comes first: some programs look at the first entry to
	// tell what a file is.
	if err := put("[Content_Types].xml", sortTypes(types.String())); err != nil {
		return err
	}
	if err := put("_rels/.rels", relsXML(p.rels)); err != nil {
		return err
	}
	for i, x := range p.parts {
		if err := put(x.name, x.data); err != nil {
			return err
		}
		p.parts[i].data = nil // a large report needs the room
	}
	return z.Close()
}

// sortTypes puts the defaults before the overrides, as the schema wants it.
func sortTypes(s string) []byte {
	head, rest, _ := strings.Cut(s, "<Default ")
	rest = strings.TrimSuffix("<Default "+rest, "</Types>")
	var defaults, overrides strings.Builder
	for _, x := range strings.SplitAfter(rest, "/>") {
		if strings.HasPrefix(x, "<Default ") {
			defaults.WriteString(x)
		} else {
			overrides.WriteString(x)
		}
	}
	return []byte(head + defaults.String() + overrides.String() + "</Types>")
}

// Obfuscate hides a font in the way that ECMA-376 part 4, section 13 asks for:
// the first 32 bytes are combined with a key that stands in the file too. It
// keeps nobody from taking the font out, and the licence allows that.
func Obfuscate(font []byte) (data []byte, key string) {
	sum := sha256.Sum256(font)
	id := sum[:16]
	key = fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}", binary.BigEndian.Uint32(id), binary.BigEndian.Uint16(id[4:]), binary.BigEndian.Uint16(id[6:]), binary.BigEndian.Uint16(id[8:]), id[10:16])
	data = append([]byte{}, font...)
	for i := range 32 {
		data[i] ^= id[15-i%16]
	}
	return data, key
}
