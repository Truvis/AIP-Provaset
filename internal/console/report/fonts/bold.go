package fonts

import (
	"encoding/binary"
	"slices"
	"sync"
	"unicode/utf16"
)

// Office returns a font for a Word document: "InstrumentSans" or
// "SplineSansMono", regular or bold. A word processor finds the bold face of a
// family by its names and marks, so the semibold face of a report is marked as
// the bold one. The letters are the same.
func Office(name string, bold bool) []byte {
	if !bold {
		return PDF(name + "-Regular")
	}
	officeMu.Lock()
	defer officeMu.Unlock()
	if officeBold[name] == nil {
		officeBold[name] = markBold(PDF(name+"-SemiBold"), map[string]string{"InstrumentSans": "Instrument Sans", "SplineSansMono": "Spline Sans Mono"}[name])
	}
	return officeBold[name]
}

var (
	officeMu   sync.Mutex
	officeBold = map[string][]byte{}
)

// markBold writes a font again with other names and the marks of a bold face.
func markBold(font []byte, family string) []byte {
	be := binary.BigEndian
	n := int(be.Uint16(font[4:]))
	type table struct {
		tag  string
		data []byte
	}
	var tables []table
	for i := range n {
		e := font[12+16*i:]
		at, size := be.Uint32(e[8:]), be.Uint32(e[12:])
		data := slices.Clone(font[at : at+size])
		switch tag := string(e[:4]); tag {
		case "name":
			data = names(family)
		case "OS/2":
			be.PutUint16(data[4:], 700)                              // usWeightClass
			be.PutUint16(data[62:], be.Uint16(data[62:])&^0x41|1<<5) // fsSelection: bold, not regular
		case "head":
			be.PutUint32(data[8:], 0)  // checkSumAdjustment, below
			be.PutUint16(data[44:], 1) // macStyle: bold
		}
		tables = append(tables, table{string(e[:4]), data})
	}
	sum := func(b []byte) (s uint32) {
		for len(b) >= 4 {
			s += be.Uint32(b)
			b = b[4:]
		}
		var last [4]byte
		copy(last[:], b)
		return s + be.Uint32(last[:])
	}
	out := slices.Clone(font[:12+16*n])
	head := 0
	for i, t := range tables {
		e := out[12+16*i:]
		copy(e, t.tag)
		be.PutUint32(e[4:], sum(t.data))
		be.PutUint32(e[8:], uint32(len(out)))
		be.PutUint32(e[12:], uint32(len(t.data)))
		if t.tag == "head" {
			head = len(out)
		}
		out = append(out, t.data...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	be.PutUint32(out[head+8:], 0xB1B0AFBA-sum(out))
	return out
}

// names is a table of names for the bold face of a family.
func names(family string) []byte {
	be := binary.BigEndian
	post := ""
	for _, r := range family {
		if r != ' ' {
			post += string(r)
		}
	}
	list := []struct {
		id   uint16
		text string
	}{{1, family}, {2, "Bold"}, {3, post + "-Bold"}, {4, family + " Bold"}, {6, post + "-Bold"}}
	var records, text []byte
	for _, x := range list {
		var b []byte
		for _, u := range utf16.Encode([]rune(x.text)) {
			b = be.AppendUint16(b, u)
		}
		for _, v := range []uint16{3, 1, 0x409, x.id, uint16(len(b)), uint16(len(text))} { // Windows, Unicode, English
			records = be.AppendUint16(records, v)
		}
		text = append(text, b...)
	}
	out := be.AppendUint16(nil, 0)
	out = be.AppendUint16(out, uint16(len(list)))
	out = be.AppendUint16(out, uint16(6+len(records)))
	return append(append(out, records...), text...)
}
