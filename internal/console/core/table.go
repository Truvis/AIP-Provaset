package core

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// TableWriter writes a table row by row to a stream, so its length costs no
// memory. A cell is a string, a bool, an int, a time or nil. A zero time is an
// empty cell. Text from outside is made visible and stays on one line.
type TableWriter interface {
	Row(cells ...any) error
	// Close ends the document and does not close the stream.
	Close() error
}

// NewCSV writes CSV (RFC 4180) with a header row, UTF-8 and times as RFC 3339
// in UTC. A spreadsheet that opens the file runs no cell of it as a formula.
func NewCSV(w io.Writer, columns []string) (TableWriter, error) {
	t := &csvTable{w: csv.NewWriter(w), row: make([]string, len(columns))}
	t.w.UseCRLF = true
	return t, t.w.Write(columns)
}

type csvTable struct {
	w   *csv.Writer
	row []string
}

func (t *csvTable) Row(cells ...any) error {
	if len(cells) != len(t.row) {
		return fmt.Errorf("a row has %d cells and %d columns", len(cells), len(t.row))
	}
	for i, c := range cells {
		switch v := c.(type) {
		case nil:
			t.row[i] = ""
		case string:
			t.row[i] = InertCell(v)
		case bool:
			t.row[i] = strconv.FormatBool(v)
		case int:
			t.row[i] = strconv.Itoa(v)
		case time.Time:
			t.row[i] = ""
			if !v.IsZero() {
				t.row[i] = v.UTC().Format(time.RFC3339)
			}
		default:
			return fmt.Errorf("a cell cannot hold a %T", c)
		}
	}
	return t.w.Write(t.row)
}

func (t *csvTable) Close() error {
	t.w.Flush()
	return t.w.Error()
}

// InertCell prepares text for a cell of a CSV file. Invisible characters are
// written as their number and line breaks as spaces. Text that a spreadsheet
// would run as a formula gets an apostrophe in front: it starts with =, +, -,
// @, a tab or a line break, or with the wide form of one of the first four,
// which some editions of spreadsheets treat alike.
func InertCell(s string) string {
	shown := Visible(s, 0)
	if startsFormula(s) || startsFormula(strings.TrimLeft(shown, " ")) {
		return "'" + shown
	}
	return shown
}

func startsFormula(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return s != "" && strings.ContainsRune("=+-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20", r)
}

// Limits of a sheet of an Excel workbook.
const (
	sheetRows     = 1 << 20
	maxCellLength = 32_767
)

// maxSheetRows is sheetRows. Tests lower it.
var maxSheetRows = sheetRows

// Workbook writes an Excel file (.xlsx) with the standard library only. Text
// cells have the type text, so none of them can be a formula. A table that is
// longer than a sheet can be goes on in the next one.
type Workbook struct {
	zip    *zip.Writer
	sheets []string
	open   *sheet
}

// NewWorkbook starts a workbook on a stream.
func NewWorkbook(w io.Writer) *Workbook { return &Workbook{zip: zip.NewWriter(w)} }

type sheet struct {
	book    *Workbook
	name    string
	part    int
	columns []string
	w       *bufio.Writer
	row     bytes.Buffer // a row with a cell that cannot be written is not written at all
	rows    int
}

// Sheet starts a sheet with a header row. The one before it must be closed.
// The name has at most 25 characters.
func (b *Workbook) Sheet(name string, columns []string) (TableWriter, error) {
	if b.open != nil {
		return nil, errors.New("the sheet before is still open")
	}
	s := &sheet{book: b, name: name, part: 1, columns: columns}
	return s, s.begin()
}

func (s *sheet) begin() error {
	name := s.name
	if s.part > 1 {
		name += " " + strconv.Itoa(s.part)
	}
	s.book.sheets = append(s.book.sheets, name)
	f, err := s.book.zip.Create(fmt.Sprintf("xl/worksheets/sheet%d.xml", len(s.book.sheets)))
	if err != nil {
		return err
	}
	s.w, s.rows = bufio.NewWriterSize(f, 32<<10), 0
	s.book.open = s
	s.w.WriteString(xml.Header + `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>`)
	s.w.WriteString("<cols>")
	for i, c := range s.columns {
		fmt.Fprintf(s.w, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, i+1, i+1, columnWidth(c))
	}
	s.w.WriteString("</cols><sheetData>")
	head := make([]any, len(s.columns))
	for i, c := range s.columns {
		head[i] = c
	}
	return s.write(head, 2)
}

func (s *sheet) Row(cells ...any) error {
	if len(cells) != len(s.columns) {
		return fmt.Errorf("a row has %d cells and %d columns", len(cells), len(s.columns))
	}
	if s.rows >= maxSheetRows {
		if err := s.end(); err != nil {
			return err
		}
		s.part++
		if err := s.begin(); err != nil {
			return err
		}
	}
	return s.write(cells, 0)
}

// write adds a row. style is that of the text cells: 0 plain, 2 strong.
func (s *sheet) write(cells []any, style int) error {
	w := &s.row
	w.Reset()
	w.WriteString("<row>")
	for _, c := range cells {
		switch v := c.(type) {
		case nil:
			w.WriteString("<c/>")
		case string:
			if v == "" {
				w.WriteString("<c/>")
				break
			}
			v = Visible(v, maxCellLength/8-10) // one character can become eight
			fmt.Fprintf(w, `<c t="inlineStr" s="%d"><is><t xml:space="preserve">`, style)
			if err := xml.EscapeText(w, []byte(v)); err != nil {
				return err
			}
			w.WriteString("</t></is></c>")
		case bool:
			n := 0
			if v {
				n = 1
			}
			fmt.Fprintf(w, `<c t="b"><v>%d</v></c>`, n)
		case int:
			fmt.Fprintf(w, "<c><v>%d</v></c>", v)
		case time.Time:
			if v.IsZero() {
				w.WriteString("<c/>")
				break
			}
			fmt.Fprintf(w, `<c s="1"><v>%s</v></c>`, strconv.FormatFloat(excelDay(v), 'f', -1, 64))
		default:
			return fmt.Errorf("a cell cannot hold a %T", c)
		}
	}
	w.WriteString("</row>")
	s.rows++
	_, err := s.w.Write(w.Bytes())
	return err
}

// widths are those of the lists in the words of the pages.
var widths = map[string]int{
	"Steps": 110, "What it is": 64, "What": 34, "Value": 90, "Why": 52, "On": 44, "What to fix": 36, "What to do": 44, "Vulnerability": 36, "What was fixed": 34, "Machine": 34, "Tags": 26, "Assigned to": 22, "Owner": 22, "System": 24,
	"Person or team": 26, "Does it apply": 16, "Status": 14, "Days late": 11, "Days left": 11, "Since": 21, "Fixed": 21, "How": 32, "How it gets in": 30,
}

// columnWidth is the width of a column in characters. The rows are written as
// they come, so only the name of the column can decide. A time in a column that
// is too narrow shows as a row of number signs.
func columnWidth(name string) int {
	if n, ok := widths[name]; ok {
		return n
	}
	name = strings.ToLower(name)
	switch {
	case strings.Contains(name, "title"), strings.Contains(name, "reason"), name == "value", name == "note":
		return 56
	case strings.HasSuffix(name, "_at"), strings.HasSuffix(name, "as_of"), strings.Contains(name, "seen"), strings.Contains(name, "due"), strings.Contains(name, "until"), strings.Contains(name, "scan"), strings.Contains(name, "date"):
		return 21
	case strings.HasPrefix(name, "machine"), strings.HasSuffix(name, "_id"), strings.Contains(name, "address"), strings.Contains(name, "version"), strings.Contains(name, "package"), strings.Contains(name, "detection"), name == "what", name == "os", name == "verdict":
		return 28
	}
	return min(max(len(name)+4, 12), 40)
}

// sheetColumn is the name of a column by its number from 1: "A", "Z", "AA".
func sheetColumn(n int) (name string) {
	for ; n > 0; n = (n - 1) / 26 {
		name = string(rune('A'+(n-1)%26)) + name
	}
	return name
}

// excelDay is a time as Excel stores it: days since the last day of 1899, in
// UTC, cut to a second.
func excelDay(t time.Time) float64 {
	seconds := t.Unix() - time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Unix()
	return math.Round(float64(seconds)/86400*1e8) / 1e8
}

func (s *sheet) end() error {
	s.w.WriteString("</sheetData>")
	if s.rows > 1 {
		fmt.Fprintf(s.w, `<autoFilter ref="A1:%s%d"/>`, sheetColumn(len(s.columns)), s.rows)
	}
	s.w.WriteString("</worksheet>")
	return s.w.Flush()
}

func (s *sheet) Close() error {
	s.book.open = nil
	return s.end()
}

// Close writes the parts that name the sheets. The workbook is not readable
// without them.
func (b *Workbook) Close() error {
	if b.open != nil {
		return errors.New("a sheet is still open")
	}
	var types, book, rels strings.Builder
	for i, name := range b.sheets {
		n := i + 1
		fmt.Fprintf(&types, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, n)
		var escaped strings.Builder
		if err := xml.EscapeText(&escaped, []byte(name)); err != nil {
			return err
		}
		fmt.Fprintf(&book, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, escaped.String(), n, n)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>`, n, n)
	}
	for _, part := range []struct{ name, text string }{
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>` + types.String() + `</Types>`},
		{"_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>` + book.String() + `</sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + rels.String() + fmt.Sprintf(`<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`, len(b.sheets)+1) + `</Relationships>`},
		// Three styles: plain, a time, and strong for the header row.
		{"xl/styles.xml", `<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy\-mm\-dd\ hh:mm:ss"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE9EEF6"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`},
	} {
		w, err := b.zip.Create(part.name)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, xml.Header+part.text); err != nil {
			return err
		}
	}
	return b.zip.Close()
}
