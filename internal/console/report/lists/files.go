package lists

import (
	"archive/zip"
	"bufio"
	"bytes"
	"io"
	"strings"

	"provaset/internal/console/core"
)

// WriteXLSX writes lists as the sheets of a workbook and returns the number of their rows.
func WriteXLSX(w io.Writer, sheets []List) (rows int, err error) {
	b := core.NewWorkbook(w)
	for _, x := range sheets {
		t, err := b.Sheet(x.Name, x.Columns)
		if err != nil {
			return 0, err
		}
		if err := write(t, x); err != nil {
			return 0, err
		}
		rows += x.Len
	}
	return rows, b.Close()
}

// WriteCSV writes one list as a file with commas, and several as a ZIP file with one such file
// for each, because a file with commas has one table. The mark at the beginning says that it is
// UTF-8: without it Excel shows other letters than were written.
func WriteCSV(w io.Writer, sheets []List) (rows int, err error) {
	if len(sheets) == 1 {
		return sheets[0].Len, writeCSV(w, sheets[0])
	}
	z := zip.NewWriter(w)
	for _, x := range sheets {
		f, err := z.Create(FileOf(x.Name))
		if err != nil {
			return 0, err
		}
		if err := writeCSV(f, x); err != nil {
			return 0, err
		}
		rows += x.Len
	}
	return rows, z.Close()
}

// FileOf is the name of the file of a list: "fixed-versions.csv". The names are made here.
func FileOf(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), " ", "-") + ".csv"
}

func writeCSV(w io.Writer, x List) error {
	b := bufio.NewWriterSize(w, 64<<10)
	if _, err := b.WriteString("\uFEFF"); err != nil {
		return err
	}
	t, err := core.NewCSV(b, x.Columns)
	if err != nil {
		return err
	}
	if err := write(t, x); err != nil {
		return err
	}
	return b.Flush()
}

// IsZIP reports whether the contents of a file are a ZIP file.
func IsZIP(data []byte) bool { return bytes.HasPrefix(data, []byte("PK\x03\x04")) }
