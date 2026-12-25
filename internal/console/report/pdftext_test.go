package report

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pdfText reads the text of a PDF with pdftotext. Without the program the
// checks that need it are left out: "" is returned.
func pdfText(t testing.TB, data []byte) string {
	t.Helper()
	tool := os.Getenv("PDFTOTEXT")
	if tool == "" {
		tool, _ = exec.LookPath("pdftotext")
	}
	if tool == "" {
		return ""
	}
	name := filepath.Join(t.TempDir(), "x.pdf")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(tool, "-raw", "-enc", "UTF-8", name, "-").Output()
	if err != nil {
		t.Fatalf("pdftotext: %v", err)
	}
	return string(out)
}

// pdfHas looks for a text in the text of a PDF. The page number, a heading that
// is repeated, or the cell beside it can stand between two lines of one text,
// so a long text is looked for in pieces.
func pdfHas(pdf, want string) bool {
	if strings.Contains(pdf, want) {
		return true
	}
	r := []rune(want)
	const piece = 7
	if len(r) <= piece {
		return false
	}
	found, all := 0, 0
	for i := 0; i+piece <= len(r); i += piece {
		all++
		if strings.Contains(pdf, string(r[i:i+piece])) {
			found++
		}
	}
	return found*10 >= all*7
}
