package web

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"provaset/internal/console/core"
	"provaset/internal/console/demo"
)

// TestEvidenceAsAFile: one text has what was read, the rule, the sources with their
// digests, the day and the content, and names what it leaves out.
func TestEvidenceAsAFile(t *testing.T) {
	v := visit(t, demo.Options{}, "j.hale")
	id := findingID("CVE-2024-47176", "print-gw-01")
	v.get("/findings/"+id).has(t, 200, "Evidence as a file")
	file := func() string {
		t.Helper()
		a := v.get("/findings/" + id + "/evidence")
		if a.Status != 200 || a.Header.Get("Content-Type") != "text/plain; charset=utf-8" || a.Header.Get("Content-Disposition") != `attachment; filename="provaset-evidence-CVE-2024-47176-on-print-gw-01-2026-12-25.txt"` {
			t.Fatalf("%d %v", a.Status, a.Header)
		}
		return a.Body
	}
	text := file()
	inOrder(t, text, "Evidence for CVE-2024-47176 on print-gw-01", "Affected, exposure unknown", "Read on             25 December 2026", "Version 42 decided. In use today: 42.", "Not known.", "Unknown is never treated as safe.",
		"os.version_id = 12", "What could not be read", "kv./etc/cups/cups-browsed.conf", "(of the", "Rule: (unit[", "Sources", "SHA-256 6a8044114e2e1adb68990fb42bf6bd7a8bb9c04e420bafda6f33955374e70901", "Read on 24 December 2026", "What the scan wrote down about it", "What is not in this file", "The content of files")
	for _, line := range strings.Split(text, "\n") {
		if n := utf8.RuneCountInString(line); n > evidenceWidth && len(strings.Fields(line)) > 2 {
			t.Errorf("a line of %d characters: %s", n, line)
		}
	}
	if strings.Contains(text, "may not read") {
		t.Error("something is left out for an operator")
	}
	// A viewer gets less, and the file says what and who has it.
	v.as("l.costa")
	less := file()
	inOrder(t, strings.Join(strings.Fields(less), " "), "What is not in this file", "The commands that the scan ran and the paths that it opened. Your account may not read them.", "The single comparisons of versions")
	if len(less) >= len(text) {
		t.Error("a viewer gets as much as an operator")
	}
	v.get("/findings/"+strings.Repeat("a", 26)+"/evidence").has(t, 404)

	// Findings in every state have a file, those of version data and those with hostile
	// text too, and none of them holds an invisible character.
	for _, opts := range []demo.Options{{}, {Hostile: true}} {
		v := visit(t, opts, "m.okafor")
		for _, state := range []string{"open", "resolved", "retired", "accepted", "false_alarm"} {
			var list core.List[core.Finding]
			v.json("GET", "/api/v1/findings?limit=60&state="+state, "", &list)
			for _, f := range list.Items {
				a := v.get("/api/v1/findings/" + f.ID + "/evidence")
				if a.Status != 200 || !strings.Contains(a.Body, "What is not in this file") || strings.Contains(a.Body, "%!") || strings.Contains(a.Body, "Unknown verdict") {
					t.Fatalf("%s on %s: %d %.200s", f.DetectionID, f.Machine.Name, a.Status, a.Body)
				}
				for _, c := range a.Body {
					if c != '\n' && !unicode.IsPrint(c) {
						t.Fatalf("%s on %s has the character %U", f.DetectionID, f.Machine.Name, c)
					}
				}
			}
		}
	}
}
