package eval

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"provaset/internal/model"
)

// maxShortText is the length of a short text of a condition, in characters.
const maxShortText = 120

// lintShortTexts checks the sentences that pages and reports show in place of
// a description: met and not_met of a condition, and setting, file and
// side_effect of a mitigation. No verdict depends on them, and a person
// believes them, so half of a pair is worth a warning. Whether a sentence is
// true whenever its expression is, only a reviewer can say.
func lintShortTexts(det *model.Detection) []Issue {
	var issues []Issue
	add := func(sev model.IssueSeverity, path, format string, args ...any) {
		issues = append(issues, Issue{Severity: sev, Code: model.IssueShortText, Path: path, Message: fmt.Sprintf(format, args...)})
	}
	line := func(path, s string) {
		switch {
		case utf8.RuneCountInString(s) > maxShortText:
			add(model.SeverityError, path, "the text has %d characters, the limit is %d", utf8.RuneCountInString(s), maxShortText)
		case s != strings.TrimSpace(s) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }):
			add(model.SeverityError, path, "the text is not one plain line")
		}
	}
	sentence := func(path, s string) {
		if line(path, s); s != "" && !strings.HasSuffix(s, ".") {
			add(model.SeverityError, path, "the text is not a sentence that ends with a full stop")
		}
	}
	pair := func(path string, c *model.Condition) {
		sentence(path+"/met", c.Met)
		sentence(path+"/not_met", c.NotMet)
		switch {
		case c.Met == "" && c.NotMet == "":
		case c.Met == c.NotMet:
			add(model.SeverityError, path+"/not_met", "met and not_met say the same")
		case c.Met == "" || c.NotMet == "":
			add(model.SeverityWarning, path, "met and not_met belong together: without one of them a page shows the description in its place")
		}
	}
	if det.Exposure != nil {
		pair("/exposure", det.Exposure)
	}
	for i := range det.Mitigations {
		m, path := &det.Mitigations[i], fmt.Sprintf("/mitigations/%d", i)
		pair(path, &m.Condition)
		line(path+"/setting", m.Setting)
		sentence(path+"/side_effect", m.SideEffect)
		if m.Setting == "" && (m.File != "" || m.SideEffect != "") {
			add(model.SeverityError, path, "file and side_effect describe a setting, and there is none")
		}
	}
	return issues
}
