package lists

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The names of sheets are names that Excel takes, each one once.
func TestSheetNames(t *testing.T) {
	used := map[string]bool{}
	for _, tc := range []struct{ title, want string }{
		{"Findings", "Findings"}, {"findings", "findings 2"}, {"Findings", "Findings 3"},
		{"Due in the next 14 days", "Due in the next 14"},
		{"", "List"}, {"???", "List 2"}, {"History", "History list"}, {"  'quoted'  ", "quoted"}, {"a:b/c?*[x]'", "a b c   x"},
		{"Donaudampfschifffahrtsgesellschaft", "Donaudampfschifffahrts"}, {"脆弱性の一覧", "脆弱性の一覧"},
		{"line\nbreak", "line break"}, {"<b>&\"", "<b>&\""},
	} {
		got := sheetName(tc.title, used)
		if got != tc.want {
			t.Errorf("%q becomes %q, want %q", tc.title, got, tc.want)
		}
		if used[strings.ToLower(got)] || utf8.RuneCountInString(got) > 25 || strings.ContainsAny(got, `[]:*?/\`) || strings.HasPrefix(got, "'") || strings.HasSuffix(got, "'") {
			t.Errorf("%q is no name for a sheet", got)
		}
		used[strings.ToLower(got)] = true
	}
}
