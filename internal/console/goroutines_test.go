package console

import (
	"runtime"
	"slices"
	"strings"
)

// ofTheConsole are the goroutines that run code of the console or that its
// database and its web server have started.
var ofTheConsole = []string{"provaset/internal/", "database/sql.", "net/http.(*Server)"}

// goroutines returns the stacks that have one of the names in them. Those of
// the tests are left out.
func goroutines(names ...string) []string {
	buf := make([]byte, 8<<20)
	var out []string
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if !strings.Contains(g, "_test.go") && !strings.Contains(g, "httptest.") && slices.ContainsFunc(names, func(name string) bool { return strings.Contains(g, name) }) {
			out = append(out, g)
		}
	}
	return out
}
