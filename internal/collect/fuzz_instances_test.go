package collect

import (
	"context"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// Scripts, units and process titles come from the target. Nothing in them may
// stop the scanner or keep it busy.
func FuzzStartFiles(f *testing.F) {
	for _, seed := range []string{
		"a=1; if [ \"$a\" = 1 ]; then /p/x ${a:-b}; fi", "for i in a b; do case $i in a) f;; *) exit;; esac; done", "f() { local x=$1; f; }; f", "x=`echo \"a\"`; eval \"$x\"", openrcScript,
		"while :; do x=$x$x; done; /p/x $x", "cat <<EOF\n$a\nEOF\n. /p/lib", "A=\"1\\\n2\" #\n;x\nB='", "[Service]\nExecStart=-/p/x $A ${B} %n \\x41 'a b'; /b\nEnvironment=\"A=1 2\"",
		"nginx -g  -c /a b.conf", "service telnet\n{\n disable = no\n}\nincludedir /x", "start on x\nscript\nexec /p/x\nend script", "\x00\xff${", "(((((((((", "$(($(($((1))))))",
	} {
		f.Add(seed)
	}
	root := f.TempDir()
	tr, err := openRootfs(root, OpenOptions{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 4096 {
			return
		}
		start := time.Now()
		c := &collector{t: tr, facts: &model.Facts{}}
		_, _ = c.newShell(context.Background(), "/s").text(text, newWorld(map[string]string{"A": text}, "start", text))
		for _, version := range []int{0, 239, 252, 257} {
			_, _ = parseEnvironment(text, version)
		}
		_, _, _ = unitWordsRaw(text)
		(&sdUnit{set: map[string][]string{}}).parse(text)
		newUpstartJob().parse(text)
		_ = parseLoadedUnits(text)
		_ = parseMounts(text)
		_, _ = c.expandCommand(strings.Fields(text), map[string]string{"A": text})
		for _, s := range servers {
			args := s.titleArgs(text)
			_, _ = s.parse(args)
			_, _ = s.interpreted(args)
		}
		p := &procEntry{}
		p.parseStat(text, 1)
		p.setArgs([]byte(text), false)
		_, _ = p.title(), p.titled()
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s for %d bytes", d, len(text))
		}
	})
}
