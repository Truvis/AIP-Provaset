package blocks

import (
	"fmt"
	"strings"
	"testing"
)

func TestEveryLineIsFoundByItsName(t *testing.T) {
	w := NewWriter()
	long := strings.Repeat("x", Bytes+1)
	want := map[string][]string{}
	add := func(name, line string) {
		w.Add(name, []byte(line))
		want[name] = append(want[name], line)
	}
	for i := range 3000 {
		name := fmt.Sprintf("p%05d", i)
		add(name, fmt.Sprintf(`{"package":%q,"n":%d}`, name, i*7919))
		if i%500 == 0 {
			add(name, long) // more lines about one name, and one that fills a block alone
			add(name, "the last one")
		}
	}
	b := w.Close()
	if b.Len() < 6 {
		t.Fatalf("%d blocks", b.Len())
	}
	about := func(name string) (out []string) {
		if i, ok := b.Find(name); ok {
			Each(b.Open(i), func(n, line []byte) {
				if string(n) == name {
					out = append(out, string(line))
				}
			})
		}
		return out
	}
	for name, lines := range want {
		if got := about(name); len(got) != len(lines) || strings.Join(got, "\n") != strings.Join(lines, "\n") {
			t.Fatalf("%s: %d lines, want %d", name, len(got), len(lines))
		}
	}
	for _, name := range []string{"", "a", "p00000x", "p99999", "z"} {
		if got := about(name); len(got) != 0 {
			t.Errorf("%q has %d lines", name, len(got))
		}
	}
	var none Blocks
	if _, ok := none.Find("a"); ok || none.Len() != 0 {
		t.Error("no lines, and something was found")
	}
}

func TestADamagedBlockEndsInAPanic(t *testing.T) {
	w := NewWriter()
	w.Add("a", []byte("one line"))
	b := w.Close()
	clear(b.Packed(0))
	defer func() {
		if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "cannot be opened") {
			t.Errorf("recovered %v", r)
		}
	}()
	b.Open(0)
}
