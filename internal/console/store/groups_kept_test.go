package store

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// The answers about groups are kept, and never longer than they are true.
func TestKeptGroupsFollowEveryWrite(t *testing.T) {
	c := &clock{now}
	s := openAt(t, filepath.Join(t.TempDir(), "console.db"), c)
	fill(t, s, size{12, 40, 20, 30})
	f := core.FindingFilter{States: []core.FindingState{core.FindingOpen}}
	count := func() (total, late int) {
		for _, x := range get(t, s, func(r core.Reader) ([]core.GroupCell, error) {
			return r.GroupCells(ctx, f, core.ByMachine, core.ByNothing)
		}) {
			total, late = total+x.N, late+x.Late
		}
		return total, late
	}
	before, late := count()
	if again, _ := count(); again != before || before == 0 {
		t.Fatalf("%d and then %d findings", before, again)
	}
	first := get(t, s, func(r core.Reader) ([]core.GroupCell, error) {
		return r.GroupCells(ctx, f, core.ByMachine, core.ByNothing)
	})
	first[0].N += 1000 // what somebody does with an answer stays with them
	if again, _ := count(); again != before {
		t.Errorf("%d findings after a caller changed their copy, want %d", again, before)
	}
	if err := s.Update(ctx, func(w core.Tx) error {
		_, err := w.(*tx).exec(ctx, "UPDATE findings SET state = 'resolved', closed_at = 1 WHERE seq = (SELECT min(seq) FROM findings WHERE state = 'open' AND accepted_until = 0)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if after, _ := count(); after != before-1 {
		t.Errorf("%d findings after one was closed, want %d", after, before-1)
	}
	c.t = c.t.AddDate(1, 0, 0) // every date has passed, and nothing was written
	if _, after := count(); after <= late {
		t.Errorf("%d late findings a year later, and %d before", after, late)
	}
	// In a transaction that writes, a question sees what was written just before.
	if err := s.Update(ctx, func(w core.Tx) error {
		if _, err := w.(*tx).exec(ctx, "UPDATE findings SET state = 'resolved', closed_at = 1 WHERE state = 'open'"); err != nil {
			return err
		}
		list, err := w.GroupCells(ctx, f, core.ByMachine, core.ByNothing)
		if len(list) > 0 {
			t.Errorf("%d groups in the transaction that closed all findings", len(list))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Two filters that differ in anything have two answers.
func TestKeptGroupsKnowTheWholeFilter(t *testing.T) {
	c := &clock{now}
	s := openAt(t, filepath.Join(t.TempDir(), "console.db"), c)
	asked := 0
	ask := func(f core.FindingFilter) {
		get(t, s, func(r core.Reader) ([]core.GroupCell, error) {
			return keep(r.(*tx), "x", f, core.ByOwner, core.ByNothing, func() ([]core.GroupCell, error) { asked++; return nil, nil })
		})
	}
	ask(core.FindingFilter{})
	kind := reflect.TypeFor[core.FindingFilter]()
	for i := range kind.NumField() {
		var f core.FindingFilter
		v := reflect.ValueOf(&f).Elem().Field(i)
		switch v.Kind() {
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			v.Index(0).SetString("a")
		case reflect.Pointer:
			v.Set(reflect.New(v.Type().Elem()))
		case reflect.Bool:
			v.SetBool(true)
		case reflect.Int:
			v.SetInt(7)
		case reflect.String:
			v.SetString("a")
		case reflect.Struct:
			v.Set(reflect.ValueOf(time.Unix(7, 0)))
		default:
			t.Fatalf("%s is a %s", kind.Field(i).Name, v.Kind())
		}
		was := asked
		if ask(f); asked != was+1 {
			t.Errorf("a filter with %s has the answer of another one", kind.Field(i).Name)
		}
		if i == 0 {
			if ask(f); asked != was+1 {
				t.Errorf("the same filter was asked twice")
			}
		}
	}
}
