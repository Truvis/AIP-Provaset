package content

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestOlderSets: the versions that somebody still needs stay, and can be loaded with
// their checks. Everything else goes as before.
func TestOlderSets(t *testing.T) {
	f := newFixture(t)
	needed := []int64{1, 2, 4}
	keep := func(o *PullOptions) { o.Keep = func(v int64) bool { return slices.Contains(needed, v) } }
	publish := func(v int64, edit ...func(*PullOptions)) {
		t.Helper()
		f.publish(v, map[string][]byte{"CVE-2099-0001": detectionBytes(t, "CVE-2099-0001", setTitle(fmt.Sprint("Version ", v)))})
		f.mustPull(edit...)
	}
	dirs := func() int {
		list, err := os.ReadDir(filepath.Join(f.options().StateDir, setsDirName))
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	title := func(v int64) string {
		set, err := LoadVersion(f.options().StateDir, v, fakeValidate, "")
		if errors.Is(err, ErrNoContent) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return set.Detections[0].Title
	}
	for v := int64(1); v <= 6; v++ {
		publish(v, keep)
	}
	if dirs() != 5 { // 6 and 5 as always, and 4, 2 and 1
		t.Errorf("%d sets are stored", dirs())
	}
	for v, want := range map[int64]string{1: "Version 1", 2: "Version 2", 3: "", 4: "Version 4", 5: "Version 5", 6: "Version 6", 7: ""} {
		if got := title(v); got != want {
			t.Errorf("version %d is %q", v, got)
		}
	}
	if set, err := LoadActive(f.options().StateDir); err != nil || set.Index.ContentVersion != 6 {
		t.Errorf("the active set: %v, %v", set, err)
	}

	// Nobody needs it any more, and a set that was damaged on the disk is refused.
	needed = []int64{2, 5}
	publish(7, keep)
	if title(1) != "" || title(4) != "" || title(2) != "Version 2" || dirs() != 4 {
		t.Errorf("after the next pull: %d sets", dirs())
	}
	for _, r := range readOlder(f.options().StateDir) {
		if r.ContentVersion == 2 {
			file := filepath.Join(f.options().StateDir, setsDirName, r.Dir, "detections", "CVE-2099-0001.json")
			mustWrite(t, file, []byte(strings.Replace(string(mustRead(t, file)), "Version 2", "Version X", 1)))
		}
	}
	if _, err := LoadVersion(f.options().StateDir, 2, fakeValidate, ""); err == nil || errors.Is(err, ErrNoContent) {
		t.Errorf("a set that somebody has changed: %v", err)
	}

	// A damaged list is an empty one, and a pull without Keep leaves two sets.
	mustWrite(t, filepath.Join(f.options().StateDir, olderFileName), []byte(`{"format":1,"sets":[{"dir":"../../etc"}]}`))
	if title(2) != "" {
		t.Error("a damaged list is used")
	}
	publish(8)
	if dirs() != 2 {
		t.Errorf("%d sets without Keep", dirs())
	}
	if _, err := os.Stat(filepath.Join(f.options().StateDir, olderFileName)); err == nil {
		t.Error("the list is still there")
	}
	if _, err := LoadVersion("", 1, fakeValidate, ""); !errors.Is(err, ErrNoContent) {
		t.Errorf("without a state directory: %v", err)
	}
}
