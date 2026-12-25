package content

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// signedDir makes a self-contained signed content directory: the fixture's
// source directory plus keys/<key>.json, the layout of content/ in the
// repository.
func signedDir(t *testing.T) (*fixture, map[string][]byte) {
	t.Helper()
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(3, dets)
	writeJSON(t, filepath.Join(f.source, keysDirName, "test-1.json"), f.pub)
	return f, dets
}

func TestLoadDirSigned(t *testing.T) {
	f, dets := signedDir(t)
	set, err := loadDir(f.source, "", false, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Verified || set.KeyID != "test-1" || set.Index == nil || set.Index.ContentVersion != 3 || set.Stale || set.LastKnownGood {
		t.Errorf("set: verified %v, key %q, index %+v, stale %v", set.Verified, set.KeyID, set.Index, set.Stale)
	}
	if len(set.Detections) != 3 || len(set.Skipped) != 0 || set.Source != f.source {
		t.Errorf("%d detections, skipped %+v, source %q", len(set.Detections), set.Skipped, set.Source)
	}
	for id, raw := range dets {
		if !bytes.Equal(set.Raw[id], raw) {
			t.Errorf("Raw[%s] differs", id)
		}
	}
	validateContentInfo(t, set.Info(f.now))

	// allowUnsigned does not change how a signed directory is loaded.
	also, err := loadDir(f.source, "", true, f.now)
	if err != nil || !also.Verified || also.Index == nil {
		t.Errorf("signed directory with allowUnsigned: %+v, %v", also, err)
	}
	// The exported function uses the real clock.
	if exported, err := LoadDir(f.source, false); err != nil || !exported.Verified {
		t.Errorf("LoadDir: %v", err)
	}
	// Past the expiry the set is still loaded and is marked stale.
	late, err := loadDir(f.source, "", false, f.now.Add(30*24*time.Hour))
	if err != nil || !late.Stale {
		t.Errorf("after expiry: %+v, %v", late, err)
	}
}

func TestLoadDirNegative(t *testing.T) {
	t.Run("tampered index", func(t *testing.T) {
		f, _ := signedDir(t)
		path := filepath.Join(f.source, IndexFile)
		mustWrite(t, path, bytes.Replace(mustRead(t, path), []byte(`"content_version": 3`), []byte(`"content_version": 9`), 1))
		for _, allow := range []bool{false, true} {
			set, err := loadDir(f.source, "", allow, f.now)
			if set != nil || !errors.Is(err, ErrBadSignature) {
				t.Errorf("allowUnsigned %v: %v, %v; a bad signature must never fall back to unsigned loading", allow, set, err)
			}
		}
	})
	t.Run("tampered detection is skipped", func(t *testing.T) {
		f, dets := signedDir(t)
		mustWrite(t, filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0002.json"),
			bytes.Replace(dets["PROVASET-TEST-0002"], []byte("medium"), []byte("info  "), 1))
		set, err := loadDir(f.source, "", false, f.now)
		if err != nil {
			t.Fatal(err)
		}
		if len(set.Detections) != 2 || !strings.Contains(skippedReason(set, "PROVASET-TEST-0002"), "sha256 mismatch") {
			t.Errorf("loaded %v, skipped %+v", detectionIDs(set), set.Skipped)
		}
	})
	t.Run("signed by a key that is not in keys/", func(t *testing.T) {
		f, _ := signedDir(t)
		_, rogue := testKey("rogue-1", "rogue")
		f.publishIndex(mustRead(t, filepath.Join(f.source, IndexFile)), rogue)
		if _, err := loadDir(f.source, "", true, f.now); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("error %v, want ErrUnknownKey", err)
		}
	})
	t.Run("signed index without keys/", func(t *testing.T) {
		f, _ := signedDir(t)
		if err := os.RemoveAll(filepath.Join(f.source, keysDirName)); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDir(f.source, "", true, f.now); !errors.Is(err, ErrNoTrustedKeys) {
			t.Errorf("error %v, want ErrNoTrustedKeys", err)
		}
	})
	t.Run("index without a signature", func(t *testing.T) {
		f, _ := signedDir(t)
		if err := os.Remove(filepath.Join(f.source, SignatureFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDir(f.source, "", false, f.now); !errors.Is(err, ErrMissingSignature) {
			t.Errorf("error %v, want ErrMissingSignature", err)
		}
	})
	t.Run("signature without an index", func(t *testing.T) {
		f, _ := signedDir(t)
		if err := os.Remove(filepath.Join(f.source, IndexFile)); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDir(f.source, "", false, f.now); !errors.Is(err, ErrInvalidIndex) {
			t.Errorf("error %v, want ErrInvalidIndex", err)
		}
	})
	t.Run("empty directory", func(t *testing.T) {
		if _, err := LoadDir(t.TempDir(), false); !errors.Is(err, ErrMissingSignature) {
			t.Errorf("error %v, want ErrMissingSignature", err)
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		_, err := LoadDir(filepath.Join(t.TempDir(), "nope"), true)
		if err == nil || errors.Is(err, ErrVerification) {
			t.Errorf("error %v, want a plain error", err)
		}
	})
	t.Run("min_engine too new", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t), func(idx *model.Index) { idx.MinEngine = "9.0.0" })
		writeJSON(t, filepath.Join(f.source, keysDirName, "test-1.json"), f.pub)
		if _, err := loadDir(f.source, "", false, f.now); !errors.Is(err, ErrEngineTooOld) {
			t.Errorf("error %v, want ErrEngineTooOld", err)
		}
	})
	t.Run("oversized index", func(t *testing.T) {
		f, _ := signedDir(t)
		path := filepath.Join(f.source, IndexFile)
		mustWrite(t, path, append(mustRead(t, path), bytes.Repeat([]byte{' '}, model.MaxIndexBytes)...))
		if _, err := loadDir(f.source, "", true, f.now); !errors.Is(err, ErrTooLarge) {
			t.Errorf("error %v, want ErrTooLarge", err)
		}
	})
}

func TestLoadDirUnsigned(t *testing.T) {
	dir := t.TempDir()
	good := detectionBytes(t, "PROVASET-TEST-0001", nil)
	draft := detectionBytes(t, "PROVASET-TEST-0002", func(doc map[string]any) {
		doc["validation"].(map[string]any)["tier"] = "draft"
	})
	mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0001.json"), good)
	mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0002.json"), draft)
	// Files that must be skipped and reported.
	mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0003.json"), detectionBytes(t, "PROVASET-TEST-0099", nil))
	mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0004.json"), []byte(`{"id": "PROVASET-TEST-0004"}`))
	mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0005.json"),
		append(detectionBytes(t, "PROVASET-TEST-0005", nil), bytes.Repeat([]byte{' '}, model.MaxDetectionBytes)...))
	// Files that are not detections and are ignored.
	mustWrite(t, filepath.Join(dir, detectionsDirName, "README.md"), []byte("notes\n"))
	mustWrite(t, filepath.Join(dir, detectionsDirName, ".PROVASET-TEST-0006.json.swp"), []byte("x"))
	mustWrite(t, filepath.Join(dir, detectionsDirName, "archive", "PROVASET-TEST-0007.json"), good)

	t.Run("refused unless allowed", func(t *testing.T) {
		set, err := LoadDir(dir, false)
		if set != nil || !errors.Is(err, ErrMissingSignature) || !errors.Is(err, ErrVerification) {
			t.Errorf("LoadDir = %v, %v; want ErrMissingSignature", set, err)
		}
	})
	t.Run("allowed: loaded and marked unsigned", func(t *testing.T) {
		set, err := LoadDir(dir, true)
		if err != nil {
			t.Fatal(err)
		}
		if set.Verified || set.KeyID != "" || set.Index != nil || set.Stale || set.LastKnownGood {
			t.Errorf("an unsigned set must say so: verified %v, key %q, index %v", set.Verified, set.KeyID, set.Index)
		}
		if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002"}) {
			t.Errorf("loaded %v", got)
		}
		if !bytes.Equal(set.Raw["PROVASET-TEST-0001"], good) {
			t.Error("Raw differs from the file")
		}
		want := map[string]string{
			"PROVASET-TEST-0003": "id mismatch",
			"PROVASET-TEST-0004": "schema:",
			"PROVASET-TEST-0005": "exceeds the size cap",
		}
		if len(set.Skipped) != len(want) {
			t.Errorf("skipped %+v", set.Skipped)
		}
		for id, reason := range want {
			if got := skippedReason(set, id); !strings.Contains(got, reason) {
				t.Errorf("%s: skip reason %q, want %q", id, got, reason)
			}
		}
		// The report block says the content was not verified.
		info := set.Info(testNow)
		if info.Verified || info.ContentVersion != 0 || info.KeyID != "" || info.AgeSeconds != nil || info.DetectionsLoaded != 2 {
			t.Errorf("report block of an unsigned set: %+v", info)
		}
		validateContentInfo(t, info)
		// Lint still applies through Revalidate.
		if err := set.Revalidate(fakeValidate); err != nil || len(set.Detections) != 2 {
			t.Errorf("Revalidate: %v, %d detections", err, len(set.Detections))
		}
	})
	t.Run("an unsigned index is ignored, not trusted", func(t *testing.T) {
		// index.json without a signature is not a signed index. With
		// allowUnsigned the files are loaded as they are and the set is
		// still marked unsigned.
		withIndex := t.TempDir()
		mustWrite(t, filepath.Join(withIndex, detectionsDirName, "PROVASET-TEST-0001.json"), good)
		mustWrite(t, filepath.Join(withIndex, IndexFile), []byte(`{"content_version": 99}`))
		set, err := LoadDir(withIndex, true)
		if err != nil {
			t.Fatal(err)
		}
		if set.Verified || set.Index != nil || len(set.Detections) != 1 {
			t.Errorf("set: verified %v, index %v, %d detections", set.Verified, set.Index, len(set.Detections))
		}
	})
	t.Run("no detections directory", func(t *testing.T) {
		if _, err := LoadDir(t.TempDir(), true); err == nil {
			t.Error("an unsigned directory with no detections directory loaded as an empty set")
		}
	})
}

func TestLoadDirTrusted(t *testing.T) {
	f, _ := signedDir(t)
	set, err := LoadDirTrusted(f.source, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Verified || set.KeyID != "test-1" || len(set.Detections) != 3 {
		t.Errorf("set: %+v", set)
	}

	t.Run("keys shipped with the content are not consulted", func(t *testing.T) {
		// The directory is re-signed with a rogue key and ships that key in
		// keys/. LoadDir accepts it as consistent. LoadDirTrusted does not,
		// because the scanner's trust directory does not hold the key.
		g, _ := signedDir(t)
		roguePub, rogue := testKey("rogue-1", "rogue")
		g.publishIndex(mustRead(t, filepath.Join(g.source, IndexFile)), rogue)
		writeJSON(t, filepath.Join(g.source, keysDirName, "rogue-1.json"), roguePub)
		if set, err := loadDir(g.source, "", false, g.now); err != nil || set.KeyID != "rogue-1" {
			t.Fatalf("LoadDir on a self-consistent directory: %v", err)
		}
		if _, err := LoadDirTrusted(g.source, g.trust); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("LoadDirTrusted: %v, want ErrUnknownKey", err)
		}
	})
	t.Run("never loads unsigned content", func(t *testing.T) {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, detectionsDirName, "PROVASET-TEST-0001.json"), detectionBytes(t, "PROVASET-TEST-0001", nil))
		if _, err := LoadDirTrusted(dir, f.trust); !errors.Is(err, ErrMissingSignature) {
			t.Errorf("error %v, want ErrMissingSignature", err)
		}
	})
	t.Run("needs a trust directory", func(t *testing.T) {
		if _, err := LoadDirTrusted(f.source, ""); !errors.Is(err, ErrNoTrustedKeys) {
			t.Errorf("error %v, want ErrNoTrustedKeys", err)
		}
	})
}
