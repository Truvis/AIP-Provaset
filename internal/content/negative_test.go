package content

// Negative vectors for the trust rules of docs/SPEC.md section 7. Each test
// is one named way of offering the scanner content it must not accept, and
// each proves two things: the right error (or skip), and that the state
// directory did not change.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// rejectedPull runs a pull that must fail with want and with
// ErrVerification, must return no set, and must leave the state directory
// byte for byte as it was.
func (f *fixture) rejectedPull(want error, edit ...func(*PullOptions)) error {
	f.t.Helper()
	before := f.snapshot()
	set, err := f.pull(edit...)
	if err == nil {
		f.t.Fatalf("pull succeeded (content version %d), want %v", set.Index.ContentVersion, want)
	}
	if set != nil {
		f.t.Errorf("a rejected pull returned a set")
	}
	if !errors.Is(err, want) {
		f.t.Errorf("error %q does not match %q", err, want)
	}
	if !errors.Is(err, ErrVerification) {
		f.t.Errorf("error %q is not a verification failure", err)
	}
	if after := f.snapshot(); after != before {
		f.t.Errorf("a rejected pull changed the state directory\nbefore:\n%s\nafter:\n%s", before, after)
	}
	return err
}

// threeDetections is the usual content of a test set.
func threeDetections(t *testing.T) map[string][]byte {
	return map[string][]byte{
		"PROVASET-TEST-0001": detectionBytes(t, "PROVASET-TEST-0001", nil),
		"PROVASET-TEST-0002": detectionBytes(t, "PROVASET-TEST-0002", nil),
		"PROVASET-TEST-0003": detectionBytes(t, "PROVASET-TEST-0003", nil),
	}
}

// withGoodV1 pulls a good version 1 first, so a later rejection can be shown
// to leave it active.
func withGoodV1(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.publish(1, threeDetections(t))
	if set := f.mustPull(); len(set.Detections) != 3 || !set.Verified {
		t.Fatalf("setup pull: %d detections, verified %v", len(set.Detections), set.Verified)
	}
	return f
}

func TestNegativeTamperedIndexByte(t *testing.T) {
	cases := map[string]func([]byte) []byte{
		"version digit raised": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"content_version": 2`), []byte(`"content_version": 3`), 1)
		},
		"one bit flipped in the middle": func(b []byte) []byte {
			out := append([]byte{}, b...)
			out[len(out)/2] ^= 0x01
			return out
		},
		"trailing newline replaced by a space": func(b []byte) []byte {
			out := append([]byte{}, b...)
			out[len(out)-1] = ' '
			return out
		},
		"one byte appended": func(b []byte) []byte { return append(append([]byte{}, b...), '\n') },
		"one byte removed":  func(b []byte) []byte { return b[:len(b)-1] },
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			f := withGoodV1(t)
			good := f.publish(2, threeDetections(t))
			bad := tamper(good)
			if bytes.Equal(good, bad) {
				t.Fatal("the test did not change the index")
			}
			mustWrite(t, filepath.Join(f.source, IndexFile), bad)
			f.rejectedPull(ErrBadSignature)
			if v := f.activeVersion(); v != 1 {
				t.Errorf("active version %d, want 1", v)
			}
		})
	}
}

func TestNegativeTamperedDetection(t *testing.T) {
	cases := map[string]struct {
		tamper func([]byte) []byte
		reason string
	}{
		"same length, one byte changed": {
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte("1.2.3-1+deb12u1"), []byte("0.0.0-1+deb12u1"), 1)
			},
			reason: "sha256 mismatch",
		},
		"bytes appended": {
			tamper: func(b []byte) []byte { return append(append([]byte{}, b...), ' ') },
			reason: "size mismatch",
		},
		"truncated": {
			tamper: func(b []byte) []byte { return b[:len(b)/2] },
			reason: "size mismatch",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dets := threeDetections(t)
			f.publish(1, dets)
			target := filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0002.json")
			bad := tc.tamper(dets["PROVASET-TEST-0002"])
			if bytes.Equal(bad, dets["PROVASET-TEST-0002"]) {
				t.Fatal("the test did not change the detection")
			}
			mustWrite(t, target, bad)

			set := f.mustPull()
			if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}) {
				t.Errorf("loaded %v, want the two untouched detections", got)
			}
			if reason := skippedReason(set, "PROVASET-TEST-0002"); !strings.Contains(reason, tc.reason) {
				t.Errorf("skip reason %q, want it to contain %q", reason, tc.reason)
			}
			if _, ok := set.Raw["PROVASET-TEST-0002"]; ok {
				t.Error("the tampered bytes were kept in the set")
			}
			// The tampered file must not reach the state directory either.
			active, err := loadActive(f.state, f.now)
			if err != nil {
				t.Fatal(err)
			}
			if len(active.Detections) != 2 || skippedReason(active, "PROVASET-TEST-0002") == "" {
				t.Errorf("stored set: %v loaded, skipped %+v", detectionIDs(active), active.Skipped)
			}
			matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "*", detectionsDirName, "PROVASET-TEST-0002.json"))
			if len(matches) != 0 {
				t.Errorf("the tampered detection was written to the state directory: %v", matches)
			}
		})
	}
}

func TestNegativeSignatureByUntrustedKey(t *testing.T) {
	t.Run("key id that is not in the trust directory", func(t *testing.T) {
		f := withGoodV1(t)
		_, rogue := testKey("rogue-1", "rogue")
		idx := f.buildIndex(2, threeDetections(t))
		f.publishIndex(encodeJSON(t, idx), rogue)
		err := f.rejectedPull(ErrUnknownKey)
		if errors.Is(err, ErrBadSignature) {
			t.Errorf("an unknown key must not be reported as a bad signature: %v", err)
		}
	})
	t.Run("another key that claims a trusted key id", func(t *testing.T) {
		f := withGoodV1(t)
		_, rogue := testKey("test-1", "rogue using the trusted id")
		idx := f.buildIndex(2, threeDetections(t))
		f.publishIndex(encodeJSON(t, idx), rogue)
		f.rejectedPull(ErrBadSignature)
	})
	t.Run("signature copied from another index", func(t *testing.T) {
		f := withGoodV1(t)
		// The source still holds the genuine signature of version 1.
		oldSig := mustRead(t, filepath.Join(f.source, SignatureFile))
		f.publish(2, threeDetections(t))
		mustWrite(t, filepath.Join(f.source, SignatureFile), oldSig)
		f.rejectedPull(ErrBadSignature)
	})
	t.Run("empty trust directory", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		if err := os.Remove(filepath.Join(f.trust, "test-1.json")); err != nil {
			t.Fatal(err)
		}
		f.rejectedPull(ErrNoTrustedKeys)
	})
}

func TestNegativeMissingSignatureFile(t *testing.T) {
	t.Run("file absent", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		if err := os.Remove(filepath.Join(f.source, SignatureFile)); err != nil {
			t.Fatal(err)
		}
		f.rejectedPull(ErrMissingSignature)
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
	})
	t.Run("file empty", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		mustWrite(t, filepath.Join(f.source, SignatureFile), nil)
		f.rejectedPull(ErrMissingSignature)
	})
	t.Run("file holds white space only", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		mustWrite(t, filepath.Join(f.source, SignatureFile), []byte(" \n\t\n"))
		f.rejectedPull(ErrMissingSignature)
	})
	t.Run("first pull, nothing to fall back to", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		if err := os.Remove(filepath.Join(f.source, SignatureFile)); err != nil {
			t.Fatal(err)
		}
		f.rejectedPull(ErrMissingSignature)
		if _, err := loadActive(f.state, f.now); !errors.Is(err, ErrNoContent) {
			t.Errorf("load after a rejected first pull: %v, want ErrNoContent", err)
		}
	})
}

func TestNegativeMalformedSignatureJSON(t *testing.T) {
	f := withGoodV1(t)
	f.publish(2, threeDetections(t))
	good := mustRead(t, filepath.Join(f.source, SignatureFile))
	var sig model.Signature
	if err := json.Unmarshal(good, &sig); err != nil {
		t.Fatal(err)
	}
	obj := func(edit func(m map[string]any)) []byte {
		m := map[string]any{"key_id": sig.KeyID, "algorithm": sig.Algorithm, "signature": sig.Signature}
		edit(m)
		return encodeJSON(t, m)
	}
	cases := map[string][]byte{
		"not JSON":                []byte(`{"key_id": "test-1", "algorithm": `),
		"plain text":              []byte("signed, honest\n"),
		"a JSON array":            []byte(`["test-1", "ed25519", "` + sig.Signature + `"]`),
		"a JSON string":           []byte(`"` + sig.Signature + `"`),
		"null":                    []byte(`null`),
		"two JSON values":         append(append([]byte{}, good...), good...),
		"unknown field":           obj(func(m map[string]any) { m["comment"] = "x" }),
		"missing key_id":          obj(func(m map[string]any) { delete(m, "key_id") }),
		"missing signature":       obj(func(m map[string]any) { delete(m, "signature") }),
		"algorithm rsa":           obj(func(m map[string]any) { m["algorithm"] = "rsa" }),
		"algorithm in upper case": obj(func(m map[string]any) { m["algorithm"] = "ED25519" }),
		"signature not base64":    obj(func(m map[string]any) { m["signature"] = strings.Repeat("!", 88) }),
		"signature too short":     obj(func(m map[string]any) { m["signature"] = sig.Signature[:44] }),
		"signature url-safe": obj(func(m map[string]any) {
			m["signature"] = strings.NewReplacer("+", "-", "/", "_").Replace(sig.Signature[:86]) + "-_"
		}),
		"signature is a number":    obj(func(m map[string]any) { m["signature"] = 42 }),
		"key_id with a path":       obj(func(m map[string]any) { m["key_id"] = "../test-1" }),
		"signature bytes all zero": obj(func(m map[string]any) { m["signature"] = strings.Repeat("A", 86) + "==" }),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			mustWrite(t, filepath.Join(f.source, SignatureFile), raw)
			f.rejectedPull(ErrBadSignature)
			if v := f.activeVersion(); v != 1 {
				t.Errorf("active version %d, want 1", v)
			}
		})
	}
	// The untouched signature still works, so the cases above failed for
	// the reason they name and not because of the fixture.
	mustWrite(t, filepath.Join(f.source, SignatureFile), good)
	if set := f.mustPull(); set.Index.ContentVersion != 2 {
		t.Errorf("good signature: version %d", set.Index.ContentVersion)
	}
}

func TestNegativeRollbackToLowerContentVersion(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(5, dets)
	f.mustPull()

	// Version 4 is correctly signed by the trusted key. It is refused only
	// because the scanner has already accepted version 5.
	f.publish(4, dets)
	err := f.rejectedPull(ErrRollback)
	if !strings.Contains(err.Error(), "offered 4") || !strings.Contains(err.Error(), "last accepted 5") {
		t.Errorf("error does not name both versions: %v", err)
	}
	if v := f.activeVersion(); v != 5 {
		t.Errorf("active version %d, want 5", v)
	}

	// The same version again is not a rollback, and a higher one moves on.
	f.publish(5, dets)
	f.mustPull()
	f.publish(6, dets)
	if set := f.mustPull(); set.Index.ContentVersion != 6 {
		t.Errorf("version %d, want 6", set.Index.ContentVersion)
	}
	f.publish(5, dets)
	f.rejectedPull(ErrRollback)

	st, err := status(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastAcceptedVersion != 6 || st.Active.ContentVersion != 6 || st.LastKnownGood == nil || st.LastKnownGood.ContentVersion != 5 {
		t.Errorf("state: floor %d, active %+v, last known good %+v", st.LastAcceptedVersion, st.Active, st.LastKnownGood)
	}
}

// Two correctly signed indexes with one version have no order. The second one
// may be the older one, and may lack a revocation the first one carries.
func TestNegativeOtherIndexWithTheSameVersion(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	var ids []string
	for id := range dets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	f.publish(1, dets)
	f.mustPull()
	revoking := func(idx *model.Index) { idx.Revoked = ids[:1] }
	f.publish(2, dets, revoking)
	if set := f.mustPull(); len(set.Detections) != len(ids)-1 {
		t.Fatalf("%d detections, want one revoked", len(set.Detections))
	}

	f.publish(2, dets) // signed by the trusted key, same version, no revocation
	if err := f.rejectedPull(ErrRollback); !strings.Contains(err.Error(), "both have version 2") {
		t.Errorf("error %v", err)
	}
	if st, err := status(f.state, f.now); err != nil || st.Active.Detections != len(ids)-1 {
		t.Errorf("the revocation was undone: %+v, %v", st, err)
	}
	// The accepted index itself is still fine.
	f.publish(2, dets, revoking)
	f.mustPull()

	// A state file from before the digest was recorded takes it from the
	// active set.
	path := filepath.Join(f.state, stateFileName)
	var doc map[string]any
	if err := json.Unmarshal(mustRead(t, path), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["last_accepted_index"] == nil {
		t.Fatal("the state file does not record the accepted index")
	}
	delete(doc, "last_accepted_index")
	writeJSON(t, path, doc)
	f.publish(2, dets)
	f.rejectedPull(ErrRollback)
	f.publish(3, dets)
	f.mustPull()
}

// expire makes an index that was generated 20 days and expired 6 days before
// the fixture clock.
func expire(f *fixture) func(*model.Index) {
	return func(idx *model.Index) {
		idx.GeneratedAt = f.now.Add(-20 * 24 * time.Hour)
		idx.ExpiresAt = f.now.Add(-6 * 24 * time.Hour)
	}
}

func TestNegativeExpiredIndexStalePath(t *testing.T) {
	t.Run("an expired index is used and marked stale", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t), expire(f))
		set := f.mustPull()
		if !set.Stale {
			t.Error("Set.Stale is false for an index past expires_at")
		}
		if len(set.Detections) != 3 || !set.Verified {
			t.Errorf("stale content must stay usable: %d detections, verified %v", len(set.Detections), set.Verified)
		}
		if info := set.Info(f.now); !info.Stale || info.AgeSeconds == nil || *info.AgeSeconds != 20*24*3600 {
			t.Errorf("report block: stale %v, age %v", info.Stale, info.AgeSeconds)
		}
		active, err := loadActive(f.state, f.now)
		if err != nil || !active.Stale {
			t.Errorf("LoadActive: stale %v, err %v", active != nil && active.Stale, err)
		}
		st, err := status(f.state, f.now)
		if err != nil || !st.Active.Stale {
			t.Errorf("Status: %+v, err %v", st, err)
		}
	})
	t.Run("active content that passes its expiry stays in use, stale", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		if set := f.mustPull(); set.Stale {
			t.Fatal("fresh content is marked stale")
		}
		later := f.now.Add(15 * 24 * time.Hour)
		active, err := loadActive(f.state, later)
		if err != nil {
			t.Fatal(err)
		}
		if !active.Stale || len(active.Detections) != 3 {
			t.Errorf("after expiry: stale %v, %d detections", active.Stale, len(active.Detections))
		}
		// The source has nothing newer. A pull after the expiry returns the
		// same version, stale, and does not fail.
		f.now = later
		set := f.mustPull()
		if !set.Stale || set.Index.ContentVersion != 1 {
			t.Errorf("pull after expiry: stale %v, version %d", set.Stale, set.Index.ContentVersion)
		}
	})
	t.Run("expiry is exclusive at the exact instant", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t), func(idx *model.Index) { idx.ExpiresAt = f.now })
		if set := f.mustPull(); set.Stale {
			t.Error("content is stale at the exact expires_at instant; it must be stale only after it")
		}
		f.now = f.now.Add(time.Second)
		if set := f.mustPull(); !set.Stale {
			t.Error("content is not stale one second after expires_at")
		}
	})
}

func TestNegativeExpiredIndexFatalPath(t *testing.T) {
	const day = 24 * time.Hour
	t.Run("expired and older than the maximum age", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t), expire(f))
		f.rejectedPull(ErrExpired, func(o *PullOptions) { o.MaxContentAge = 7 * day })
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
	})
	t.Run("expired but within the maximum age is used, stale", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t), expire(f))
		set := f.mustPull(func(o *PullOptions) { o.MaxContentAge = 30 * day })
		if !set.Stale {
			t.Error("Set.Stale is false")
		}
	})
	t.Run("the maximum age applies to stale content only", func(t *testing.T) {
		// Generated three days ago and valid for eleven more: not stale, so
		// a two day limit does not refuse it. The limit is the age at which
		// staleness becomes fatal, as the SPEC words it.
		f := newFixture(t)
		f.publish(1, threeDetections(t), func(idx *model.Index) {
			idx.GeneratedAt = f.now.Add(-3 * day)
			idx.ExpiresAt = f.now.Add(11 * day)
		})
		if set := f.mustPull(func(o *PullOptions) { o.MaxContentAge = 2 * day }); set.Stale {
			t.Error("content inside its validity is marked stale")
		}
	})
	t.Run("CheckAge applies the same rule to a loaded set", func(t *testing.T) {
		// Generated one hour before the fixture clock, expires 14 days on.
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		set := f.mustPull()
		if err := set.CheckAge(f.now, time.Minute); err != nil {
			t.Errorf("not stale, old against the limit: %v", err)
		}
		if err := set.CheckAge(f.now.Add(15*day), 30*day); err != nil {
			t.Errorf("stale, within the limit: %v", err)
		}
		err := set.CheckAge(f.now.Add(15*day), 7*day)
		if !errors.Is(err, ErrExpired) || !errors.Is(err, ErrVerification) {
			t.Errorf("stale and over the limit: %v, want ErrExpired", err)
		}
		if err := set.CheckAge(f.now.Add(300*day), 0); err != nil {
			t.Errorf("no limit: %v", err)
		}
		if err := (&Set{}).CheckAge(f.now, day); err != nil {
			t.Errorf("a set without an index has no expiry: %v", err)
		}
	})
}

func TestNegativeOversizedIndex(t *testing.T) {
	// pad returns a valid index padded with trailing spaces to size bytes.
	// White space after a JSON value is legal, so only the size is wrong.
	pad := func(f *fixture, size int) []byte {
		raw := encodeJSON(t, f.buildIndex(2, threeDetections(t)))
		return append(raw, bytes.Repeat([]byte{' '}, size-len(raw))...)
	}
	// SignIndex refuses an oversized index, so sign it directly: the test
	// must show that a correctly signed oversized index is still refused.
	signRaw := func(f *fixture, raw []byte) {
		priv, err := f.priv.Key()
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(f.source, IndexFile), raw)
		writeJSON(t, filepath.Join(f.source, SignatureFile), model.NewSignature(f.priv.KeyID, ed25519.Sign(priv, raw)))
	}
	t.Run("one byte over the cap", func(t *testing.T) {
		f := withGoodV1(t)
		signRaw(f, pad(f, model.MaxIndexBytes+1))
		f.rejectedPull(ErrTooLarge)
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
	})
	t.Run("exactly at the cap is accepted", func(t *testing.T) {
		f := withGoodV1(t)
		signRaw(f, pad(f, model.MaxIndexBytes))
		if set := f.mustPull(); set.Index.ContentVersion != 2 {
			t.Errorf("version %d, want 2", set.Index.ContentVersion)
		}
	})
	t.Run("oversized signature file", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		sig := mustRead(t, filepath.Join(f.source, SignatureFile))
		mustWrite(t, filepath.Join(f.source, SignatureFile), append(sig, bytes.Repeat([]byte{' '}, model.MaxSignatureBytes)...))
		f.rejectedPull(ErrTooLarge)
	})
	t.Run("SignIndex refuses an oversized index", func(t *testing.T) {
		f := newFixture(t)
		if _, err := SignIndex(pad(f, model.MaxIndexBytes+1), f.priv); !errors.Is(err, ErrTooLarge) {
			t.Errorf("SignIndex: %v, want ErrTooLarge", err)
		}
	})
	t.Run("VerifyIndex refuses an oversized index", func(t *testing.T) {
		f := newFixture(t)
		raw := pad(f, model.MaxIndexBytes+1)
		priv, _ := f.priv.Key()
		sig := encodeJSON(t, model.NewSignature(f.priv.KeyID, ed25519.Sign(priv, raw)))
		if _, err := VerifyIndex(raw, sig, []model.PublicKey{f.pub}); !errors.Is(err, ErrTooLarge) {
			t.Errorf("VerifyIndex: %v, want ErrTooLarge", err)
		}
	})
}

func TestNegativeOversizedDetection(t *testing.T) {
	t.Run("file larger than the cap", func(t *testing.T) {
		f := newFixture(t)
		dets := threeDetections(t)
		f.publish(1, dets, func(idx *model.Index) {
			// The index cannot declare more than the cap, so it declares
			// the cap and the file at the source is one byte larger.
			idx.Entries[1].Size = model.MaxDetectionBytes
		})
		big := append([]byte{}, dets["PROVASET-TEST-0002"]...)
		big = append(big, bytes.Repeat([]byte{' '}, model.MaxDetectionBytes+1-len(big))...)
		mustWrite(t, filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0002.json"), big)

		set := f.mustPull()
		if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}) {
			t.Errorf("loaded %v", got)
		}
		if reason := skippedReason(set, "PROVASET-TEST-0002"); !strings.Contains(reason, "exceeds the size cap") {
			t.Errorf("skip reason %q", reason)
		}
	})
	t.Run("index declares a size over the cap", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t), func(idx *model.Index) { idx.Entries[1].Size = model.MaxDetectionBytes + 1 })
		f.rejectedPull(ErrInvalidIndex)
	})
}

func TestNegativeWrongSHA256(t *testing.T) {
	f := newFixture(t)
	dets := threeDetections(t)
	f.publish(1, dets, func(idx *model.Index) {
		// The index names the digest of other bytes. Files are untouched.
		idx.Entries[0].SHA256 = sha256Hex([]byte("not this file"))
	})
	set := f.mustPull()
	if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0002", "PROVASET-TEST-0003"}) {
		t.Errorf("loaded %v", got)
	}
	if reason := skippedReason(set, "PROVASET-TEST-0001"); !strings.Contains(reason, "sha256 mismatch") {
		t.Errorf("skip reason %q", reason)
	}
	if set.Skipped[0].Path != "detections/PROVASET-TEST-0001.json" {
		t.Errorf("skip path %q", set.Skipped[0].Path)
	}

	// An upper-case digest is not a different spelling of the right one: the
	// schema wants lower-case hex, so the index is invalid.
	f2 := withGoodV1(t)
	f2.publish(2, dets, func(idx *model.Index) { idx.Entries[0].SHA256 = strings.ToUpper(idx.Entries[0].SHA256) })
	f2.rejectedPull(ErrInvalidIndex)
}

func TestNegativeEntryPathEscapesContentBase(t *testing.T) {
	paths := map[string]string{
		"dot-dot inside detections":  "detections/../../outside.json",
		"dot-dot first":              "../outside.json",
		"dot-dot only":               "..",
		"absolute":                   "/etc/passwd",
		"absolute to the outside":    "", // filled in below with a real absolute path
		"backslash traversal":        `detections\..\..\outside.json`,
		"drive letter":               "C:/outside.json",
		"sub-directory with dot-dot": "detections/sub/../PROVASET-TEST-0001.json",
		"percent-encoded dot-dot":    "detections/%2e%2e/outside.json",
		"dot segment":                "detections/./PROVASET-TEST-0001.json",
		"double slash":               "detections//PROVASET-TEST-0001.json",
		"file of another id":         "detections/PROVASET-TEST-0002.json",
		"not under detections":       "PROVASET-TEST-0001.json",
		"empty":                      "",
	}
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			f := withGoodV1(t)
			dets := threeDetections(t)
			// A real, valid detection sits outside the content base. If
			// any path below reached it, it would load.
			outside := filepath.Join(filepath.Dir(f.source), "outside.json")
			mustWrite(t, outside, dets["PROVASET-TEST-0001"])
			if name == "absolute to the outside" {
				path = filepath.ToSlash(outside)
			}
			f.publish(2, dets, func(idx *model.Index) { idx.Entries[0].Path = path })
			f.rejectedPull(ErrInvalidIndex)
			if v := f.activeVersion(); v != 1 {
				t.Errorf("active version %d, want 1", v)
			}
		})
	}

	t.Run("checkIndex refuses the same paths without the schema", func(t *testing.T) {
		// The schema already rejects these. checkIndex must reject them on
		// its own, so a loosened schema cannot open a traversal.
		for name, path := range paths {
			f := newFixture(t)
			idx := f.buildIndex(2, threeDetections(t))
			idx.Entries[0].Path = path
			if name == "absolute to the outside" {
				idx.Entries[0].Path = "/tmp/outside.json"
			}
			if err := checkIndex(idx); !errors.Is(err, ErrInvalidIndex) {
				t.Errorf("%s: checkIndex(%q) = %v, want ErrInvalidIndex", name, idx.Entries[0].Path, err)
			}
		}
	})

	t.Run("checkIndex repeats the other schema rules that guard a load", func(t *testing.T) {
		for name, edit := range map[string]func(*model.Index){
			"tier draft":               func(idx *model.Index) { idx.Entries[0].Tier = model.TierDraft },
			"tier unknown":             func(idx *model.Index) { idx.Entries[0].Tier = "T9" },
			"size over the cap":        func(idx *model.Index) { idx.Entries[0].Size = model.MaxDetectionBytes + 1 },
			"size zero":                func(idx *model.Index) { idx.Entries[0].Size = 0 },
			"size negative":            func(idx *model.Index) { idx.Entries[0].Size = -1 },
			"entry listed twice":       func(idx *model.Index) { idx.Entries = append(idx.Entries, idx.Entries[0]) },
			"content_version zero":     func(idx *model.Index) { idx.ContentVersion = 0 },
			"no generated_at":          func(idx *model.Index) { idx.GeneratedAt = time.Time{} },
			"expires at generation":    func(idx *model.Index) { idx.ExpiresAt = idx.GeneratedAt },
			"min_engine not a version": func(idx *model.Index) { idx.MinEngine = "1.0" },
		} {
			f := newFixture(t)
			idx := f.buildIndex(2, threeDetections(t))
			if err := checkIndex(idx); err != nil {
				t.Fatalf("the unedited index is refused: %v", err)
			}
			edit(idx)
			if err := checkIndex(idx); !errors.Is(err, ErrInvalidIndex) {
				t.Errorf("%s: checkIndex = %v, want ErrInvalidIndex", name, err)
			}
		}
	})

	t.Run("checkIndex refuses an id that would make the path escape", func(t *testing.T) {
		// The schema limits what an id may be. If it ever allowed a slash
		// or dots, the path derived from the id would still be refused.
		for _, id := range []string{"../../outside", "a/../../b", "/etc/passwd", "x/../../../etc/cron.d/job", `a\..\b`} {
			f := newFixture(t)
			idx := f.buildIndex(2, threeDetections(t))
			idx.Entries[0].ID = id
			idx.Entries[0].Path = model.EntryPath(id)
			if err := checkIndex(idx); !errors.Is(err, ErrInvalidIndex) {
				t.Errorf("checkIndex with id %q and path %q = %v, want ErrInvalidIndex", id, idx.Entries[0].Path, err)
			}
		}
	})

	t.Run("safeRelPath", func(t *testing.T) {
		for _, ok := range []string{"index.json", "index.json.sig", "detections/CVE-2024-47176.json", "detections/PROVASET-TEST-0001.json"} {
			if !safeRelPath(ok) {
				t.Errorf("safeRelPath(%q) = false", ok)
			}
		}
		for _, bad := range []string{"", "/", "/x", "..", "../x", "a/../b", "a/..", "a//b", "a/./b", "./a", "a/", `a\b`, "c:/x", "a\x00b", "a\nb", strings.Repeat("a", 256)} {
			if safeRelPath(bad) {
				t.Errorf("safeRelPath(%q) = true", bad)
			}
		}
	})

	t.Run("a symbolic link out of the content base is not followed", func(t *testing.T) {
		f := newFixture(t)
		dets := threeDetections(t)
		f.publish(1, dets)
		// The link target holds exactly the bytes the index expects, so
		// only the confinement of the source can stop it from loading.
		outside := filepath.Join(filepath.Dir(f.source), "outside.json")
		mustWrite(t, outside, dets["PROVASET-TEST-0002"])
		link := filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0002.json")
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, link); err != nil {
			t.Skipf("cannot create a symbolic link: %v", err)
		}
		set := f.mustPull()
		if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0003"}) {
			t.Errorf("loaded %v, the linked file must be skipped", got)
		}
		if reason := skippedReason(set, "PROVASET-TEST-0002"); !strings.Contains(reason, "fetch failed") {
			t.Errorf("skip reason %q", reason)
		}
	})
}

func TestNegativeMinEngineTooNew(t *testing.T) {
	f := withGoodV1(t)
	f.publish(2, threeDetections(t), func(idx *model.Index) { idx.MinEngine = "99.0.0" })
	err := f.rejectedPull(ErrEngineTooOld)
	if !strings.Contains(err.Error(), "99.0.0") || !strings.Contains(err.Error(), model.EngineVersion) {
		t.Errorf("error does not name both versions: %v", err)
	}
	if v := f.activeVersion(); v != 1 {
		t.Errorf("active version %d, want 1", v)
	}

	// Numeric comparison, not text: 0.10.0 is newer than 0.9.0.
	f.publish(2, threeDetections(t), func(idx *model.Index) { idx.MinEngine = "0.10.0" })
	f.rejectedPull(ErrEngineTooOld, func(o *PullOptions) { o.EngineVersion = "0.9.0" })

	// An engine that is new enough accepts the same index.
	if set := f.mustPull(func(o *PullOptions) { o.EngineVersion = "0.10.0" }); set.Index.ContentVersion != 2 {
		t.Errorf("version %d, want 2", set.Index.ContentVersion)
	}

	// A stored set that needs a newer engine than this binary is not
	// loaded: LoadActive compares with model.EngineVersion and falls back
	// to the last known good set.
	active, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if active.Index.ContentVersion != 1 || !active.LastKnownGood {
		t.Errorf("LoadActive: version %d, last known good %v; want the fallback to version 1",
			active.Index.ContentVersion, active.LastKnownGood)
	}
}

func TestNegativeInvalidIndex(t *testing.T) {
	// Every index here carries a valid signature by the trusted key. They
	// are refused for what they say.
	edits := map[string]func(m map[string]any){
		"unknown field":            func(m map[string]any) { m["note"] = "x" },
		"missing expires_at":       func(m map[string]any) { delete(m, "expires_at") },
		"missing revoked":          func(m map[string]any) { delete(m, "revoked") },
		"content_version zero":     func(m map[string]any) { m["content_version"] = 0 },
		"content_version negative": func(m map[string]any) { m["content_version"] = -3 },
		"content_version a string": func(m map[string]any) { m["content_version"] = "2" },
		"content_version fraction": func(m map[string]any) { m["content_version"] = 2.5 },
		"schema_version 2.0":       func(m map[string]any) { m["schema_version"] = "2.0" },
		"min_engine not a version": func(m map[string]any) { m["min_engine"] = "latest" },
		"expires before generated": func(m map[string]any) { m["expires_at"] = "2020-01-01T00:00:00Z" },
		"expiry not a timestamp":   func(m map[string]any) { m["expires_at"] = "next week" },
		"entries not an array":     func(m map[string]any) { m["entries"] = map[string]any{} },
		"entry tier draft": func(m map[string]any) {
			m["entries"].([]any)[0].(map[string]any)["tier"] = "draft"
		},
		"entry listed twice": func(m map[string]any) {
			entries := m["entries"].([]any)
			m["entries"] = append(entries, entries[0])
		},
		"entry with an extra field": func(m map[string]any) {
			m["entries"].([]any)[0].(map[string]any)["url"] = "https://example.com/x.json"
		},
	}
	for name, edit := range edits {
		t.Run(name, func(t *testing.T) {
			f := withGoodV1(t)
			var doc map[string]any
			if err := json.Unmarshal(encodeJSON(t, f.buildIndex(2, threeDetections(t))), &doc); err != nil {
				t.Fatal(err)
			}
			edit(doc)
			f.publishIndex(encodeJSON(t, doc), f.priv)
			f.rejectedPull(ErrInvalidIndex)
		})
	}
	for name, raw := range map[string]string{
		"not JSON":        `{"schema_version": "1.0", `,
		"a JSON array":    `[]`,
		"two JSON values": `{} {}`,
		"empty object":    `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := withGoodV1(t)
			f.publishIndex([]byte(raw), f.priv)
			f.rejectedPull(ErrInvalidIndex)
		})
	}
}

func TestNegativePartialFailure(t *testing.T) {
	f := newFixture(t)
	good1 := detectionBytes(t, "PROVASET-TEST-0001", nil)
	good2 := detectionBytes(t, "PROVASET-TEST-0002", setTitle("Synthetic fixture LINT-WARNING: a warning does not block"))
	dets := map[string][]byte{
		"PROVASET-TEST-0001": good1,
		"PROVASET-TEST-0002": good2,
		"PROVASET-TEST-0003": detectionBytes(t, "PROVASET-TEST-0003", setTitle("Synthetic fixture LINT-ERROR")),
		"PROVASET-TEST-0004": detectionBytes(t, "PROVASET-TEST-0004", func(doc map[string]any) {
			doc["tests"].([]any)[0].(map[string]any)["name"] = "old package FAILS"
		}),
		"PROVASET-TEST-0005": detectionBytes(t, "PROVASET-TEST-0005", func(doc map[string]any) { doc["surprise"] = true }),
		"PROVASET-TEST-0006": detectionBytes(t, "PROVASET-TEST-0006", nil), // removed from the source below
		"PROVASET-TEST-0007": detectionBytes(t, "PROVASET-TEST-0099", nil), // the file holds another id
		"PROVASET-TEST-0008": detectionBytes(t, "PROVASET-TEST-0008", nil), // the index lists tier T3
		"PROVASET-TEST-0009": detectionBytes(t, "PROVASET-TEST-0009", nil), // revoked
		"PROVASET-TEST-0010": detectionBytes(t, "PROVASET-TEST-0010", setTitle("Synthetic fixture LINT-PANIC")),
		"PROVASET-TEST-0011": []byte("this is not JSON\n"),
		"PROVASET-TEST-0012": detectionBytes(t, "PROVASET-TEST-0012", func(doc map[string]any) {
			doc["validation"].(map[string]any)["tier"] = "draft"
		}),
		"PROVASET-TEST-0013": detectionBytes(t, "PROVASET-TEST-0013", func(doc map[string]any) { doc["tests"] = []any{} }),
	}
	f.publish(1, dets, func(idx *model.Index) {
		for i := range idx.Entries {
			if idx.Entries[i].ID == "PROVASET-TEST-0008" {
				idx.Entries[i].Tier = model.TierT3
			}
		}
		idx.Revoked = []string{"PROVASET-TEST-0009", "CVE-2020-0000"}
	})
	if err := os.Remove(filepath.Join(f.source, detectionsDirName, "PROVASET-TEST-0006.json")); err != nil {
		t.Fatal(err)
	}

	set, err := f.pull()
	if err != nil {
		t.Fatalf("a failing detection aborted the pull: %v", err)
	}
	if got := detectionIDs(set); !equalStrings(got, []string{"PROVASET-TEST-0001", "PROVASET-TEST-0002"}) {
		t.Errorf("loaded %v, want the two good detections", got)
	}
	if !bytes.Equal(set.Raw["PROVASET-TEST-0001"], good1) || !bytes.Equal(set.Raw["PROVASET-TEST-0002"], good2) || len(set.Raw) != 2 {
		t.Error("Set.Raw does not hold exactly the bytes of the loaded detections")
	}
	wantReasons := map[string]string{
		"PROVASET-TEST-0003": "lint: cel_compile at /exposure/expr: synthetic lint failure",
		"PROVASET-TEST-0004": "self-test: 1 of 2 embedded tests failed",
		"PROVASET-TEST-0005": "schema:",
		"PROVASET-TEST-0006": "fetch failed: the file was not found",
		"PROVASET-TEST-0007": "id mismatch",
		"PROVASET-TEST-0008": "tier mismatch",
		"PROVASET-TEST-0009": "revoked",
		"PROVASET-TEST-0010": "lint: the validator panicked",
		"PROVASET-TEST-0011": "schema:",
		"PROVASET-TEST-0012": "tier mismatch",
		"PROVASET-TEST-0013": "schema:",
	}
	if len(set.Skipped) != len(wantReasons) {
		t.Errorf("%d skipped, want %d: %+v", len(set.Skipped), len(wantReasons), set.Skipped)
	}
	for id, want := range wantReasons {
		if got := skippedReason(set, id); !strings.Contains(got, want) {
			t.Errorf("%s: skip reason %q, want it to contain %q", id, got, want)
		}
	}
	for i := 1; i < len(set.Skipped); i++ {
		if set.Skipped[i-1].ID >= set.Skipped[i].ID {
			t.Errorf("Skipped is not sorted by id: %s before %s", set.Skipped[i-1].ID, set.Skipped[i].ID)
		}
	}

	// The partial set is active, and everything that was skipped is on
	// record: in the state, in a reload and in the report block.
	st, err := status(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Active.Detections != 2 || len(st.Active.Skipped) != len(wantReasons) {
		t.Errorf("status: %d detections, %d skipped", st.Active.Detections, len(st.Active.Skipped))
	}
	active, err := loadActive(f.state, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !equalStrings(detectionIDs(active), detectionIDs(set)) || len(active.Skipped) != len(set.Skipped) {
		t.Errorf("reload: %v loaded, %d skipped", detectionIDs(active), len(active.Skipped))
	}
	info := set.Info(f.now)
	if info.DetectionsLoaded != 2 || len(info.DetectionsSkipped) != len(wantReasons) {
		t.Errorf("report block: %d loaded, %d skipped", info.DetectionsLoaded, len(info.DetectionsSkipped))
	}
	validateContentInfo(t, info)

	// Without a self-tester only the lint decides, so 0004 loads.
	f2 := newFixture(t)
	f2.publish(1, map[string][]byte{"PROVASET-TEST-0004": dets["PROVASET-TEST-0004"]})
	if set := f2.mustPull(func(o *PullOptions) { o.SelfTest = nil }); len(set.Detections) != 1 {
		t.Errorf("without a self-tester: %d loaded, skipped %+v", len(set.Detections), set.Skipped)
	}
}

func TestNegativeActivationFailureFallsBackToLastKnownGood(t *testing.T) {
	damage := func(setDir string) {
		// Simulates a disk that did not keep what was written: one stored
		// detection changes after it was synced and before it is read back.
		path := filepath.Join(setDir, detectionsDirName, "PROVASET-TEST-0002.json")
		data, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		data[len(data)/2] ^= 0xff
		if err := os.WriteFile(path, data, 0o644); err != nil {
			panic(err)
		}
	}
	withDamage := func(o *PullOptions) { o.hooks = &pullHooks{afterStage: damage} }

	t.Run("the previous set stays active and is returned as last known good", func(t *testing.T) {
		f := withGoodV1(t)
		four := threeDetections(t)
		four["PROVASET-TEST-0004"] = detectionBytes(t, "PROVASET-TEST-0004", nil)
		f.publish(2, four)
		before := f.snapshot()

		set, err := f.pull(withDamage)
		if !errors.Is(err, ErrActivation) {
			t.Fatalf("error %v, want ErrActivation", err)
		}
		if errors.Is(err, ErrVerification) {
			t.Errorf("an activation failure is not a verification failure: %v", err)
		}
		if set == nil {
			t.Fatal("no fallback set was returned")
		}
		if !set.LastKnownGood || set.Index.ContentVersion != 1 || len(set.Detections) != 3 || !set.Verified {
			t.Errorf("fallback: last known good %v, version %d, %d detections, verified %v",
				set.LastKnownGood, set.Index.ContentVersion, len(set.Detections), set.Verified)
		}
		if after := f.snapshot(); after != before {
			t.Errorf("the failed activation changed the state directory\nbefore:\n%s\nafter:\n%s", before, after)
		}
		if v := f.activeVersion(); v != 1 {
			t.Errorf("active version %d, want 1", v)
		}
		// The half-made set directory is gone.
		dirs, _ := os.ReadDir(filepath.Join(f.state, setsDirName))
		if len(dirs) != 1 {
			t.Errorf("%d set directories after a failed activation, want 1", len(dirs))
		}
		// The rollback floor did not move, and the next pull activates.
		st, _ := status(f.state, f.now)
		if st.LastAcceptedVersion != 1 {
			t.Errorf("rollback floor %d after a failed activation, want 1", st.LastAcceptedVersion)
		}
		if set := f.mustPull(); set.Index.ContentVersion != 2 || set.LastKnownGood || len(set.Detections) != 4 {
			t.Errorf("retry: version %d, last known good %v, %d detections", set.Index.ContentVersion, set.LastKnownGood, len(set.Detections))
		}
	})

	t.Run("first pull: nothing to fall back to", func(t *testing.T) {
		f := newFixture(t)
		f.publish(1, threeDetections(t))
		set, err := f.pull(withDamage)
		if !errors.Is(err, ErrActivation) || set != nil {
			t.Fatalf("set %v, error %v; want nil and ErrActivation", set, err)
		}
		if _, err := loadActive(f.state, f.now); !errors.Is(err, ErrNoContent) {
			t.Errorf("load after a failed first activation: %v, want ErrNoContent", err)
		}
	})

	t.Run("state directory that cannot be written", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions; the injected-damage cases above cover the same code path")
		}
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		sets := filepath.Join(f.state, setsDirName)
		if err := os.Chmod(sets, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(sets, 0o755)
		set, err := f.pull()
		if !errors.Is(err, ErrActivation) || set == nil || !set.LastKnownGood || set.Index.ContentVersion != 1 {
			t.Fatalf("set %+v, error %v", set, err)
		}
	})

	t.Run("a damaged active set makes LoadActive fall back", func(t *testing.T) {
		f := withGoodV1(t)
		f.publish(2, threeDetections(t))
		f.mustPull()
		matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "v2-*"))
		if len(matches) != 1 {
			t.Fatalf("set directories for version 2: %v", matches)
		}
		damage(matches[0])

		active, err := loadActive(f.state, f.now)
		if err != nil {
			t.Fatalf("LoadActive: %v", err)
		}
		if active.Index.ContentVersion != 1 || !active.LastKnownGood || len(active.Detections) != 3 {
			t.Errorf("fallback: version %d, last known good %v, %d detections",
				active.Index.ContentVersion, active.LastKnownGood, len(active.Detections))
		}

		// The next pull notices that the stored copy is damaged, fetches
		// the file again and stores the set afresh.
		if set := f.mustPull(); set.Index.ContentVersion != 2 || set.LastKnownGood {
			t.Errorf("repair pull: version %d, last known good %v", set.Index.ContentVersion, set.LastKnownGood)
		}
		active, err = loadActive(f.state, f.now)
		if err != nil || active.Index.ContentVersion != 2 || active.LastKnownGood {
			t.Errorf("after the repair: %+v, %v", active, err)
		}
		// The repair kept version 1 as last known good.
		st, _ := status(f.state, f.now)
		if st.LastKnownGood == nil || st.LastKnownGood.ContentVersion != 1 {
			t.Errorf("last known good after the repair: %+v", st.LastKnownGood)
		}
	})

	t.Run("damaged active set and no last known good", func(t *testing.T) {
		f := withGoodV1(t)
		matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "v1-*"))
		damage(matches[0])
		_, err := loadActive(f.state, f.now)
		if !errors.Is(err, ErrVerification) || errors.Is(err, ErrNoContent) {
			t.Errorf("LoadActive on a damaged set: %v, want a verification failure", err)
		}
	})

	t.Run("a stored index that was edited is refused before it is parsed", func(t *testing.T) {
		f := withGoodV1(t)
		matches, _ := filepath.Glob(filepath.Join(f.state, setsDirName, "v1-*", IndexFile))
		raw := mustRead(t, matches[0])
		mustWrite(t, matches[0], bytes.Replace(raw, []byte(`"revoked": []`), []byte(`"revoked": [ ]`), 1))
		if _, err := loadActive(f.state, f.now); !errors.Is(err, ErrVerification) {
			t.Errorf("LoadActive with an edited stored index: %v", err)
		}
		// A pull of the same index sees the damage and stores the set
		// again, although every detection file is intact.
		if set := f.mustPull(); set.Index.ContentVersion != 1 {
			t.Fatalf("repair pull: version %d", set.Index.ContentVersion)
		}
		if active, err := loadActive(f.state, f.now); err != nil || active.LastKnownGood || len(active.Detections) != 3 {
			t.Errorf("after the repair: %+v, %v", active, err)
		}
	})
}

func TestNegativeDamagedStateFile(t *testing.T) {
	// A state file that cannot be read must never be treated as "no state":
	// that would reset the rollback floor.
	cases := map[string]string{
		"not JSON":                `{"format": 1, `,
		"unknown format":          `{"format": 99, "last_accepted_version": 5}`,
		"unknown field":           `{"format": 1, "last_accepted_version": 5, "extra": 1}`,
		"set directory traversal": `{"format": 1, "last_accepted_version": 5, "active": {"dir": "../../etc", "index_sha256": "` + strings.Repeat("a", 64) + `", "content_version": 5, "generated_at": "2026-12-24T00:00:00Z", "expires_at": "2027-01-07T00:00:00Z", "activated_at": "2026-12-24T00:00:00Z", "source": "x", "key_id": "k", "detections": 0, "skipped": []}}`,
		"version above the floor": `{"format": 1, "last_accepted_version": 1, "active": {"dir": "v5-1", "index_sha256": "` + strings.Repeat("a", 64) + `", "content_version": 5, "generated_at": "2026-12-24T00:00:00Z", "expires_at": "2027-01-07T00:00:00Z", "activated_at": "2026-12-24T00:00:00Z", "source": "x", "key_id": "k", "detections": 0, "skipped": []}}`,
		"empty file":              ``,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			dets := threeDetections(t)
			f.publish(5, dets)
			f.mustPull()
			mustWrite(t, filepath.Join(f.state, stateFileName), []byte(raw))

			f.publish(4, dets)
			before := f.snapshot()
			set, err := f.pull()
			if err == nil {
				t.Fatalf("a pull with a damaged state file succeeded: version %d", set.Index.ContentVersion)
			}
			if !errors.Is(err, ErrVerification) {
				t.Errorf("error %v is not a verification failure", err)
			}
			if after := f.snapshot(); after != before {
				t.Error("the pull changed a damaged state directory")
			}
			if _, err := loadActive(f.state, f.now); err == nil || errors.Is(err, ErrNoContent) {
				t.Errorf("LoadActive with a damaged state file: %v", err)
			}
			if _, err := status(f.state, f.now); err == nil || errors.Is(err, ErrNoContent) {
				t.Errorf("Status with a damaged state file: %v", err)
			}
		})
	}
}

func TestNegativeCancelledPull(t *testing.T) {
	f := withGoodV1(t)
	f.publish(2, threeDetections(t))
	before := f.snapshot()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	set, err := Pull(ctx, f.options())
	if err == nil || set != nil {
		t.Fatalf("a cancelled pull returned set %v, error %v", set, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v does not wrap context.Canceled", err)
	}
	if errors.Is(err, ErrVerification) {
		t.Errorf("a cancelled pull is not a verification failure: %v", err)
	}
	if after := f.snapshot(); after != before {
		t.Error("a cancelled pull changed the state directory")
	}
}
