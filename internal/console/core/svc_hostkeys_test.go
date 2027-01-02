package core_test

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

var engine = core.System("engine")

func (v *inventory) verify(m core.Machine, k ssh.PublicKey) error {
	return v.hostKeys.Verify(bg, engine, m.ID, k.Type(), k.Marshal())
}

func TestFirstHostKey(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	key := newHostKey(t)
	// Nothing is trusted because it was seen first.
	for range 3 {
		if err := v.verify(m, key); !errors.Is(err, core.ErrHostKeyNotApproved) {
			t.Fatalf("a key that nobody has approved: %v", err)
		}
	}
	list, err := v.hostKeys.List(bg, viewer, m.ID)
	no(t, err)
	if len(list) != 1 || list[0].State != core.HostKeyPending || list[0].Fingerprint != ssh.FingerprintSHA256(key) || v.reload(m).HostKey != core.HostKeyWaiting {
		t.Fatalf("%+v, %s", list, v.reload(m).HostKey)
	}
	k := v.fetched(m, key)
	if k.ID != list[0].ID {
		t.Error("the same key is stored twice")
	}
	seen := []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}
	approve := func(in core.FirstApproval) error {
		_, err := v.hostKeys.ApproveFirst(bg, operator, in)
		return err
	}
	// Not without a word about the comparison, and not for another key than
	// the page showed.
	err = approve(core.FirstApproval{Keys: seen})
	wantError(t, err, core.CodeInvalid, "Nobody has compared")
	if core.AsError(err).Field != "reason" {
		t.Errorf("%+v", err)
	}
	wantError(t, approve(core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: ssh.FingerprintSHA256(newHostKey(t))}}, ByHand: true}), core.CodeConflict, "not the one that you have seen")
	wantError(t, approve(core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID}}, ByHand: true}), core.CodeConflict)
	wantError(t, approve(core.FirstApproval{ByHand: true}), core.CodeInvalid)
	wantError(t, approve(core.FirstApproval{Keys: []core.SeenKey{{ID: "x", Fingerprint: "y"}}, ByHand: true}), core.CodeNotFound)
	if err := v.verify(m, key); !errors.Is(err, core.ErrHostKeyNotApproved) {
		t.Fatalf("after approvals that failed: %v", err)
	}
	no(t, approve(core.FirstApproval{Keys: seen, Reason: " made by our installer "}))
	e := v.audited(operator, core.ActionHostKeyApprove)
	if e.Object.ID != m.ID || e.Details["how"] != "not compared" || e.Details["reason"] != "made by our installer" || e.Details["fingerprint"] != k.Fingerprint {
		t.Errorf("the entry is %+v", e)
	}
	no(t, v.verify(m, key))
	wantError(t, approve(core.FirstApproval{Keys: seen, ByHand: true}), core.CodeConflict, "approved already")

	// Only the console asks, and only about a machine that is there.
	for _, p := range []core.Principal{{}, viewer, operator, v.admin} {
		wantError(t, v.hostKeys.Verify(bg, p, m.ID, key.Type(), key.Marshal()), core.CodeForbidden)
	}
	if err := v.hostKeys.Verify(bg, engine, core.NewID(), key.Type(), key.Marshal()); err == nil {
		t.Error("a machine that does not exist has a trusted key")
	}
	// Bytes that are no key, and a type that lies.
	for name, bad := range map[string][]byte{"nothing": nil, "noise": []byte("noise"), "another type": key.Marshal()} {
		if err := v.hostKeys.Verify(bg, engine, m.ID, "ssh-rsa", bad); err == nil {
			t.Errorf("%s is trusted", name)
		}
	}
	_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{m.ID}}, "")
	no(t, err)
	if err := v.verify(m, key); err == nil || errors.Is(err, core.ErrHostKeyNotApproved) {
		t.Errorf("a deleted machine: %v", err)
	}
}

func TestChangedHostKey(t *testing.T) {
	v := newInventory(t)
	m := v.add("legacy-billing-02", "10.60.0.5")
	old, next := newHostKey(t), newHostKey(t)
	v.approve(v.fetched(m, old))
	no(t, v.verify(m, old))
	// The changed key is refused every time, and told once.
	for range 3 {
		if err := v.verify(m, next); !errors.Is(err, core.ErrHostKeyChanged) {
			t.Fatalf("a changed key: %v", err)
		}
	}
	no(t, v.verify(m, old)) // the old one is still fine
	if v.reload(m).HostKey != core.HostKeyChanged {
		t.Errorf("the machine is %s", v.reload(m).HostKey)
	}
	if n := v.notices.list; len(n) != 1 || n[0].Kind != core.NoticeHostKeyChanged || !strings.Contains(strings.Join(n[0].Lines, " "), ssh.FingerprintSHA256(next)) || !strings.Contains(strings.Join(n[0].Lines, " "), ssh.FingerprintSHA256(old)) {
		t.Errorf("notices: %+v", n)
	}
	changes := 0
	for _, e := range v.audit() {
		if e.Action == core.ActionHostKeyChanged {
			changes++
			if e.By.Kind != core.KindSystem || e.Details["trusted"] != ssh.FingerprintSHA256(old) {
				t.Errorf("%+v", e)
			}
		}
	}
	if changes != 1 {
		t.Errorf("%d entries about one change", changes)
	}
	list, err := v.hostKeys.Waiting(bg, viewer, core.Page{})
	no(t, err)
	k := list.Items[0]

	// An operator cannot approve it, neither as a first key nor as a changed
	// one, and an admin needs a fresh proof.
	_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
	wantError(t, err, core.CodeConflict, "An admin decides")
	in := core.ChangedKey{Fingerprint: k.Fingerprint, History: core.HistoryKeep, Reason: "installed again"}
	for _, p := range []core.Principal{viewer, operator, reviewer} {
		_, err = v.hostKeys.ApproveChanged(bg, p, k.ID, in)
		wantError(t, err, core.CodeForbidden)
	}
	stale := v.admin
	stale.ProofAt = v.now().Add(-time.Hour)
	_, err = v.hostKeys.ApproveChanged(bg, stale, k.ID, in)
	wantError(t, err, core.CodeProofRequired)
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, k.ID, core.ChangedKey{Fingerprint: k.Fingerprint})
	if got := core.AsError(err).FieldErrors(); len(got) != 2 || got[0].Field != "history" || got[1].Field != "reason" {
		t.Errorf("problems: %+v", got)
	}
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, k.ID, core.ChangedKey{Fingerprint: ssh.FingerprintSHA256(old), History: core.HistoryKeep, Reason: "x"})
	wantError(t, err, core.CodeConflict, "not the one that you have seen")
	if err := v.verify(m, next); !errors.Is(err, core.ErrHostKeyChanged) {
		t.Fatalf("after approvals that failed: %v", err)
	}

	// Keep: the same machine goes on, with its findings.
	v.scanned(m, "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	id, err := v.hostKeys.ApproveChanged(bg, v.admin, k.ID, in)
	no(t, err)
	if e := v.audited(v.admin, core.ActionHostKeyApproveChange); id != m.ID || e.Details["before"] != ssh.FingerprintSHA256(old) || e.Details["history"] != "keep" || e.Details["reason"] != "installed again" {
		t.Errorf("%s, %+v", id, e)
	}
	no(t, v.verify(m, next))
	if err := v.verify(m, old); !errors.Is(err, core.ErrHostKeyChanged) {
		t.Errorf("the old key after the change: %v", err)
	}
	if n := ask(v.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, m.ID) }); n["CVE-1"].State != core.FindingOpen {
		t.Errorf("the finding is %+v", n["CVE-1"])
	}
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, k.ID, in)
	wantError(t, err, core.CodeConflict, "approved already")
}

func TestRebuiltMachine(t *testing.T) {
	v := newInventory(t)
	c := v.key("fleet")
	yes := core.ReachYes
	m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: "db-01", Address: "10.0.0.9", Port: 2222, User: "scan", CredentialID: c.ID,
		Tags: []string{"database", "Prod"}, Notes: "ask Data", Importance: core.ImportanceHigh, Internet: yes, Owner: "Data"})
	no(t, err)
	old, next := newHostKey(t), newHostKey(t)
	v.approve(v.fetched(m, old))
	v.scanned(m, "d", benchFinding("CVE-1", model.VerdictExposed, model.LevelHigh))
	k := v.fetched(m, next)
	_, err = v.hostKeys.Compare(bg, operator, k.ID, k.Fingerprint)
	no(t, err)
	v.wait(time.Minute)
	v.admin.ProofAt = v.now()
	id, err := v.hostKeys.ApproveChanged(bg, v.admin, k.ID, core.ChangedKey{Fingerprint: k.Fingerprint, History: core.HistoryNew})
	no(t, err)
	if id == m.ID {
		t.Fatal("the machine is still the old one")
	}
	got := ask(v.bench, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, id) })
	if got.Name != "db-01" || got.Target != m.Target || got.CredentialID != c.ID || !slices.Equal(got.Tags, []string{"database", "Prod"}) || got.Notes != "ask Data" || got.Importance != core.ImportanceHigh ||
		got.Internet != yes || got.Owner != "Data" || !got.Enabled || got.HostKey != core.HostKeyApproved || !got.LastScanAt.IsZero() || got.CreatedBy.Name != "ada" {
		t.Errorf("the new machine is %+v", got)
	}
	if was := v.reload(m); !was.Removed() {
		t.Errorf("the old machine is %+v", was)
	}
	if n := ask(v.bench, func(r core.Reader) (map[string]core.Finding, error) { return r.FindingsOfMachine(bg, id) }); len(n) != 0 {
		t.Errorf("the new machine has findings: %+v", n)
	}
	no(t, v.verify(got, next))
	if err := v.verify(got, old); !errors.Is(err, core.ErrHostKeyChanged) {
		t.Errorf("the old key at the new machine: %v", err)
	}
	keys, err := v.hostKeys.List(bg, viewer, id)
	no(t, err)
	for _, x := range keys {
		if x.Fingerprint == k.Fingerprint && (x.Compared == nil || !x.Compared.Match || x.State != core.HostKeyTrusted) || x.Fingerprint != k.Fingerprint && x.State != core.HostKeyRejected {
			t.Errorf("the key %+v", x)
		}
	}
	var actions []core.Action
	for _, e := range v.audit()[len(v.audit())-3:] {
		actions = append(actions, e.Action)
	}
	if !slices.Equal(actions, []core.Action{core.ActionMachineDelete, core.ActionMachineCreate, core.ActionHostKeyApproveChange}) {
		t.Errorf("the log has %v", actions)
	}
}

func TestRejectedHostKey(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	key := newHostKey(t)
	k := v.fetched(m, key)
	no(t, v.hostKeys.Reject(bg, operator, k.ID))
	v.audited(operator, core.ActionHostKeyReject)
	wantError(t, v.hostKeys.Reject(bg, operator, k.ID), core.CodeConflict)
	if err := v.verify(m, key); !errors.Is(err, core.ErrHostKeyNotApproved) {
		t.Errorf("a refused key: %v", err)
	}
	if v.reload(m).HostKey != core.HostKeyRefused {
		t.Errorf("the machine is %s", v.reload(m).HostKey)
	}
	_, err := v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
	wantError(t, err, core.CodeConflict, "refused")
	// The way back is an admin with a reason.
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, k.ID, core.ChangedKey{Fingerprint: k.Fingerprint, History: core.HistoryKeep, Reason: "refused by mistake"})
	no(t, err)
	no(t, v.verify(m, key))
	// A trusted key is not refused with one click.
	wantError(t, v.hostKeys.Reject(bg, operator, k.ID), core.CodeConflict)
	// A first key that waits is no changed key.
	n := v.fetched(v.add("web-02", "10.0.0.2"), newHostKey(t))
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, n.ID, core.ChangedKey{Fingerprint: n.Fingerprint, History: core.HistoryKeep, Reason: "x"})
	wantError(t, err, core.CodeConflict, "as its first")
}

// TestApproveManyOrNone: one bad key in a selection stops all of them.
func TestApproveManyOrNone(t *testing.T) {
	v := newInventory(t)
	var in core.FirstApproval
	var machines []core.Machine
	for i := range 5 {
		m := v.add(fmt.Sprintf("web-0%d", i), fmt.Sprintf("10.0.1.%d", i+1))
		k := v.fetched(m, newHostKey(t))
		machines = append(machines, m)
		in.Keys = append(in.Keys, core.SeenKey{ID: k.ID, Fingerprint: k.Fingerprint})
	}
	in.ByHand = true
	bad := in
	bad.Keys = slices.Clone(in.Keys)
	bad.Keys[4].Fingerprint = in.Keys[0].Fingerprint
	_, err := v.hostKeys.ApproveFirst(bg, operator, bad)
	wantError(t, err, core.CodeConflict, "web-04")
	for _, m := range machines {
		if v.reload(m).HostKey != core.HostKeyWaiting {
			t.Errorf("%s is %s", m.Name, v.reload(m).HostKey)
		}
	}
	_, err = v.hostKeys.ApproveFirst(bg, viewer, in)
	wantError(t, err, core.CodeForbidden)
	n, err := v.hostKeys.ApproveFirst(bg, operator, in)
	no(t, err)
	if n != 5 {
		t.Errorf("%d were approved", n)
	}
	for _, m := range machines {
		if v.reload(m).HostKey != core.HostKeyApproved {
			t.Errorf("%s is %s", m.Name, v.reload(m).HostKey)
		}
	}
	// Two keys that wait for one machine: the other one is refused.
	m := v.add("two", "10.0.2.1")
	a, b := v.fetched(m, newHostKey(t)), v.fetched(m, newHostKey(t))
	_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: a.ID, Fingerprint: a.Fingerprint}, {ID: b.ID, Fingerprint: b.Fingerprint}}, ByHand: true})
	wantError(t, err, core.CodeConflict)
	v.approve(b)
	if v.reload(m).HostKey != core.HostKeyApproved {
		t.Errorf("the machine is %s", v.reload(m).HostKey)
	}
}

// TestEndlessHostKeys: a machine that shows a new key every time.
func TestEndlessHostKeys(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	for range 30 {
		if err := v.verify(m, newHostKey(t)); !errors.Is(err, core.ErrHostKeyNotApproved) {
			t.Fatal(err)
		}
	}
	list, err := v.hostKeys.List(bg, viewer, m.ID)
	no(t, err)
	if len(list) != 10 {
		t.Errorf("%d keys are stored", len(list))
	}
	v.engine.show(m, newHostKey(t))
	_, err = v.hostKeys.Fetch(bg, operator, m.ID)
	wantError(t, err, core.CodeConflict, "10 different host keys")
}

func TestFetchHostKey(t *testing.T) {
	v := newInventory(t)
	web, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.0.0.1"})
	no(t, err)
	_, err = v.hostKeys.Fetch(bg, operator, web.ID)
	wantError(t, err, core.CodeConflict, "not reached over SSH")
	m := v.add("web-01", "10.0.0.1")
	_, err = v.hostKeys.Fetch(bg, viewer, m.ID)
	wantError(t, err, core.CodeForbidden)
	_, err = v.hostKeys.Fetch(bg, operator, m.ID)
	wantError(t, err, core.CodeUnavailable, "Nothing answers")
	if v.reload(m).HostKey != core.HostKeyNone {
		t.Errorf("%s", v.reload(m).HostKey)
	}
	v.fetched(m, newHostKey(t))
	v.audited(operator, core.ActionHostKeyFetch)
}

func TestCompareOne(t *testing.T) {
	v := newInventory(t)
	m := v.add("db-replica-03", "10.30.0.13")
	v.add("db-replica-04", "10.30.0.14")
	key := newHostKey(t)
	k := v.fetched(m, key)
	same, other := ssh.FingerprintSHA256(key), ssh.FingerprintSHA256(newHostKey(t))
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	for name, tc := range map[string]struct {
		text  string
		match bool
		says  string // the error
	}{
		"the fingerprint":              {same, true, ""},
		"without its start":            {strings.TrimPrefix(same, "SHA256:"), true, ""},
		"with padding":                 {same + "=", true, ""},
		"the line of ssh-keygen":       {"256 " + same + " root@db-replica-03 (ED25519)", true, ""},
		"the line of a clone":          {"256 " + same + " root@golden-image (ED25519)", true, ""},
		"without a comment":            {"256 " + same + " no comment (ED25519)", true, ""},
		"with a picture":               {"256 " + same + " root@x (ED25519)\n+--[ED25519 256]--+\n|  o.. |\n+----[SHA256]-----+", true, ""},
		"the .pub file":                {pub + " root@db-replica-03", true, ""},
		"ssh-keyscan":                  {"# 10.30.0.13:22 SSH-2.0-OpenSSH_9.2p1\n10.30.0.13 " + pub, true, ""},
		"all three keys":               {"3072 " + other + " root@x (RSA)\n256 " + other + " root@x (ECDSA)\n256 " + same + " root@x (ED25519)", true, ""},
		"all three in one field":       {"256 " + other + " root@db-replica-03 (ECDSA) 256 " + same + " root@db-replica-03 (ED25519) 3072 " + other + " root@db-replica-03 (RSA)", true, ""},
		"three without a comment":      {"256 " + other + " no comment (ECDSA) 256 " + same + " no comment (ED25519) 3072 " + other + " no comment (RSA)", true, ""},
		"only two others in one field": {"256 " + other + " root@db-replica-03 (ECDSA) 3072 " + other + " root@db-replica-03 (RSA)", false, "ssh_host_ed25519_key.pub"},
		"two and another one":          {"256 " + other + " root@db-replica-03 (ECDSA) 256 " + other + " root@db-replica-03 (ED25519)", false, ""},
		"ssh-keyscan in one field":     {"10.30.0.13 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newHostKey(t)))) + " 10.30.0.13 " + pub, true, ""},
		"another key":                  {"256 " + other + " root@db-replica-03 (ED25519)", false, ""},
		"another fingerprint":          {other, false, ""},
		"the same of another machine":  {"256 " + same + " root@db-replica-04 (ED25519)", false, "names another machine"},
		"another one of another":       {"256 " + other + " root@db-replica-04 (ED25519)", false, "names another machine"},
		"a key of another kind":        {"3072 " + other + " root@db-replica-03 (RSA)", false, "ssh_host_ed25519_key.pub"},
		"MD5":                          {"256 MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48 root@x (ED25519)", false, "-E sha256"},
		"nothing":                      {"", false, "no fingerprint"},
		"a sentence":                   {"it is the right one", false, "no fingerprint"},
		"a fingerprint that is cut":    {same[:30], false, "no fingerprint"},
		"a revoked key of known_hosts": {"@revoked 10.30.0.13 " + pub, false, "no fingerprint"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := v.hostKeys.Compare(bg, operator, k.ID, tc.text)
			if tc.says != "" {
				wantError(t, err, core.CodeInvalid, tc.says)
				return
			}
			no(t, err)
			if len(got) != 1 || got[0].Compared == nil || got[0].Compared.Match != tc.match || got[0].Compared.By.Name != "otto" || (got[0].Compared.Fingerprint == same) != tc.match {
				t.Fatalf("got %+v", got)
			}
			stored := ask(v.bench, func(r core.Reader) (core.HostKey, error) { return r.HostKey(bg, k.ID) })
			if stored.Compared == nil || *stored.Compared != *got[0].Compared {
				t.Errorf("stored is %+v", stored.Compared)
			}
			v.audited(operator, core.ActionHostKeyCompare)
			// What a comparison says decides about the approval.
			_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}, {ID: core.NewID()}}, ByHand: true, Reason: "x"})
			if tc.match {
				wantError(t, err, core.CodeNotFound) // the second one stops it
			} else {
				wantError(t, err, core.CodeConflict, "shows another key")
			}
		})
	}
	_, err := v.hostKeys.Compare(bg, viewer, k.ID, same)
	wantError(t, err, core.CodeForbidden)
	if len(v.notices.list) != 0 {
		t.Errorf("a first key is told: %+v", v.notices.list)
	}
	// With a comparison no reason is needed. A changed key that was compared
	// is told to the admins.
	_, err = v.hostKeys.Compare(bg, operator, k.ID, same)
	no(t, err)
	_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: same}}})
	no(t, err)
	if e := v.audited(operator, core.ActionHostKeyApprove); e.Details["how"] != "compared by the console" {
		t.Errorf("%+v", e)
	}
	_, err = v.hostKeys.Compare(bg, operator, k.ID, same)
	wantError(t, err, core.CodeConflict)
	next := v.fetched(m, newHostKey(t))
	_, err = v.hostKeys.Compare(bg, operator, next.ID, next.Fingerprint)
	no(t, err)
	if n := v.notices.list; len(n) != 2 || !strings.Contains(n[1].Lines[0], "same key, says Otto Example") {
		t.Errorf("notices: %+v", n)
	}
}

func hashed(t *testing.T, name string) string {
	t.Helper()
	salt := make([]byte, 20)
	rand.Read(salt)
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(name))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestCompareMany(t *testing.T) {
	v := newInventory(t)
	keys := map[string]ssh.PublicKey{}
	add := func(name, address string, port int) {
		m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: name, Address: address, Port: port})
		no(t, err)
		keys[name] = newHostKey(t)
		v.fetched(m, keys[name])
	}
	add("by-name", "10.0.0.1", 0)
	add("by-address", "10.0.0.2", 0)
	add("by-port", "10.0.0.3", 2222)
	add("by-short-name.example.com", "10.0.0.4", 0)
	add("by-long-name", "10.0.0.5", 0)
	add("by-hash", "hash.example.com", 0)
	add("by-hash-and-port", "hash.example.com", 2200)
	add("a-clone", "10.0.0.6", 0)
	add("differs", "10.0.0.7", 0)
	add("shows-the-key-of-by-name", "10.0.0.8", 0)
	add("not-in-the-list", "10.0.0.9", 0)
	add("only-its-rsa-key", "10.0.0.10", 0)
	add("web.one.example.com", "10.0.0.11", 0)
	add("web.two.example.com", "10.0.0.12", 0)
	add("twin-a", "10.0.0.13", 0)
	add("twin-b", "10.0.0.14", 0)
	// One machine answers in the place of another, and two share a key.
	show := func(name string, k ssh.PublicKey) {
		for _, w := range ask(v.bench, func(r core.Reader) (core.List[core.HostKey], error) {
			return r.WaitingHostKeys(bg, core.Page{Limit: 200})
		}).Items {
			if w.Machine.Name == name {
				no(t, v.hostKeys.Reject(bg, operator, w.ID))
				m := ask(v.bench, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, w.Machine.ID) })
				v.fetched(m, k)
			}
		}
	}
	show("shows-the-key-of-by-name", keys["by-name"])
	twin := newHostKey(t)
	show("twin-a", twin)
	show("twin-b", twin)

	line := func(k ssh.PublicKey, comment string) string {
		return "256 " + ssh.FingerprintSHA256(k) + " " + comment + " (ED25519)"
	}
	pub := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }
	text := strings.Join([]string{
		line(keys["by-name"], "root@BY-NAME"),
		"10.0.0.2 " + pub(keys["by-address"]),
		"[10.0.0.3]:2222 " + pub(keys["by-port"]),
		line(keys["by-short-name.example.com"], "root@by-short-name"),
		line(keys["by-long-name"], "by-long-name.example.com,192.0.2.1"),
		hashed(t, "hash.example.com") + " " + pub(keys["by-hash"]),
		hashed(t, "[hash.example.com]:2200") + " " + pub(keys["by-hash-and-port"]),
		line(keys["a-clone"], "root@golden-image"),
		line(newHostKey(t), "root@differs"),
		"3072 " + ssh.FingerprintSHA256(newHostKey(t)) + " root@only-its-rsa-key (RSA)",
		line(keys["web.one.example.com"], "root@web"), // both call themselves "web"
		line(twin, "root@localhost"),
	}, "\r\n")
	got, err := v.hostKeys.Compare(bg, operator, "", text)
	no(t, err)
	result := map[string]bool{}
	for _, k := range got {
		result[k.Machine.Name] = k.Compared.Match
	}
	want := map[string]bool{"by-name": true, "by-address": true, "by-port": true, "by-short-name.example.com": true, "by-long-name": true, "by-hash": true, "by-hash-and-port": true, "a-clone": true, "differs": false}
	if fmt.Sprint(result) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", result, want)
	}
	// Somebody who may compare nothing.
	_, err = v.hostKeys.Compare(bg, viewer, "", text)
	wantError(t, err, core.CodeForbidden)
}

// TestKeyOfAnotherMachine: a machine that is approved already answers at the
// address of a new one. Its key is in the list, under its own name.
func TestKeyOfAnotherMachine(t *testing.T) {
	v := newInventory(t)
	a, b := v.add("web-01", "10.0.0.1"), v.add("web-02", "10.0.0.2")
	key := newHostKey(t)
	v.approve(v.fetched(a, key))
	k := v.fetched(b, key)
	line := "256 " + ssh.FingerprintSHA256(key) + " root@web-01 (ED25519)"
	got, err := v.hostKeys.Compare(bg, operator, "", line)
	no(t, err)
	if len(got) != 0 {
		t.Errorf("the key of web-01 is the right one for web-02: %+v", got[0].Compared)
	}
	_, err = v.hostKeys.Compare(bg, operator, k.ID, line)
	wantError(t, err, core.CodeInvalid, "names another machine")
}

func TestHostKeyWorker(t *testing.T) {
	v := newInventory(t)
	a, b, c := v.add("a", "10.0.0.1"), v.add("b", "10.0.0.2"), v.add("c", "10.0.0.3")
	no3(v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.0.0.4"}))(t)
	off := false
	no3(v.machines.Update(bg, operator, c.ID, core.MachineChange{Enabled: &off}))(t)
	key := newHostKey(t)
	v.engine.show(a, key)
	// A machine that somebody is adding right now is left to them.
	no(t, core.Round(v.worker, bg, time.Minute))
	if len(v.engine.asked) != 0 {
		t.Errorf("asked %v", v.engine.asked)
	}
	v.wait(time.Minute)
	no(t, core.Round(v.worker, bg, time.Minute))
	slices.Sort(v.engine.asked)
	if !slices.Equal(v.engine.asked, []string{"a", "b"}) {
		t.Errorf("asked %v", v.engine.asked)
	}
	if v.reload(a).HostKey != core.HostKeyWaiting || v.reload(b).HostKey != core.HostKeyNone {
		t.Errorf("%s and %s", v.reload(a).HostKey, v.reload(b).HostKey)
	}
	if err := v.verify(a, key); !errors.Is(err, core.ErrHostKeyNotApproved) {
		t.Errorf("the worker has approved a key: %v", err)
	}
	if s := v.reload(b).Access; s.Level != core.AccessNone || s.ErrorKind != core.ErrorUnreachable {
		t.Errorf("the machine that does not answer: %+v", s)
	}
	// It asks again after an hour and not before.
	v.wait(59 * time.Minute)
	no(t, core.Round(v.worker, bg, 0))
	if len(v.engine.asked) != 2 {
		t.Errorf("asked %v", v.engine.asked)
	}
	v.engine.show(b, newHostKey(t))
	v.wait(time.Minute)
	no(t, core.Round(v.worker, bg, 0))
	if got := v.reload(b); got.HostKey != core.HostKeyWaiting || got.Access.Level != core.AccessUnknown {
		t.Errorf("after it answered: %+v", got)
	}
}

func no3[T any](_ T, err error) func(*testing.T) {
	return func(t *testing.T) { t.Helper(); no(t, err) }
}

// TestDeletedAndAddedAgain: the host key that somebody has approved stays with the address. Who
// deletes a machine that shows another key and adds it again does not get around the admin.
func TestDeletedAndAddedAgain(t *testing.T) {
	v := newInventory(t)
	m := v.add("web-01", "10.0.0.1")
	key, other := newHostKey(t), newHostKey(t)
	k := v.fetched(m, key)
	_, err := v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
	no(t, err)
	remove := func(id string) {
		t.Helper()
		_, err := v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{id}}, "again")
		no(t, err)
	}
	remove(m.ID)
	again := v.add("web-01", "10.0.0.1")
	if again.ID == m.ID || again.HostKey != core.HostKeyApproved {
		t.Fatalf("the machine that came back: %s, %s", again.ID, again.HostKey)
	}
	if e := v.audited(operator, core.ActionMachineCreate); e.Details["host_key"] != k.Fingerprint || e.Details["approved_before_for"] != "web-01" {
		t.Errorf("the log says %+v", e.Details)
	}
	no(t, v.verify(again, key)) // the same machine gets in as before

	// Another machine answers there now. That is a changed key, and no first one.
	if err := v.verify(again, other); !errors.Is(err, core.ErrHostKeyChanged) {
		t.Fatalf("another key at the address: %v", err)
	}
	shown := v.fetched(again, other)
	_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: shown.ID, Fingerprint: shown.Fingerprint}}, ByHand: true})
	wantError(t, err, core.CodeConflict, "An admin decides about it")
	// The way of the finding: once more out and in.
	remove(again.ID)
	third := v.add("web-01", "10.0.0.1")
	if err := v.verify(third, other); !errors.Is(err, core.ErrHostKeyChanged) {
		t.Errorf("deleted and added twice: %v", err)
	}
	// Another port and another address are other places.
	for _, in := range []core.NewMachine{{Kind: core.AccessSSH, Name: "a", Address: "10.0.0.1", Port: 2222}, {Kind: core.AccessSSH, Name: "b", Address: "10.0.0.2"}} {
		x, err := v.machines.Create(bg, operator, in)
		no(t, err)
		if x.HostKey != core.HostKeyNone {
			t.Errorf("%s has a key from somewhere else: %s", x.Target, x.HostKey)
		}
	}
	// An admin accepts the new one, and from then on that is the key of the address.
	shown = v.fetched(third, other)
	_, err = v.hostKeys.ApproveChanged(bg, v.admin, shown.ID, core.ChangedKey{Fingerprint: shown.Fingerprint, History: core.HistoryKeep, Reason: "rebuilt"})
	no(t, err)
	remove(third.ID)
	if fourth := v.add("web-01", "10.0.0.1"); v.verify(fourth, other) != nil || !errors.Is(v.verify(fourth, key), core.ErrHostKeyChanged) {
		t.Error("the address did not keep the key that an admin has accepted")
	}
}

// TestMovedAwayAndAddedAgain: whoever moves a machine does not get around the admin either. The
// approved key stays known at the address that a machine has left, for a new one there and for
// one that moves in.
func TestMovedAwayAndAddedAgain(t *testing.T) {
	v := newInventory(t)
	key, other := newHostKey(t), newHostKey(t)
	move := func(m core.Machine, in core.MachineChange) core.Machine {
		t.Helper()
		m, err := v.machines.Update(bg, operator, m.ID, in)
		no(t, err)
		return m
	}
	to := func(address string) core.MachineChange { return core.MachineChange{Address: &address} }
	m := v.add("web-01", "10.0.0.1")
	v.approve(v.fetched(m, key))
	v.fetched(m, other) // another key waits for an admin, and the machine goes away with its own
	if m = move(m, to("10.0.0.9")); m.HostKey != core.HostKeyApproved || v.verify(m, key) != nil {
		t.Fatalf("the machine that moved: %s", m.HostKey)
	}
	again := v.add("web-02", "10.0.0.1")
	if e := v.audited(operator, core.ActionMachineCreate); e.Details["approved_before_for"] != "web-01" {
		t.Errorf("the log says %+v", e.Details)
	}
	if again.HostKey != core.HostKeyApproved || !errors.Is(v.verify(again, other), core.ErrHostKeyChanged) {
		t.Errorf("another key at the address that was left is a first one: %s", again.HostKey)
	}
	// One without a key moves in where a machine was deleted.
	_, err := v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{again.ID}}, "again")
	no(t, err)
	third := v.add("web-03", "10.0.0.50")
	if third.HostKey != core.HostKeyNone {
		t.Fatalf("a new machine has a key: %s", third.HostKey)
	}
	third = move(third, to("10.0.0.1"))
	if e := v.audited(operator, core.ActionMachineUpdate); e.Details["host_key"] == "" {
		t.Errorf("the log says %+v", e.Details)
	}
	if third.HostKey != core.HostKeyApproved || !errors.Is(v.verify(third, other), core.ErrHostKeyChanged) {
		t.Errorf("another key for one that moved in is a first one: %s", third.HostKey)
	}
	// A port is a part of the address.
	port := 2222
	move(third, core.MachineChange{Port: &port})
	if x := v.add("web-04", "10.0.0.1"); x.HostKey != core.HostKeyApproved || !errors.Is(v.verify(x, other), core.ErrHostKeyChanged) {
		t.Errorf("another key at the port that was left is a first one: %s", x.HostKey)
	}
}
