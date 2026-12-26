package core_test

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/console/core"
)

// pemKey makes a private key as a person has it. Nothing of it is stored in
// the repository.
func pemKey(t testing.TB, key any, passphrase string) []byte {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "somebody@laptop")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "somebody@laptop", []byte(passphrase))
	}
	no2(t, err)
	return pem.EncodeToMemory(block)
}

func no2(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rsaKey(t testing.TB, bits int) *rsa.PrivateKey {
	t.Helper()
	t.Setenv("GODEBUG", "rsa1024min=0")
	k, err := rsa.GenerateKey(rand.Reader, bits)
	no2(t, err)
	return k
}

func TestGenerateKey(t *testing.T) {
	v := newInventory(t)
	c := v.key(" fleet 2027 ")
	if c.Name != "fleet 2027" || !c.Generated || c.HasPassphrase || !strings.HasPrefix(c.PublicKey, "ssh-ed25519 AAAA") || !strings.HasSuffix(c.PublicKey, " provaset-fleet-2027") || c.CreatedBy.Name != "ada" {
		t.Errorf("the key is %+v", c)
	}
	if e := v.audited(v.admin, core.ActionCredentialGenerate); e.Object.ID != c.ID || e.Details["fingerprint"] != c.Fingerprint {
		t.Errorf("the entry is %+v", e)
	}
	// The private half belongs to the public one, and only the console gets it.
	var kept []byte
	no(t, v.credentials.Use(bg, core.System("engine"), c.ID, func(private, passphrase []byte) error {
		signer, err := ssh.ParsePrivateKey(private)
		no(t, err)
		if ssh.FingerprintSHA256(signer.PublicKey()) != c.Fingerprint || passphrase != nil {
			t.Error("the private half is of another key")
		}
		kept = private
		return nil
	}))
	if len(kept) == 0 || !bytes.Equal(kept, make([]byte, len(kept))) {
		t.Error("the private key stays in memory after its use")
	}
	for _, p := range []core.Principal{{}, viewer, operator, reviewer, v.admin, {Kind: core.KindToken, UserID: "x", Roles: core.Roles{core.RoleAdmin}}} {
		err := v.credentials.Use(bg, p, c.ID, func(_, _ []byte) error { t.Errorf("%q gets a private key", p.Name); return nil })
		wantError(t, err, core.CodeForbidden)
	}
	// The last use is written, and not for every connection.
	last := func() time.Time {
		got, err := v.credentials.Get(bg, operator, c.ID)
		no(t, err)
		return got.LastUsedAt
	}
	first := last()
	if !first.Equal(v.now()) {
		t.Errorf("last used at %s", first)
	}
	v.wait(30 * time.Second)
	no(t, v.credentials.Use(bg, core.System("engine"), c.ID, func(_, _ []byte) error { return nil }))
	if !last().Equal(first) {
		t.Error("the use is written at every connection")
	}
	v.wait(30 * time.Second)
	broken := errors.New("no connection")
	if err := v.credentials.Use(bg, core.System("engine"), c.ID, func(_, _ []byte) error { return broken }); !errors.Is(err, broken) || !last().Equal(first) {
		t.Errorf("a login that failed: %v, %s", err, last())
	}
	no(t, v.credentials.Use(bg, core.System("engine"), c.ID, func(_, _ []byte) error { return nil }))
	if !last().Equal(v.now()) {
		t.Error("a later use is not written")
	}
}

func TestImportKey(t *testing.T) {
	v := newInventory(t)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	no(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	no(t, err)
	r := rsaKey(t, 2048)
	put := func(name string, key []byte, passphrase string) (core.Credential, error) {
		v.admin.ProofAt = v.now()
		in := core.ImportedKey{Name: name, PrivateKey: slices.Clone(key), Passphrase: []byte(passphrase)}
		c, err := v.credentials.Import(bg, v.admin, in)
		if !bytes.Equal(in.PrivateKey, make([]byte, len(in.PrivateKey))) || !bytes.Equal(in.Passphrase, make([]byte, len(in.Passphrase))) {
			t.Errorf("%s: the input stays in memory", name)
		}
		return c, err
	}
	for name, tc := range map[string]struct {
		key        []byte
		passphrase string
		kind       string
	}{
		"ed25519":              {pemKey(t, ed, ""), "", "ssh-ed25519"},
		"ecdsa with a phrase":  {pemKey(t, ec, "open it"), "open it", "ecdsa-sha2-nistp256"},
		"rsa in the PEM form":  {pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r)}), "", "ssh-rsa"},
		"with DOS line breaks": {bytes.ReplaceAll(pemKey(t, newEd(t), ""), []byte("\n"), []byte("\r\n")), "", "ssh-ed25519"},
		"with space around":    {[]byte("\n\n  " + string(pemKey(t, newEd(t), "")) + "\n \n"), "", "ssh-ed25519"},
	} {
		c, err := put(name, tc.key, tc.passphrase)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.Generated || c.HasPassphrase != (tc.passphrase != "") || !strings.HasPrefix(c.PublicKey, tc.kind+" ") || strings.Contains(c.PublicKey, "laptop") {
			t.Errorf("%s: %+v", name, c)
		}
		no(t, v.credentials.Use(bg, core.System("engine"), c.ID, func(private, passphrase []byte) error {
			var signer ssh.Signer
			var err error
			if tc.passphrase == "" {
				signer, err = ssh.ParsePrivateKey(private)
			} else {
				signer, err = ssh.ParsePrivateKeyWithPassphrase(private, passphrase)
			}
			if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != c.Fingerprint {
				t.Errorf("%s does not come back: %v", name, err)
			}
			return nil
		}))
	}

	encrypted := pemKey(t, newEd(t), "open it")
	pub := ssh.MarshalAuthorizedKey(newHostKey(t))
	for name, tc := range map[string]struct {
		key         []byte
		passphrase  string
		field, says string
	}{
		"nothing":               {nil, "", "private_key", "Paste the private key"},
		"a sentence":            {[]byte("my key"), "", "private_key", "no private key"},
		"the public half":       {pub, "", "private_key", "public half"},
		"a PuTTY key":           {[]byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none"), "", "private_key", "puttygen"},
		"half a key":            {encrypted[:len(encrypted)/2], "open it", "private_key", "no private key"},
		"no passphrase":         {encrypted, "", "passphrase", "is encrypted"},
		"another passphrase":    {encrypted, "close it", "passphrase", "does not open"},
		"a passphrase too many": {pemKey(t, newEd(t), ""), "open it", "passphrase", "not encrypted"},
		"a short RSA key":       {pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey(t, 1024))}), "", "private_key", "1024 bits"},
		"DSA":                   {dsaKey(t), "", "private_key", "Supported are"},
		"encrypted PKCS#8":      {[]byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n"), "x", "private_key", "PKCS#8"},
		"very long":             {bytes.Repeat([]byte("x"), 100_000), "", "private_key", "too long"},
		"endless rounds":        {withRounds(t, encrypted, 1<<31), "open it", "private_key", "fewer rounds"},
		"stored already":        {pemKey(t, ed, ""), "", "private_key", "stored already, with the name ed25519"},
	} {
		_, err := put("new "+name, tc.key, tc.passphrase)
		var e *core.Error
		if !errors.As(err, &e) || e.Field != tc.field || !strings.Contains(e.Message, tc.says) {
			t.Errorf("%s: got %v, want %s: %s", name, err, tc.field, tc.says)
		}
	}
	// Two problems at once, and a name that is taken.
	_, err = put("a\u202eb", []byte("x"), "")
	var e *core.Error
	if !errors.As(err, &e) || len(e.FieldErrors()) != 2 {
		t.Errorf("problems: %v", err)
	}
	_, err = put("ED25519", pemKey(t, newEd(t), ""), "")
	wantError(t, err, core.CodeConflict, "ED25519")
	// No secret is in the log.
	log, err := json.Marshal(v.audit())
	no(t, err)
	if strings.Contains(string(log), "open it") || strings.Contains(string(log), "PRIVATE") {
		t.Errorf("the audit log has a secret: %s", log)
	}
}

func newEd(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	no2(t, err)
	return k
}

func dsaKey(t testing.TB) []byte {
	t.Helper()
	var k dsa.PrivateKey
	no2(t, dsa.GenerateParameters(&k.Parameters, rand.Reader, dsa.L1024N160))
	no2(t, dsa.GenerateKey(&k, rand.Reader))
	der, err := asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, k.P, k.Q, k.G, k.Y, k.X})
	no2(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: der})
}

// withRounds changes how many rounds an encrypted key asks for.
func withRounds(t testing.TB, key []byte, rounds uint32) []byte {
	t.Helper()
	block, _ := pem.Decode(key)
	i := bytes.Index(block.Bytes, []byte("bcrypt")) + len("bcrypt")
	n := int(binary.BigEndian.Uint32(block.Bytes[i:]))
	binary.BigEndian.PutUint32(block.Bytes[i+4+n-4:], rounds)
	return pem.EncodeToMemory(block)
}

func TestDeleteKey(t *testing.T) {
	v := newInventory(t)
	c := v.key("fleet")
	var machines []core.Machine
	for _, name := range []string{"web-01", "web-02", "web-03", "web-04"} {
		m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: name, Address: name + ".example.com", CredentialID: c.ID})
		no(t, err)
		machines = append(machines, m)
	}
	v.admin.ProofAt = v.now()
	err := v.credentials.Delete(bg, v.admin, c.ID)
	wantError(t, err, core.CodeConflict, "4 machines still use it", "web-01, web-02, web-03", "among them")
	_, err = v.machines.Delete(bg, operator, core.MachineSelection{IDs: []string{machines[0].ID, machines[1].ID, machines[2].ID}}, "")
	no(t, err)
	wantError(t, v.credentials.Delete(bg, v.admin, c.ID), core.CodeConflict, "1 machine still uses it: web-04.")
	none := ""
	_, err = v.machines.Update(bg, operator, machines[3].ID, core.MachineChange{CredentialID: &none})
	no(t, err)
	no(t, v.credentials.Delete(bg, v.admin, c.ID))
	v.audited(v.admin, core.ActionCredentialDelete)
	wantError(t, v.credentials.Delete(bg, v.admin, c.ID), core.CodeNotFound)
	wantError(t, v.credentials.Use(bg, core.System("engine"), c.ID, func(_, _ []byte) error { return nil }), core.CodeNotFound)
}

// TestMovedSecret: somebody who can write to the database puts the private key
// of one row into another, to have it used for other machines.
func TestMovedSecret(t *testing.T) {
	v := newInventory(t)
	a, b := v.key("a"), v.key("b")
	stolen := ask(v.bench, func(r core.Reader) (core.CredentialSecret, error) { return r.CredentialSecret(bg, a.ID) })
	v.update(func(tx core.Tx) error {
		_, err := tx.WalkSecrets(bg, func(ref core.SecretRef, sealed core.Sealed) (core.Sealed, error) {
			if ref == core.CredentialKeyRef(b.ID) {
				return stolen.PrivateKey, nil
			}
			return sealed, nil
		})
		return err
	})
	err := v.credentials.Use(bg, core.System("engine"), b.ID, func(_, _ []byte) error { t.Error("a moved key is used"); return nil })
	if core.AsError(err).Code != core.CodeInternal {
		t.Errorf("got %v", err)
	}
	no(t, v.credentials.Use(bg, core.System("engine"), a.ID, func(_, _ []byte) error { return nil }))
}

func TestAudit(t *testing.T) {
	b := newBench(t)
	audit := core.NewAuditService(b.store, b.now)
	for _, p := range []core.Principal{{}, viewer, operator, reviewer} {
		_, err := audit.List(bg, p, core.AuditFilter{}, core.Page{})
		if err == nil {
			t.Errorf("%q reads the audit log", p.Name)
		}
		if _, err := audit.Count(bg, p, core.AuditFilter{}); err == nil {
			t.Errorf("%q counts the audit log", p.Name)
		}
		var out bytes.Buffer
		if err := audit.Export(bg, p, core.AuditFilter{}, &out); err == nil || out.Len() > 0 {
			t.Errorf("%q exports the audit log", p.Name)
		}
	}
	const many = 450
	for i := range many {
		b.wait(time.Second)
		e := operator.Entry(b.now(), core.ActionMachineUpdate, core.Object{Kind: "machine", ID: "m", Name: "web-" + string(rune('a'+i%26))})
		if i == 7 {
			e.Object.Name = "=cmd|' /C calc'!A0"
			e.Details = map[string]string{"b": "two\nlines", "a": "+1"}
		}
		no(t, audit.Record(bg, e))
	}
	no(t, audit.Record(bg, core.AuditEntry{Action: core.ActionDenied, Outcome: core.OutcomeDenied}))
	if n, err := audit.Count(bg, admin, core.AuditFilter{Area: core.AuditMachines}); n != many || err != nil {
		t.Errorf("%d entries, %v", n, err)
	}
	if list, err := audit.List(bg, admin, core.AuditFilter{Action: core.ActionDenied}, core.Page{}); err != nil || len(list.Items) != 1 || !list.Items[0].At.Equal(b.now()) {
		t.Errorf("%+v, %v", list, err)
	}
	b.wait(time.Second)
	var out bytes.Buffer
	no(t, audit.Export(bg, admin, core.AuditFilter{Area: core.AuditMachines}, &out))
	rows, err := csv.NewReader(&out).ReadAll()
	no(t, err)
	if len(rows) != many+1 {
		t.Errorf("%d lines", len(rows))
	}
	for _, row := range rows {
		for _, cell := range row {
			if strings.ContainsAny(cell[:min(1, len(cell))], "=+-@\t\r") {
				t.Errorf("a cell starts with %q", cell)
			}
		}
	}
	if last := rows[len(rows)-1-7]; last[8] != "'=cmd|' /C calc'!A0" || last[10] != "a: +1; b: two lines" || last[2] != "otto" {
		t.Errorf("the line is %q", last)
	}
	e := b.audited(admin, core.ActionAuditExport)
	if e.Details["entries"] != "450 entries" || e.Details["filter_area"] != "machines" || e.Details["to"] == "" {
		t.Errorf("the export is recorded as %+v", e)
	}
	// What a clock wrote that ran ahead is in an export without an end, and in none with one.
	ahead := operator.Entry(b.now().Add(25*24*time.Hour), core.ActionMachineUpdate, core.Object{Kind: "machine", ID: "m", Name: "from-tomorrow"})
	no(t, audit.Record(bg, ahead))
	for to, want := range map[time.Time]bool{{}: true, b.now(): false} {
		out.Reset()
		no(t, audit.Export(bg, admin, core.AuditFilter{Area: core.AuditMachines, To: to}, &out))
		if strings.Contains(out.String(), "from-tomorrow") != want {
			t.Errorf("an export up to %v: the entry with a time to come is there: %t", to, !want)
		}
	}
	// An export that somebody breaks off is recorded too.
	exports := func() int {
		n, err := audit.Count(bg, admin, core.AuditFilter{Action: core.ActionAuditExport})
		no(t, err)
		return n
	}
	before := exports()
	if err := audit.Export(bg, admin, core.AuditFilter{}, brokenWriter{}); err == nil {
		t.Error("a broken connection is no error")
	}
	if exports() != before+1 {
		t.Error("an export that was broken off is not in the log")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("gone") }

func TestAuditLabels(t *testing.T) {
	seen := map[string]core.AuditArea{}
	for _, a := range core.AuditAreas() {
		if a.Label() == "Other" || len(a.Prefixes()) == 0 {
			t.Errorf("the area %s has no name or no action", a)
		}
		for _, p := range a.Prefixes() {
			if seen[p] != "" {
				t.Errorf("%s belongs to %s and %s", p, seen[p], a)
			}
			seen[p] = a
		}
	}
	for _, a := range core.LabelledActions() {
		area, _, _ := strings.Cut(string(a), ".")
		if seen[area+"."] == "" {
			t.Errorf("the action %s is in no area", a)
		}
	}
	if l := core.ActionLabel("scan.some_thing"); l != "scan: some thing" {
		t.Errorf("an action without a name is shown as %q", l)
	}
}

// TestEveryActionHasAName reads the names of the actions from the source of
// the whole console. One that is missing would be shown as "scan: start".
func TestEveryActionHasAName(t *testing.T) {
	form := regexp.MustCompile(`(?m)^\s*(?:const )?[aA]ction\w*(?:\s+(?:core\.)?Action)?\s*=\s*"([a-z_]+\.[a-z_]+)"`)
	found := 0
	no(t, filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range form.FindAllSubmatch(src, -1) {
			found++
			if a := core.Action(m[1]); !slices.Contains(core.LabelledActions(), a) {
				t.Errorf("%s: the action %s has no name for people. Add it to actionLabels in core/audit_labels.go", path, a)
			}
		}
		return nil
	}))
	if found < 50 {
		t.Errorf("only %d actions were found", found)
	}
}
