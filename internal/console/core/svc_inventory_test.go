package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"provaset/internal/console/core"
	"provaset/internal/console/vault"
)

// inventory is a bench with the services for machines, keys and host keys.
type inventory struct {
	*bench
	engine      *keyEngine
	credentials *core.CredentialService
	hostKeys    *core.HostKeyService
	machines    *core.MachineService
	worker      *core.HostKeyWorker
	names       map[string][]string // DNS
	admin       core.Principal      // with a fresh proof
}

// keyEngine answers for machines: by target the host key that they show, or
// the error, and the result of an access check.
type keyEngine struct {
	benchEngine
	mu     sync.Mutex
	keys   map[string]ssh.PublicKey
	errs   map[string]error
	asked  []string
	access func(m core.Machine) (core.AccessResult, error)
}

func (e *keyEngine) FetchHostKey(_ context.Context, m core.Machine) (core.HostKey, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked = append(e.asked, m.Name)
	if err := e.errs[m.Target]; err != nil {
		return core.HostKey{}, err
	}
	k := e.keys[m.Target]
	if k == nil {
		return core.HostKey{}, &core.Error{Code: core.CodeUnavailable, Message: "Nothing answers."}
	}
	return core.HostKey{Type: k.Type(), Key: k.Marshal(), Fingerprint: ssh.FingerprintSHA256(k)}, nil
}

func (e *keyEngine) CheckAccess(_ context.Context, m core.Machine) (core.AccessResult, error) {
	return e.access(m)
}

func (e *keyEngine) show(m core.Machine, k ssh.PublicKey) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.keys == nil {
		e.keys = map[string]ssh.PublicKey{}
	}
	e.keys[m.Target] = k
}

var testNetworks = core.NetworkPolicy{Allowed: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("fc00::/7")}}

// Addresses is the DNS of the tests with the rule of the console.
func (v *inventory) Addresses(_ context.Context, host string) ([]netip.Addr, error) {
	list := v.names[host]
	if _, err := netip.ParseAddr(host); err == nil {
		list = []string{host}
	}
	for _, a := range list {
		if err := testNetworks.Check(netip.MustParseAddr(a)); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func newInventory(t *testing.T) *inventory {
	t.Helper()
	b := newBench(t)
	file := filepath.Join(t.TempDir(), "master.key")
	no(t, os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString([]byte("0123456789abcdefghijklmnopqrstuv"))), 0o600))
	secrets, err := vault.Open(bg, file, b.store, vault.Options{Now: b.now})
	no(t, err)
	v := &inventory{bench: b, engine: &keyEngine{}, names: map[string][]string{}, admin: admin}
	v.admin.ProofAt = b.now()
	v.credentials = core.NewCredentialService(b.store, secrets, b.now)
	v.hostKeys = core.NewHostKeyService(b.store, b.notices, b.now)
	v.hostKeys.SetEngine(v.engine)
	v.worker = core.NewHostKeyWorker(v.hostKeys, nil)
	v.machines = core.NewMachineService(core.MachineOptions{Store: b.store, Engine: v.engine, Network: v, Imported: v.worker.Wake, Now: b.now,
		Mounts: []core.MachineMount{{Name: "build-image", Path: "/mnt/build-image"}}})
	return v
}

func newHostKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// key makes a stored key.
func (v *inventory) key(name string) core.Credential {
	v.t.Helper()
	v.admin.ProofAt = v.now()
	c, err := v.credentials.Generate(bg, v.admin, name)
	no(v.t, err)
	return c
}

// add makes a machine over SSH.
func (v *inventory) add(name, address string) core.Machine {
	v.t.Helper()
	m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: name, Address: address})
	no(v.t, err)
	return m
}

// fetched makes a machine show a key and fetches it.
func (v *inventory) fetched(m core.Machine, k ssh.PublicKey) core.HostKey {
	v.t.Helper()
	v.engine.show(m, k)
	got, err := v.hostKeys.Fetch(bg, operator, m.ID)
	no(v.t, err)
	return got
}

func (v *inventory) approve(k core.HostKey) {
	v.t.Helper()
	_, err := v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: k.ID, Fingerprint: k.Fingerprint}}, ByHand: true})
	no(v.t, err)
}

func (v *inventory) reload(m core.Machine) core.Machine {
	v.t.Helper()
	return ask(v.bench, func(r core.Reader) (core.Machine, error) { return r.Machine(bg, m.ID) })
}
