package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// CredentialService implements Credentials. The private half of a key is in
// clear text only while it is made or imported, and for the time of a
// connection.
type CredentialService struct {
	UnimplementedCredentials
	store Store
	vault Vault
	now   func() time.Time
}

// NewCredentialService makes the service. now may be nil.
func NewCredentialService(store Store, vault Vault, now func() time.Time) *CredentialService {
	return &CredentialService{store: store, vault: vault, now: clock(now)}
}

// touchKeyEvery bounds how often the last use of a key is written: a scan of
// many machines uses one key all the time.
const touchKeyEvery = time.Minute

func (s *CredentialService) List(ctx context.Context, p Principal, page Page) (List[Credential], error) {
	if err := p.Require(RoleOperator); err != nil {
		return List[Credential]{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (List[Credential], error) { return r.Credentials(ctx, page) })
}

func (s *CredentialService) Get(ctx context.Context, p Principal, id string) (Credential, error) {
	if err := p.Require(RoleOperator); err != nil {
		return Credential{}, err
	}
	if err := checkID(id, "key"); err != nil {
		return Credential{}, err
	}
	return query(ctx, s.store, func(ctx context.Context, r Reader) (Credential, error) { return r.Credential(ctx, id) })
}

// allow checks who may change keys.
func (s *CredentialService) allow(p Principal) error {
	if err := p.Require(RoleAdmin); err != nil {
		return err
	}
	return p.RequireProof(s.now())
}

// checkName trims a name and checks it: one line of visible characters.
func checkName(field, what, name string) (string, error) {
	name = strings.TrimSpace(name)
	if n := utf8.RuneCountInString(name); n == 0 || n > MaxMachineName || Visible(name, 0) != name {
		return name, Invalidf(field, "%s has 1 to %d visible characters.", what, MaxMachineName)
	}
	return name, nil
}

func (s *CredentialService) Generate(ctx context.Context, p Principal, name string) (Credential, error) {
	if err := s.allow(p); err != nil {
		return Credential{}, err
	}
	name, err := checkName("name", "The name of a key", name)
	if err != nil {
		return Credential{}, err
	}
	private, public, err := generateKey(name)
	if err != nil {
		return Credential{}, err
	}
	defer clear(private)
	return s.save(ctx, p, ActionCredentialGenerate, name, public, private, nil)
}

func (s *CredentialService) Import(ctx context.Context, p Principal, in ImportedKey) (Credential, error) {
	defer clear(in.PrivateKey)
	defer clear(in.Passphrase)
	if err := s.allow(p); err != nil {
		return Credential{}, err
	}
	var problems Problems
	name, err := checkName("name", "The name of a key", in.Name)
	problems.Add(err)
	public, err := readPrivateKey(in.PrivateKey, in.Passphrase)
	problems.Add(err)
	if err := problems.Err(); err != nil {
		return Credential{}, err
	}
	return s.save(ctx, p, ActionCredentialImport, name, public, bytes.TrimSpace(in.PrivateKey), in.Passphrase)
}

func (s *CredentialService) save(ctx context.Context, p Principal, action Action, name string, public ssh.PublicKey, private, passphrase []byte) (Credential, error) {
	now := s.now()
	c := Credential{ID: NewID(), Name: name, Kind: CredentialSSHKey, PublicKey: publicLine(public, name), Fingerprint: ssh.FingerprintSHA256(public),
		Generated: action == ActionCredentialGenerate, HasPassphrase: len(passphrase) > 0, CreatedBy: p.Actor(), CreatedAt: now}
	var secret CredentialSecret
	var err error
	if secret.PrivateKey, err = s.vault.Seal(ctx, CredentialKeyRef(c.ID), private); err != nil {
		return Credential{}, err
	}
	if c.HasPassphrase {
		if secret.Passphrase, err = s.vault.Seal(ctx, CredentialPassphraseRef(c.ID), passphrase); err != nil {
			return Credential{}, err
		}
	}
	err = s.store.Update(ctx, func(tx Tx) error {
		// The same key under two names would hide which machines have to be
		// visited when it is replaced.
		for page := (Page{Limit: MaxPageSize}); ; {
			list, err := tx.Credentials(ctx, page)
			if err != nil {
				return err
			}
			for _, old := range list.Items {
				if old.Fingerprint == c.Fingerprint {
					return &Error{Code: CodeConflict, Field: "private_key", Message: "This key is stored already, with the name " + old.Name + "."}
				}
			}
			if page.Cursor = list.Next; list.Next == "" {
				break
			}
		}
		if err := tx.InsertCredential(ctx, c, secret); err != nil {
			return err
		}
		e := p.Entry(now, action, Object{Kind: "credential", ID: c.ID, Name: c.Name})
		e.Details = map[string]string{"fingerprint": c.Fingerprint, "type": public.Type()}
		return tx.AddAudit(ctx, e)
	})
	if err != nil {
		return Credential{}, err
	}
	return c, nil
}

func (s *CredentialService) Delete(ctx context.Context, p Principal, id string) error {
	if err := s.allow(p); err != nil {
		return err
	}
	if err := checkID(id, "key"); err != nil {
		return err
	}
	return s.store.Update(ctx, func(tx Tx) error {
		c, err := tx.Credential(ctx, id)
		if err != nil {
			return err
		}
		if c.Machines > 0 {
			return inUse(ctx, tx, c)
		}
		if err := tx.DeleteCredential(ctx, id); err != nil {
			return err
		}
		e := p.Entry(s.now(), ActionCredentialDelete, Object{Kind: "credential", ID: c.ID, Name: c.Name})
		e.Details = map[string]string{"fingerprint": c.Fingerprint}
		return tx.AddAudit(ctx, e)
	})
}

// inUse names the machines that keep a key from being deleted.
func inUse(ctx context.Context, r Reader, c Credential) error {
	const named = 3
	machines, err := r.MachinesUsing(ctx, c.ID, named)
	if err != nil {
		return err
	}
	names := make([]string, len(machines))
	for i, m := range machines {
		names[i] = m.Name
	}
	list := strings.Join(names, ", ")
	if c.Machines > len(names) {
		list = "among them " + list
	}
	return Conflictf("The key was not deleted. %s it: %s. Without it nobody could log in to them. Give them another key first.", Plural(c.Machines, "machine still uses", "machines still use"), list)
}

// Use hands the private key to f and overwrites it afterwards. Every other way
// to it would be a way out of the server, so only the console itself gets it.
func (s *CredentialService) Use(ctx context.Context, p Principal, id string, f func(privateKey, passphrase []byte) error) (err error) {
	if p.Kind != KindSystem {
		return &Error{Code: CodeForbidden, Message: "A stored private key never leaves the console."}
	}
	var c Credential
	var secret CredentialSecret
	if err := s.store.View(ctx, func(r Reader) (err error) {
		if c, err = r.Credential(ctx, id); err != nil {
			return err
		}
		secret, err = r.CredentialSecret(ctx, id)
		return err
	}); err != nil {
		return err
	}
	private, err := s.vault.Open(ctx, CredentialKeyRef(id), secret.PrivateKey)
	if err != nil {
		return fmt.Errorf("the key %s: %w", c.Name, err)
	}
	defer clear(private)
	var passphrase []byte
	if len(secret.Passphrase) > 0 {
		if passphrase, err = s.vault.Open(ctx, CredentialPassphraseRef(id), secret.Passphrase); err != nil {
			return fmt.Errorf("the passphrase of the key %s: %w", c.Name, err)
		}
		defer clear(passphrase)
	}
	if err := f(private, passphrase); err != nil {
		return err
	}
	if now := s.now(); now.Sub(c.LastUsedAt) >= touchKeyEvery {
		if err := s.store.Update(ctx, func(tx Tx) error { return tx.TouchCredential(ctx, id, now) }); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}
