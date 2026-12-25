package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"strings"

	"provaset/internal/console/core"
)

// Recovery codes sign a person in once each when the phone is lost. A code has
// 8 characters of 30, "7hqk-m2vd", which is 39 bits. That is plenty against
// guessing at the console and little for somebody who has the database, so the
// codes are hashed like passwords. All ten share one salt: a check then costs
// one hash and not ten.
const (
	recoveryCodes  = 10
	recoveryLength = 8
	// No letter or digit that looks like another one.
	recoveryAlphabet = "abcdefghjkmnpqrstvwxyz23456789"
)

// newRecoveryCodes returns ten codes and their hashes.
func (h *hasher) newRecoveryCodes(ctx context.Context) (codes, hashes []string, err error) {
	salt := make([]byte, saltBytes)
	rand.Read(salt)
	seen := map[string]bool{}
	for len(codes) < recoveryCodes {
		b := make([]byte, recoveryLength)
		for i := range b {
			b[i] = pick(recoveryAlphabet)
		}
		if seen[string(b)] {
			continue
		}
		seen[string(b)] = true
		// Every code is hashed with the same salt, and no two are the same.
		sum, err := h.compute(ctx, h.params, b, salt, hashBytes)
		if err != nil {
			return nil, nil, err
		}
		codes = append(codes, string(b[:recoveryLength/2])+"-"+string(b[recoveryLength/2:]))
		hashes = append(hashes, encode(h.params, salt, sum))
	}
	return codes, hashes, nil
}

// findRecoveryCode returns the stored hash that belongs to a code.
func (h *hasher) findRecoveryCode(ctx context.Context, stored []string, code string) (string, bool, error) {
	if len(code) != recoveryLength || strings.Trim(code, recoveryAlphabet) != "" {
		return "", false, nil
	}
	found, ok := "", false
	computed := map[string][]byte{} // cost and salt to hash
	for _, s := range stored {
		p, salt, want, err := decode(s)
		if err != nil {
			return "", false, core.Internal(err)
		}
		batch := encode(p, salt, nil)
		got := computed[batch]
		if got == nil {
			if got, err = h.compute(ctx, p, []byte(code), salt, len(want)); err != nil {
				return "", false, err
			}
			computed[batch] = got
		}
		if subtle.ConstantTimeCompare(got, want) == 1 {
			found, ok = s, true
		}
	}
	return found, ok, nil
}
