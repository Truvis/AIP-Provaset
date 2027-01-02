package device

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// A device gets a password and can write it into its answer: as its version, its model or a
// broken line. Whoever holds the device has the password already, but a report and a log go to
// more people. So everything that comes out of Read passes through here once.

// leastRun is the shortest piece of a secret that is taken out. A text is cut at some length, so
// a part of the secret can be left of it.
const leastRun = leastSecret

// secrets returns what may not come out again.
func (a *Access) secrets() (out [][]byte) {
	for _, s := range []Secret{a.AuthSecret, a.PrivacySecret, a.Password} {
		if !s.Empty() {
			out = append(out, s.bytes())
		}
	}
	return out
}

// hider takes secrets out of texts.
type hider struct{ secrets []string }

func newHider(secrets [][]byte, user string) *hider {
	h := &hider{}
	for _, s := range secrets {
		login := append([]byte(user+":"), s...) // the form of the header Authorization
		h.secrets = append(h.secrets, string(s), url.QueryEscape(string(s)), hex.EncodeToString(s), strings.ToUpper(hex.EncodeToString(s)),
			base64.StdEncoding.EncodeToString(s), base64.URLEncoding.EncodeToString(s), base64.StdEncoding.EncodeToString(login), base64.URLEncoding.EncodeToString(login))
	}
	return h
}

// text puts secretText in the place of every piece of a secret.
func (h *hider) text(s string) string {
	for _, secret := range h.secrets {
		if len(secret) < leastRun {
			continue
		}
		var out strings.Builder
		for at := 0; at < len(s); {
			n := 0
			if at+leastRun <= len(s) {
				for from := strings.Index(secret, s[at:at+leastRun]); from >= 0; {
					m := leastRun
					for at+m < len(s) && from+m < len(secret) && s[at+m] == secret[from+m] {
						m++
					}
					n = max(n, m)
					next := strings.Index(secret[from+1:], s[at:at+leastRun])
					if next < 0 {
						break
					}
					from += 1 + next
				}
			}
			if n > 0 {
				out.WriteString(secretText)
				at += n
				continue
			}
			out.WriteByte(s[at])
			at++
		}
		s = out.String()
	}
	return s
}

// facts hides in every text of a document.
func (h *hider) facts(f *model.Facts) (*model.Facts, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	changed := false
	var walk func(v any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			to := h.text(v)
			changed = changed || to != v
			return to
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for k := range v {
				v[k] = walk(v[k])
			}
		}
		return v
	}
	if doc = walk(doc); !changed {
		return f, nil
	}
	if raw, err = json.Marshal(doc); err != nil {
		return nil, err
	}
	out := &model.Facts{}
	return out, json.Unmarshal(raw, out)
}

// hiddenError is an error whose text had a secret in it.
type hiddenError struct {
	text string
	err  error
}

func (e *hiddenError) Error() string { return e.text }
func (e *hiddenError) Is(target error) bool {
	return errors.Is(e.err, target)
}

func (h *hider) error(err error) error {
	if err == nil {
		return nil
	}
	if text := h.text(err.Error()); text != err.Error() {
		return &hiddenError{text, err}
	}
	return err
}

// hiddenWriter is for warnings.
type hiddenWriter struct {
	h *hider
	w io.Writer
}

func (w hiddenWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.w, w.h.text(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// hiding runs a reader so that nothing of the secrets that it was given comes out of it.
func hiding(ctx context.Context, target string, o Options, read func(context.Context, string, Options) (*model.Facts, error)) (*model.Facts, error) {
	h := &hider{}
	if ask := o.Access; ask != nil {
		o.Access = func(target string) (Access, error) {
			a, err := ask(target)
			user := ""
			if u, bad := url.Parse(target); bad == nil && u.User != nil {
				user = u.User.Username()
			}
			h.secrets = append(h.secrets, newHider(a.secrets(), user).secrets...)
			return a, err
		}
	}
	o.Warn = hiddenWriter{h, o.Warn}
	f, err := read(ctx, target, o)
	if err != nil || f == nil {
		return nil, h.error(err)
	}
	return h.facts(f)
}

// LogsIn reports whether there is anything to log in with.
func (a *Access) LogsIn() bool { return a.Key != nil || len(a.secrets()) > 0 }

// Mark is a text that changes with the login of an access: with its secrets or its key. It is for
// remembering that a login was refused, so it is made slowly: nobody should find a short password by
// trying many. salt is a random text that is kept beside it.
func (a Access) Mark(salt []byte) string {
	var all bytes.Buffer
	for _, s := range []Secret{a.AuthSecret, a.PrivacySecret, a.Password} {
		sum := sha256.Sum256(s.bytes())
		all.Write(sum[:])
	}
	if a.Key != nil {
		if key, err := ssh.NewPublicKey(a.Key.Public()); err == nil {
			all.Write(key.Marshal())
		}
	}
	sum, err := pbkdf2.Key(sha256.New, all.String(), salt, 600_000, sha256.Size)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(sum)
}
