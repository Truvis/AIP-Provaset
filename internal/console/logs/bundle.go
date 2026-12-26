package logs

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"provaset/internal/brand"
	"provaset/internal/console/core"
	"provaset/internal/model"
)

// A support bundle is a file that a person makes, looks at and sends. The console
// sends nothing. Names are replaced by default: whoever helps can say "m-01", and the
// table that says which machine that is stays here.

// never says what no bundle holds.
var never = []string{
	"Private keys, passphrases, tokens and cookies",
	"The output of a command or the content of a file",
	"Values of the environment, and arguments that Provaset does not know to be harmless",
	"Comments, notes and reasons that people wrote",
}

func (s *Service) Bundle(ctx context.Context, p core.Principal, scanID string, position int, q core.BundleQuery) (core.SupportBundle, error) {
	b, _, err := s.bundle(ctx, p, scanID, position, q)
	return b, err
}

func (s *Service) WriteBundle(ctx context.Context, p core.Principal, scanID string, position int, q core.BundleQuery, w io.Writer) error {
	b, packed, err := s.bundle(ctx, p, scanID, position, q)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(packed)
	if err := s.note(ctx, p, ActionBundle, b.Run, map[string]string{"sha256": hex.EncodeToString(sum[:]), "facts": strconv.FormatBool(q.Facts), "real_names": strconv.FormatBool(q.RealNames), "files": strconv.Itoa(len(b.Files))}); err != nil {
		return err
	}
	_, err = w.Write(packed)
	return err
}

// manifest says what a bundle is, for the one who opens it.
type manifest struct {
	V        int       `json:"v"`
	Made     time.Time `json:"made"`
	Product  string    `json:"product"`
	Engine   string    `json:"engine"`
	Content  int64     `json:"content"`
	Level    string    `json:"level"`
	Names    string    `json:"names"` // replaced or real
	Question []string  `json:"question,omitempty"`
	LeftOut  []string  `json:"left_out"`
	Dropped  int       `json:"dropped_lines,omitempty"`
	Files    []struct {
		Name   string `json:"name"`
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

func (s *Service) bundle(ctx context.Context, p core.Principal, scanID string, position int, q core.BundleQuery) (core.SupportBundle, []byte, error) {
	out := core.SupportBundle{Files: []core.BundleFile{}, Names: []core.BundleName{}, Never: slices.Clone(never)}
	role := core.RoleOperator
	if q.RealNames {
		role = core.RoleAdmin
	}
	if err := p.Require(role); err != nil {
		return out, nil, err
	}
	if len(q.CVEs) > core.MaxBundleCVEs {
		return out, nil, core.Invalidf("cve", "One bundle explains at most %d CVEs.", core.MaxBundleCVEs)
	}
	w, err := s.find(ctx, scanID, position)
	if err != nil {
		return out, nil, err
	}
	if w.run.Running {
		return out, nil, core.Conflictf("This machine is being checked now. A bundle can be made when that is done.")
	}
	out.Run = w.run
	var digest string
	var data []byte
	if w.run.Facts {
		if _, digest, data, err = s.factsOf(ctx, scanID, position); err != nil {
			return out, nil, err
		}
	}

	var names *renamer
	if !q.RealNames {
		if names, err = s.renamer(ctx, w); err != nil {
			return out, nil, err
		}
	}
	change := func(text *string) {
		if names != nil {
			*text = names.replace(*text)
		}
	}
	add := func(name, text string) {
		sum := sha256.Sum256([]byte(text))
		out.Files = append(out.Files, core.BundleFile{Name: name, Bytes: len(text), SHA256: hex.EncodeToString(sum[:]), Text: text})
	}
	m := manifest{V: 1, Made: s.now().UTC().Truncate(time.Second), Product: brand.Name, Engine: w.run.Engine, Content: w.run.ContentVersion, Level: string(w.run.Level), Names: "replaced", LeftOut: slices.Clone(never), Dropped: w.run.Dropped}
	if q.RealNames {
		m.Names = "real"
	}

	// The names are replaced in the lines and not in the text of the file, so that a
	// name with a quotation mark in it is found too.
	head, lines := headOf(w.run), slices.Clone(w.lines)
	change(&head.Machine)
	for i := range lines {
		lines[i].EachName(change)
	}
	var log bytes.Buffer
	if err := writeLines(&log, head, lines); err != nil {
		return out, nil, err
	}
	add("log.jsonl", log.String())

	if len(q.CVEs) > 0 {
		list := []core.MachineWhy{}
		for _, id := range q.CVEs {
			if strings.TrimSpace(id) == "" {
				continue
			}
			x, err := s.Why(ctx, p, w.run.Machine.ID, id)
			if err != nil {
				return out, nil, err
			}
			m.Question = append(m.Question, x.ID)
			x.Owner = "" // nobody needs it to understand the answer
			for _, text := range []*string{&x.Machine.Name, &x.Reason, &x.Sentence, &x.LastError} {
				change(text)
			}
			x.Steps, x.Missing = slices.Clone(x.Steps), slices.Clone(x.Missing)
			for i := range x.Steps {
				x.Steps[i].EachName(change)
			}
			for i := range x.Missing {
				change(&x.Missing[i])
			}
			list = append(list, x)
		}
		text, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return out, nil, err
		}
		add("why.json", string(text))
	}
	switch {
	case q.Facts && data != nil:
		var doc bytes.Buffer
		if err := json.Indent(&doc, data, "", " "); err != nil {
			return out, nil, err
		}
		text := doc.String()
		if names != nil {
			if text, err = names.facts(data); err != nil {
				return out, nil, err
			}
		}
		add("facts.json", text)
	case q.Facts:
		m.LeftOut = append(m.LeftOut, "facts.json: this run has none")
	default:
		m.LeftOut = append(m.LeftOut, "facts.json: nobody has asked for it")
	}
	if digest != "" && !q.Facts {
		m.LeftOut = append(m.LeftOut, "The facts of this run have the SHA-256 "+digest)
	}
	for _, f := range out.Files {
		m.Files = append(m.Files, struct {
			Name   string `json:"name"`
			Bytes  int    `json:"bytes"`
			SHA256 string `json:"sha256"`
		}{f.Name, f.Bytes, f.SHA256})
	}
	text, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return out, nil, err
	}
	add("manifest.json", string(text))
	last := len(out.Files) - 1
	out.Files = append(out.Files[last:last+1:last+1], out.Files[:last]...)
	if names != nil {
		out.Names = append(out.Names, names.table...)
	}

	var packed bytes.Buffer
	z := zip.NewWriter(&packed)
	for _, f := range out.Files {
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: m.Made}
		h.SetMode(0o600)
		fw, err := z.CreateHeader(h)
		if err != nil {
			return out, nil, err
		}
		if _, err := io.WriteString(fw, f.Text); err != nil {
			return out, nil, err
		}
	}
	if err := z.Close(); err != nil {
		return out, nil, err
	}
	out.Bytes = packed.Len()
	return out, packed.Bytes(), nil
}

// ---------- names ----------

// renamer gives machines, addresses, hosts and people other names, the same one each
// time.
type renamer struct {
	kinds map[string]string // names of this console to look for, in lower case, and what each one is
	words *regexp.Regexp    // finds them, the longest first
	table []core.BundleName // those that were found
	by    map[string]string
	count map[string]int
}

// renamer knows the names of all machines, and the hosts and accounts in their
// addresses. What else looks like an address or a host is found by its form.
func (s *Service) renamer(ctx context.Context, w whole) (*renamer, error) {
	machines, err := read(ctx, s, func(ctx context.Context, rd core.Reader) ([]core.Machine, error) {
		return rd.SelectedMachines(ctx, core.MachineSelection{Filter: &core.MachineFilter{}})
	})
	if err != nil {
		return nil, err
	}
	r := &renamer{by: map[string]string{}, count: map[string]int{}, kinds: map[string]string{}}
	add := func(kind, real string) {
		if key := strings.ToLower(strings.TrimSpace(real)); len(key) >= 2 && r.kinds[key] == "" {
			r.kinds[key] = kind
		}
	}
	add("m", w.run.Name)
	if w.run.Name != "" {
		r.name("m", w.run.Name) // it is m-01, wherever it stands in a list
	}
	for _, m := range machines {
		add("m", m.Name)
		u, err := url.Parse(m.Target)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if host := u.Hostname(); !isAddress(host) {
			add("host", host)
			if short, domain, ok := strings.Cut(host, "."); ok {
				add("host", short)
				if strings.Contains(domain, ".") {
					add("domain", domain)
				}
			}
		}
		if account := u.User.Username(); account != "root" { // everybody has that one
			add("account", account)
		}
	}
	names := slices.Collect(maps.Keys(r.kinds))
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	for i, n := range names {
		names[i] = regexp.QuoteMeta(n)
		if r.kinds[n] == "domain" { // with the host in front of it
			names[i] = `(?:[a-z0-9_-]+\.)*` + names[i]
		}
	}
	if len(names) > 0 {
		r.words = regexp.MustCompile("(?i)" + strings.Join(names, "|"))
	}
	return r, nil
}

func isAddress(host string) bool { _, err := netip.ParseAddr(host); return err == nil }

// name gives out the next name of a kind.
func (r *renamer) name(kind, real string) string {
	key := strings.ToLower(real)
	if shown := r.by[key]; shown != "" {
		return shown
	}
	r.count[kind]++
	n := r.count[kind]
	shown := fmt.Sprintf("%s-%02d", kind, n)
	switch kind {
	case "address4": // the ranges for documentation, RFC 5737
		nets := []string{"192.0.2.", "198.51.100.", "203.0.113."}
		shown = nets[(n-1)/254%len(nets)] + strconv.Itoa((n-1)%254+1)
	case "address6":
		shown = fmt.Sprintf("2001:db8::%x", n)
	case "domain":
		shown = fmt.Sprintf("d%d.example", n)
	case "host":
		shown = fmt.Sprintf("host-%02d", n)
	}
	r.by[key] = shown
	r.table = append(r.table, core.BundleName{Shown: shown, Real: real})
	return shown
}

var (
	address4 = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	address6 = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}`)
	mapped   = regexp.MustCompile(`(?i)::ffff:((?:[0-9]{1,3}\.){3}[0-9]{1,3})\b`)
	homeDir  = regexp.MustCompile(`(/home/|/Users/|/export/home/)([^/\s"'\\]+)`)
	mail     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	hostLike = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|de|at|ch|eu|uk|fr|nl|it|es|pl|se|no|dk|fi|be|cz|us|ca|au|jp|cn|in|br|info|biz|gov|edu|mil|int|cloud|app|dev|tech|online|local|localdomain|internal|intranet|intra|lan|corp|home|private|test|example)\b`)
)

// wordAt reports whether what a pattern has found is a word of its own.
func wordAt(text string, from, to int) bool {
	return (from == 0 || !letter(text[from-1])) && (to == len(text) || !letter(text[to]))
}

func letter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// replace takes the names out of a text. The version of a package can look like an
// address, so an address counts only where none stands: see plainVersion.
func (r *renamer) replace(text string) string {
	if r.words != nil {
		var b strings.Builder
		at := 0
		for _, m := range r.words.FindAllStringIndex(text, -1) {
			if !wordAt(text, m[0], m[1]) {
				continue
			}
			b.WriteString(text[at:m[0]])
			real := text[m[0]:m[1]]
			b.WriteString(r.name(cmp.Or(r.kinds[strings.ToLower(real)], "host"), real))
			at = m[1]
		}
		text = b.String() + text[at:]
	}
	text = mail.ReplaceAllStringFunc(text, func(s string) string { return r.name("mail", s) })
	text = homeDir.ReplaceAllStringFunc(text, func(s string) string {
		m := homeDir.FindStringSubmatch(s)
		if strings.HasPrefix(m[2], "account-") {
			return s
		}
		return m[1] + r.name("account", m[2])
	})
	text = hostLike.ReplaceAllStringFunc(text, func(s string) string {
		if public(s) || strings.HasSuffix(s, ".example") {
			return s
		}
		return r.name("host", s)
	})
	text = mapped.ReplaceAllString(text, "$1") // an IPv4 address that is written as IPv6
	text = replaceAt(address4, text, func(s string, before, after byte) string {
		a, err := netip.ParseAddr(s)
		if err != nil || plainAddress(a) || plainVersion(before, after) {
			return s
		}
		return r.name("address4", s)
	})
	return replaceAt(address6, text, func(s string, before, after byte) string {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() || plainAddress(a) || before == ':' || letter(before) || letter(after) {
			return s
		}
		return r.name("address6", s)
	})
}

func replaceAt(re *regexp.Regexp, text string, f func(s string, before, after byte) string) string {
	var b strings.Builder
	at := 0
	for _, m := range re.FindAllStringIndex(text, -1) {
		var before, after byte
		if m[0] > 0 {
			before = text[m[0]-1]
		}
		if m[1] < len(text) {
			after = text[m[1]]
		}
		b.WriteString(text[at:m[0]])
		b.WriteString(f(text[m[0]:m[1]], before, after))
		at = m[1]
	}
	return b.String() + text[at:]
}

// plainVersion reports whether the characters around four numbers say that they are
// a version: "1.2.3.4-1", "1:10.2.0.1", "v1.2.3.4", "linux-6.1.0.13".
func plainVersion(before, after byte) bool {
	return after == '-' || after == '+' || after == '~' || before == '-' || before == ':' || before == '~' || before == '+' || before == '.' || after == '.'
}

// plainAddress reports whether an address says nothing about whose it is. That
// something listens on all addresses, or on the machine alone, decides about a flaw.
func plainAddress(a netip.Addr) bool {
	return a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || netip.MustParsePrefix("192.0.2.0/24").Contains(a) || netip.MustParsePrefix("198.51.100.0/24").Contains(a) || netip.MustParsePrefix("203.0.113.0/24").Contains(a) || netip.MustParsePrefix("2001:db8::/32").Contains(a)
}

// public reports whether a host is one that every reader knows: the sources of the
// data.
func public(host string) bool {
	host = strings.ToLower(host)
	return slices.ContainsFunc([]string{"debian.org", "ubuntu.com", "redhat.com", "alpinelinux.org", "suse.com", "cve.org", "nist.gov", "cisa.gov", "openssh.com", "nginx.org", "apache.org", "kernel.org", "github.com", "example.com", "oracle.com", "almalinux.org", "rockylinux.org", "amazon.com"}, func(d string) bool {
		return host == d || strings.HasSuffix(host, "."+d)
	})
}

// nameSettings are settings whose value is a name of a person, a group or a host. The
// form of the value does not tell.
var nameSettings = regexp.MustCompile(`(?i)^(allowusers|denyusers|allowgroups|denygroups|authorizedkeyscommanduser|authorizedprincipalscommanduser|server_name|servername|serveralias|serveradmin|user|group|workgroup|realm|netbios name|netbios aliases|server string|admin users|valid users|invalid users|read list|write list|myhostname|mydomain|myorigin|mydestination|relayhost|visible_hostname|unique_hostname|cache_mgr|http-user|bind-address|hostname|domain)$`)

// facts replaces the names in a document of facts. Packages, versions and settings
// stay as they are, so that the document can still be a test of a detection.
func (r *renamer) facts(data []byte) (string, error) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	for key, v := range doc {
		if key != "pkg" && key != "os" && key != "kernel" && key != "kmod" && key != "product" {
			doc[key] = r.value("", v)
		}
	}
	// The order of the document is that of model.Facts, for a person who reads it next
	// to another one.
	text, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	var f model.Facts
	if err := json.Unmarshal(text, &f); err != nil {
		return "", fmt.Errorf("the facts lost their form when the names were replaced: %w", err)
	}
	text, err = json.MarshalIndent(&f, "", " ")
	return string(text), err
}

func (r *renamer) value(key string, v any) any {
	switch x := v.(type) {
	case string:
		if nameSettings.MatchString(lastWord(key)) && x != "" && x != "_" && x != "localhost" && !strings.HasPrefix(x, "<") {
			var out []string
			for _, w := range strings.Fields(x) {
				out = append(out, r.name("name", w))
			}
			return strings.Join(out, " ")
		}
		return r.replace(x)
	case []any:
		for i := range x {
			x[i] = r.value(key, x[i])
		}
	case map[string]any:
		// A directive has its name beside its arguments.
		if name, ok := x["name"].(string); ok && x["args"] != nil {
			x["args"] = r.value(name, x["args"])
			return x
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[r.replace(k)] = r.value(k, e)
		}
		return out
	}
	return v
}

// lastWord is the setting in a key with sections: "global/workgroup", "a.b.user".
func lastWord(key string) string {
	if i := strings.LastIndexAny(key, "/."); i >= 0 {
		return key[i+1:]
	}
	return key
}
