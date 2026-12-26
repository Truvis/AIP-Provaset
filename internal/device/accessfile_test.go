package device

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

func write(t *testing.T, dir, name, text string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	somePin  = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	someHost = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestTheFileOfDevices(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "auth", authKey+"\n", 0o600)
	write(t, dir, "privacy", privKey, 0o600)
	write(t, dir, "password", password+"\r\n", 0o600)
	file := write(t, dir, "devices.yaml", `
version: 1
devices:
  - target: api+vsphere://vc.example.org
    certificate: [`+somePin+`, sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=]
  - target: snmp://provaset@10.0.0.1
    engine_id: 80:00:1f:88:80:01
    auth: sha512
    privacy: aes128
    auth_secret_file: auth
    privacy_secret_file: `+filepath.Join(dir, "privacy")+`
  - target: api+epmm://provaset@mdm.example.org
    certificate: `+somePin+`
    password_file: password
`, 0o600)
	var warnings bytes.Buffer
	access, err := ReadAccess(file, &warnings)
	if err != nil {
		t.Fatal(err)
	}
	vc, _ := access("api+vsphere://vc.example.org")
	fw, _ := access("snmp://provaset@10.0.0.1")
	mdm, _ := access("api+epmm://provaset@mdm.example.org")
	if len(vc.Keys) != 2 || string(fw.Engine) != "\x80\x00\x1f\x88\x80\x01" || fw.Auth != "sha512" || string(fw.AuthSecret.bytes()) != authKey || string(fw.PrivacySecret.bytes()) != privKey || string(mdm.Password.bytes()) != password {
		t.Error("the entries are not what the file says")
	}
	if none, err := access("snmp://provaset@10.0.0.2"); err != nil || none.Engine != nil || !none.Password.Empty() {
		t.Error("a device that is not in the file has an access")
	}
	if warnings.Len() != 0 {
		t.Errorf("warnings %q", &warnings)
	}
}

func TestMistakesInTheFileOfDevices(t *testing.T) {
	entry := func(target string, lines ...string) string {
		out := "  - target: " + target + "\n"
		for _, l := range lines {
			out += "    " + l + "\n"
		}
		return out
	}
	const fw, mdm = "snmp://provaset@fw", "api+epmm://provaset@mdm"
	for name, c := range map[string]struct{ text, says string }{
		"an unknown key":                {"version: 1\ndevices:\n" + entry(fw, "password: "+mark), "password"},
		"another version":               {"version: 2\ndevices: []\n", "version must be 1"},
		"two documents":                 {"version: 1\n---\nversion: 1\n", "more than one"},
		"nothing":                       {"", "empty"},
		"a target twice":                {"version: 1\ndevices:\n" + entry(fw) + entry(fw), "twice"},
		"a host and no device":          {"version: 1\ndevices:\n" + entry("ssh://provaset@host"), "no device"},
		"a password in the target":      {"version: 1\ndevices:\n" + entry("snmp://u:"+mark+"@fw"), "password"},
		"a key of another form":         {"version: 1\ndevices:\n" + entry(mdm, "certificate: "+someHost), "certificate"},
		"an engine id with other signs": {"version: 1\ndevices:\n" + entry(fw, "engine_id: fw-one"), "engine_id"},
		"an engine id that is short":    {"version: 1\ndevices:\n" + entry(fw, "engine_id: '8000'"), "engine_id"},
		"md5":                           {"version: 1\ndevices:\n" + entry(fw, "auth: md5"), "MD5"},
		"des":                           {"version: 1\ndevices:\n" + entry(fw, "privacy: des"), "DES"},
		"a password for a way without":  {"version: 1\ndevices:\n" + entry(fw, "password_file: password"), "needs no such thing"},
		"a secret of SNMP for the web":  {"version: 1\ndevices:\n" + entry(mdm, "auth_secret_file: auth"), "needs no such thing"},
		"a certificate for SNMP":        {"version: 1\ndevices:\n" + entry(fw, "certificate: "+somePin), "needs no such thing"},
		"one password for two devices": {"version: 1\ndevices:\n" + entry(mdm, "password_file: password") + entry("api+fmc://provaset@fmc", "password_file: password"),
			"password of its own"},
		"a file that is not there":          {"version: 1\ndevices:\n" + entry(mdm, "password_file: nowhere"), "the file that password_file names cannot be read: no such file"},
		"a password in the place of a file": {"version: 1\ndevices:\n" + entry(mdm, "password_file: "+mark+"-typed"), "and not the password itself"},
		"a secret of SNMP, typed":           {"version: 1\ndevices:\n" + entry(fw, "auth_secret_file: "+mark+"-typed"), "auth_secret_file"},
		"a key, typed":                      {"version: 1\ndevices:\n" + entry("ssh+vyos://provaset@r", "host_key: "+someHost, "key_file: "+mark+"-typed"), "key_file"},
		"a password in the place of a list": {"version: 1\ndevices: " + mark + "-typed\n", "cannot unmarshal"},
		"a short secret":                    {"version: 1\ndevices:\n" + entry(mdm, "password_file: short"), "shorter"},
		"two lines":                         {"version: 1\ndevices:\n" + entry(mdm, "password_file: lines"), "more than one line"},
		"no ASCII":                          {"version: 1\ndevices:\n" + entry(mdm, "password_file: umlaut"), "printable ASCII"},
		"no authority":                      {"version: 1\ndevices:\n" + entry(mdm, "certificate_authority: password"), "no certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "auth", authKey, 0o600)
			write(t, dir, "password", password, 0o600)
			write(t, dir, "short", "1234567", 0o600)
			write(t, dir, "lines", mark+"-secret\n"+mark+"-another\n", 0o600)
			write(t, dir, "umlaut", mark+"-sécret", 0o600)
			_, err := ReadAccess(write(t, dir, "devices.yaml", c.text, 0o600), t.Output())
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("got %v, want something about %q", err, c.says)
			}
			if name != "an unknown key" && strings.Contains(err.Error(), mark) {
				t.Errorf("a secret stands in the error: %v", err)
			}
		})
	}
	t.Run("warnings", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "password", "12345678", 0o644)
		var warnings bytes.Buffer
		if _, err := ReadAccess(write(t, dir, "devices.yaml", "version: 1\ndevices:\n"+entry(mdm, "password_file: password"), 0o600), &warnings); err != nil {
			t.Fatal(err)
		}
		if text := warnings.String(); !strings.Contains(text, "other users can read it") || !strings.Contains(text, "is short") || strings.Contains(text, "12345678") {
			t.Errorf("%q", text)
		}
	})
}

// Nothing that prints an access shows a secret of it.
func TestASecretIsNeverPrinted(t *testing.T) {
	a := Access{AuthSecret: NewSecret([]byte(authKey)), PrivacySecret: NewSecret([]byte(privKey)), Password: NewSecret([]byte(password))}
	raw, err := json.Marshal(struct{ S Secret }{a.Password})
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, form := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p"} {
		text += fmt.Sprintf(form, a.Password) + fmt.Sprintf(form, a) + fmt.Sprintf(form, &a)
	}
	if strings.Contains(text, mark) || strings.Contains(strings.ToLower(text), fmt.Sprintf("%x", mark)) || strings.Contains(text, "80 86 83") {
		t.Error("a secret was printed")
	}
}

func TestTheExampleFile(t *testing.T) {
	raw, err := os.ReadFile("../../examples/devices.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := authority(t, "10.0.0.1")
	for name, text := range map[string]string{"company-ca.pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), "devices.key": string(pem.EncodeToMemory(block)),
		"fw1-auth": authKey, "fw1-privacy": privKey, "mdm-password": password} {
		write(t, dir, name, text, 0o600)
	}
	access, err := ReadAccess(write(t, dir, "devices.yaml", string(raw), 0o600), t.Output())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ways {
		if !strings.Contains(string(raw), "target: "+w.Prefix) && !strings.Contains(string(raw), w.Prefix) {
			t.Errorf("the example has nothing about %s", w.Prefix)
		}
	}
	if a, _ := access("api+vsphere://vcenter.example.internal"); len(a.Keys) != 1 {
		t.Error("the first entry was not read")
	}
	_ = model.ReadAPI
}
