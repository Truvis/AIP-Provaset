package console

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect/windowstest"
)

// TestAddAWindowsMachine goes through the pages as a person does: choose Windows, take the script, compare
// the host key, check the access, scan. The machine is a played one. After that it stands in the same lists as the others.
func TestAddAWindowsMachine(t *testing.T) {
	e := newEstate(t)
	c := signedIn(t, e)
	m := &windowstest.Machine{Address: "127.91.0.30:0"}
	host := m.Start(t)
	address, port, _ := net.SplitHostPort(host)
	written := time.Now().Add(-time.Hour)
	m.Answer = func(asked string) (string, string, int) {
		text, err := windowstest.Document("../document/testdata/windows-11-26h2-standard.json", written, []string{m.PublicKey()}, nil)
		if err != nil {
			t.Error(err)
		}
		return windowstest.Send(asked, text, time.Now()), "", 0
	}

	// Step 1. A wrong port is said at its own field, and what was typed stays.
	form := c.page("/machines/new", "Windows, over SSH", "Not for domain controllers")
	form.submit("/machines", url.Values{"how": {"windows"}, "winaddr": {address}, "winport": {"99999"}, "mname": {"pc-7"}}, 400, "").has("The port is a number from 1 to 65535")
	key := form.submit("/machines", url.Values{"how": {"windows"}, "winaddr": {address}, "winport": {port}, "mname": {"pc-7"}}, 303, "/machines/new").follow("Make a new key")
	id := key.find(`action="/machines/([0-9a-z]+)/key"`)

	// Step 2. The key, and the script.
	key.submit("/machines/"+id+"/key", url.Values{"key": {"new"}, "name": {"fleet"}}, 303, "/machines/new")
	step := c.page("/machines/new?machine="+id+"&step=key", "Download Prepare-ProvasetTarget.ps1", "Unblock-File", `C:\Program Files\ProvasetSetup`, "where only administrators can change it", "20 minutes", "-Undo", "-From ").hasNot("sudo", "useradd", "authorized_keys", `C:\ProvasetSetup`)
	script := c.send("GET", step.find(`href="(/downloads/[^"]+)"`), "", nil)
	want, err := os.ReadFile("../../scripts/windows/Prepare-ProvasetTarget.ps1")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(want)
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	if script.status != 200 || string(script.body) != string(want) || !strings.Contains(script.header.Get("Content-Disposition"), `filename="Prepare-ProvasetTarget.ps1"`) {
		t.Errorf("the download: %d, %d bytes, %q", script.status, len(script.body), script.header)
	}
	step.has(hash)
	_, line, _ := strings.Cut(step.text, "-Key '")
	line, _, _ = strings.Cut(line, "'")
	if m.Key, _, _, _, err = ssh.ParseAuthorizedKey([]byte(line)); err != nil {
		t.Fatalf("%q: %v", line, err)
	}

	// Step 3. The host key: how the machine prints it, the comparison, the approval.
	identity := step.submit("/machines/"+id+"/host-key/fetch", nil, 303, "/machines/new").follow(`ssh-keygen.exe -l -f C:\ProgramData\ssh\ssh_host_ed25519_key.pub`).hasNot("/etc/ssh")
	compare := identity.find(`action="(/host-keys/[0-9a-z]+/compare)"`)
	same := identity.submit(compare, url.Values{"line": {"    ED25519  " + ssh.FingerprintSHA256(m.HostKey())}}, 303, "/machines/new").follow("Both are the same")

	// Step 4. The access check follows by itself. The task has not run yet, and that is what a person reads.
	good := m.Answer
	m.Answer = func(string) (string, string, int) { return "-----PROVASET FAILED NoFacts-----\r\n", "", 2 }
	same.submit(strings.Replace(compare, "/compare", "/approve", 1), nil, 303, "/machines/new")
	checked := func(words string) (page answer) {
		t.Helper()
		eventually(t, "the access check that says: "+words, func() bool {
			page = c.page("/machines/new?machine=" + id + "&step=access")
			return strings.Contains(page.text, words)
		})
		return page
	}
	first := checked("The machine has no facts to give: its task has written nothing yet").hasNot("ssh 127.91")
	m.Answer = good
	first.submit("/machines/"+id+"/check", nil, 303, "/machines/new")
	checked("The login works.").has("Windows 11")

	// Step 5. The scan. The machine stands in the lists like any other.
	scan := scanned(t, c, id)
	if got := c.want("/api/v1/scans/" + scan); text(got, "state") != "completed" {
		t.Errorf("the scan: %v", got)
	}
	got := c.want("/api/v1/machines/" + id)
	if text(got, "kind") != "ssh" || text(got, "target") != "ssh+windows://provaset@"+host || !strings.HasPrefix(text(got, "os"), "Windows 11") || text(got, "last_error") != "" {
		t.Errorf("the machine: %v", got)
	}
	c.page("/machines", "pc-7", "Windows 11")
	c.page("/machines?kind=ssh", "pc-7")
	c.page("/scans/"+scan, "pc-7")
	c.page("/machines/"+id, "Windows 11", host).hasNot("ssh+windows", "provaset@")
	c.page("/settings/logins/refused/"+id, host)
	c.page("/machines/"+id+"/remove", "-Undo").hasNot("userdel")
	asked, _ := m.Asked()
	for _, a := range asked {
		if !strings.HasPrefix(a, "exec facts-") || len(a) != len("exec facts-")+32 {
			t.Errorf("the machine was asked %q", a)
		}
	}

	// The account is no longer held to its one program: the scan fails, says so, and ends no finding.
	m.Answer = func(string) (string, string, int) {
		return "Microsoft Windows [Version 10.0]\r\n\r\nC:\\Users\\provaset>", "", 0
	}
	scanned(t, c, id)
	c.page("/settings/logins/refused/"+id, "The account of the scanner is not limited to its one program", "Whoever has the key of the scanner can use it")

	// The same machine as Linux is the same place, and Windows has one account name.
	c.call("POST", "/api/v1/machines", map[string]any{"kind": "ssh", "address": address, "port": number(t, port), "system": "windows", "user": "erika"}, 400)
	c.call("POST", "/api/v1/machines", map[string]any{"kind": "ssh", "address": "127.91.0.31", "system": "beos"}, 400)
}

func number(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}
