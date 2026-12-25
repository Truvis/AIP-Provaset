package console

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"provaset/internal/console/core"
)

// TestAddAMachine goes through "Add a machine" (CONSOLE.md section 6) with
// every real part of the console and a real sshd in a container, up to the
// login. It needs the images that core/testdata/targets/README.md describes.
func TestAddAMachine(t *testing.T) {
	images := os.Getenv("PROVASET_TARGETS")
	if images == "" {
		t.Skip("PROVASET_TARGETS is not set. internal/console/core/testdata/targets/README.md says how to run this test")
	}
	for pair := range strings.SplitSeq(images, ",") {
		system, image, _ := strings.Cut(pair, "=")
		t.Run(system, func(t *testing.T) { testAddAMachine(t, system, image) })
	}
}

func testAddAMachine(t *testing.T, system, image string) {
	name := "provaset-identity-" + core.NewID()[:8] + "-" + system
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	docker("network", "create", name)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", name).Run() })
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	docker("run", "-d", "--name", name, "--network", name, image)
	address := docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
	inside := func(command string) string {
		t.Helper()
		user := "admin"
		if system == "alpine" {
			user = "root"
		}
		return docker("exec", "-u", user, name, "sh", "-c", command)
	}

	_, cfg := environment(t)
	cfg.Network.Allowed = []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8")}
	r := run(t, cfg, nil)
	ctx := context.Background()
	s := r.parts.services
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	signIn, err := s.Setup.CreateAdmin(ctx, core.SetupRequest{Token: setupToken(r), Name: "anna", Password: "a tram to the harbour"}, core.Client{Address: "127.0.0.1"})
	ok(err)
	p := signIn.Principal

	key, err := s.Credentials.Generate(ctx, p, "fleet")
	ok(err)
	m, err := s.Machines.Create(ctx, p, core.NewMachine{Kind: core.AccessSSH, Address: address, CredentialID: key.ID})
	ok(err)
	var hostKey core.HostKey
	for range 50 { // sshd needs a moment
		if hostKey, err = s.HostKeys.Fetch(ctx, p, m.ID); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	ok(err)
	if _, err := s.Machines.CheckAccess(ctx, p, m.ID); core.AsError(err) == nil || !strings.Contains(err.Error(), "not approved") {
		t.Fatalf("a check before the approval: %v", err)
	}
	printed := inside("ssh-keygen -l -f /etc/ssh/ssh_host_" + map[string]string{"ssh-ed25519": "ed25519", "ecdsa-sha2-nistp256": "ecdsa", "ssh-rsa": "rsa"}[hostKey.Type] + "_key.pub")
	if got, err := s.HostKeys.Compare(ctx, p, hostKey.ID, printed); err != nil || len(got) != 1 || !got[0].Compared.Match {
		t.Fatalf("the machine prints %s, and the console has seen %s: %v", printed, hostKey.Fingerprint, err)
	}
	_, err = s.HostKeys.ApproveFirst(ctx, p, core.FirstApproval{Keys: []core.SeenKey{{ID: hostKey.ID, Fingerprint: hostKey.Fingerprint}}})
	ok(err)

	access := func() core.AccessResult {
		t.Helper()
		result, err := s.Machines.CheckAccess(ctx, p, m.ID)
		ok(err)
		return result
	}
	if a := access(); a.ErrorKind != core.ErrorLogin {
		t.Errorf("before the commands: %+v", a)
	}
	setup, err := core.NewAccountSetup(m, key)
	ok(err)
	commands := setup.Systems[0].Commands[:2]
	if system == "alpine" {
		commands = setup.Systems[1].Commands
	}
	for _, c := range commands {
		inside(c.Text)
	}
	if a := access(); a.Error != "" || a.FactsSummary == nil || len(a.FactsSummary.Facts) == 0 {
		t.Errorf("after the commands: %+v", a)
	} else {
		t.Logf("read: %v, not read: %v", a.FactsSummary.Facts, a.Unknown)
	}

	// The machine gets another host key. Nobody logs in until an admin has
	// decided, and then it is the same machine.
	docker("exec", name, "sh", "-c", "rm /etc/ssh/ssh_host_* && ssh-keygen -A && kill -HUP 1")
	time.Sleep(time.Second)
	if a := access(); a.ErrorKind != core.ErrorHostKey {
		t.Errorf("with another host key: %+v", a)
	}
	waiting, err := s.HostKeys.Waiting(ctx, p, core.Page{})
	ok(err)
	if len(waiting.Items) != 1 {
		t.Fatalf("%d keys wait", len(waiting.Items))
	}
	k := waiting.Items[0]
	if _, err := s.HostKeys.ApproveChanged(ctx, p, k.ID, core.ChangedKey{Fingerprint: k.Fingerprint, History: core.HistoryKeep, Reason: "new keys in a test"}); err != nil {
		t.Fatal(err)
	}
	if a := access(); a.Error != "" {
		t.Errorf("after the approval: %+v", a)
	}
}
