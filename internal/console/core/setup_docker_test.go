package core_test

import (
	"context"
	"crypto"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/collect"
	"provaset/internal/console/core"
)

// container is a fresh system with a real sshd.
type container struct {
	t      *testing.T
	name   string
	system string // debian, rocky, alpine
	addr   string
}

func startContainer(t *testing.T, system, image string) *container {
	t.Helper()
	c := &container{t: t, name: "provaset-identity-" + core.NewID()[:8] + "-" + system, system: system}
	docker := func(args ...string) string {
		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// A network of its own, so that nothing else is on it.
	docker("network", "create", c.name)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", c.name).Run() })
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", c.name).Run() })
	docker("run", "-d", "--name", c.name, "--network", c.name, image)
	c.addr = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c.name)
	for range 100 {
		if _, err := c.try("root", "ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub && grep -q :0016 /proc/net/tcp"); err == nil {
			return c
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("sshd does not run")
	return nil
}

func (c *container) try(user, script string) (string, error) {
	out, err := exec.Command("docker", "exec", "-u", user, c.name, "sh", "-c", script).CombinedOutput()
	return string(out), err
}

func (c *container) root(script string) string {
	c.t.Helper()
	out, err := c.try("root", script)
	if err != nil {
		c.t.Fatalf("%s: %v: %s", script, err, out)
	}
	return out
}

// paste runs commands as the person does: with sudo as an ordinary user, or on
// Alpine as root.
func (c *container) paste(text string) string {
	c.t.Helper()
	c.t.Logf("%s$ %s", c.system, strings.ReplaceAll(text, "\n", "\n    "))
	user := "admin"
	if c.system == "alpine" {
		user = "root"
	}
	out, err := c.try(user, text)
	if err != nil {
		out += "\n" + err.Error()
	}
	return out
}

func commandsFor(s core.AccountSetup, system string) core.SystemCommands {
	if system == "alpine" {
		return s.Systems[1]
	}
	return s.Systems[0]
}

// login connects the way the engine does: with the key from Use, the host key
// checked by Verify, and the address checked by the dialer.
func (v *inventory) login(m core.Machine) (*ssh.Client, error) {
	engine := core.System("engine")
	var client *ssh.Client
	err := v.credentials.Use(bg, engine, v.reload(m).CredentialID, func(private, passphrase []byte) error {
		signer, err := ssh.ParsePrivateKey(private)
		if err != nil {
			return err
		}
		host := strings.TrimPrefix(m.Target, "ssh://"+m.Account()+"@")
		conn, err := core.NewDialer(testNetworks).DialContext(bg, "tcp", host)
		if err != nil {
			return err
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(conn, host, &ssh.ClientConfig{
			User: m.Account(), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				return v.hostKeys.Verify(bg, engine, m.ID, key.Type(), key.Marshal())
			},
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		})
		if err != nil {
			conn.Close()
			return err
		}
		client = ssh.NewClient(c, chans, reqs)
		return nil
	})
	return client, err
}

func run(t *testing.T, c *ssh.Client, command string) (string, error) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out, err := s.CombinedOutput(command)
	return string(out), err
}

// TestSetupCommands needs Docker: see testdata/targets/README.md.
func TestSetupCommands(t *testing.T) {
	images := os.Getenv("PROVASET_TARGETS")
	if images == "" {
		t.Skip("PROVASET_TARGETS is not set. testdata/targets/README.md says how to run this test")
	}
	for pair := range strings.SplitSeq(images, ",") {
		system, image, _ := strings.Cut(pair, "=")
		t.Run(system, func(t *testing.T) { testSetupCommands(t, system, image) })
	}
}

func testSetupCommands(t *testing.T, system, image string) {
	c := startContainer(t, system, image)
	v := newInventory(t)
	// The name of the key tries to break out of the command.
	key := v.key("fleet'; touch /tmp/owned; echo '$(touch /tmp/owned)`touch /tmp/owned`")
	m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: "web-01'; touch /tmp/owned #", Address: c.addr, CredentialID: key.ID})
	no(t, err)
	v.engine.access = func(core.Machine) (core.AccessResult, error) { return core.AccessResult{}, errors.New("not used") }

	// The host key: fetched, not trusted, compared with what the machine
	// prints, approved.
	fetch := func() ssh.PublicKey {
		var shown ssh.PublicKey
		stop := errors.New("seen")
		_, err := ssh.Dial("tcp", c.addr+":22", &ssh.ClientConfig{User: "x", HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { shown = k; return stop }})
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
		return shown
	}
	if _, err := v.login(m); !errors.Is(err, core.ErrHostKeyNotApproved) {
		t.Fatalf("before the approval: %v", err)
	}
	hostKey := v.fetched(m, fetch())
	compared, err := v.hostKeys.Compare(bg, operator, hostKey.ID, c.root("ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub"))
	no(t, err)
	if len(compared) != 1 || !compared[0].Compared.Match {
		t.Fatalf("the comparison says %+v", compared)
	}
	_, err = v.hostKeys.ApproveFirst(bg, operator, core.FirstApproval{Keys: []core.SeenKey{{ID: hostKey.ID, Fingerprint: hostKey.Fingerprint}}})
	no(t, err)
	if _, err := v.login(m); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("before the commands: %v", err)
	}

	setup, err := core.NewAccountSetup(v.reload(m), key)
	no(t, err)
	commands := commandsFor(setup, system)
	if system != "alpine" {
		// A hardened system lets every password run out.
		c.root("sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs")
	}
	install := func() {
		t.Helper()
		for _, step := range commands.Commands {
			if strings.Contains(step.Text, "restorecon") && system != "rocky" {
				continue
			}
			t.Logf("%s", c.paste(step.Text))
		}
	}
	install()
	client, err := v.login(m)
	if err != nil {
		t.Fatalf("the login fails after the commands: %v\n%s", err, c.root("ls -laR /home/provaset; grep provaset /etc/passwd /etc/shadow"))
	}
	defer client.Close()
	if out, err := run(t, client, "id -un && cat /etc/os-release"); err != nil || !strings.HasPrefix(out, "provaset\n") || !strings.Contains(strings.ToLower(out), system) {
		t.Errorf("the account reads: %q, %v", out, err)
	}
	if out, err := c.try("root", "ls /tmp/owned"); err == nil {
		t.Errorf("a name ran as a command: %s", out)
	}

	// What "restrict" switches off.
	s, err := client.NewSession()
	no(t, err)
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("the account gets a terminal")
	}
	for name, payload := range map[string][]byte{"x11-req": ssh.Marshal(struct {
		Single           bool
		Protocol, Cookie string
		Screen           uint32
	}{false, "MIT-MAGIC-COOKIE-1", strings.Repeat("0", 32), 0}), "auth-agent-req@openssh.com": nil} {
		if ok, err := s.SendRequest(name, true, payload); ok || err != nil {
			t.Errorf("%s: %v, %v", name, ok, err)
		}
	}
	s.Close()
	if conn, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
		conn.Close()
		t.Error("the account forwards a port")
	}
	if ln, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		ln.Close()
		t.Error("the account listens on a port of the machine")
	}

	// What the account cannot do about it.
	for _, attempt := range []string{
		"echo x >> ~/.ssh/authorized_keys", "rm -f ~/.ssh/authorized_keys", "mv ~/.ssh ~/.old", "ln -s /etc ~/x", "mkdir ~/.ssh/y", "touch ~/.profile",
		"sudo -n true", "cat /etc/shadow", "chmod 777 ~",
	} {
		if out, err := run(t, client, attempt); err == nil {
			t.Errorf("the account can run %q: %s", attempt, out)
		}
	}
	if shadow := c.root("grep ^provaset: /etc/shadow"); !strings.HasPrefix(shadow, "provaset:*:") {
		t.Errorf("the password is %q", shadow)
	}
	if system != "alpine" {
		// Years later the account still works.
		c.root("chage --lastday 2020-01-01 provaset")
		if again, err := v.login(m); err != nil {
			t.Errorf("the account has run out: %v", err)
		} else if out, err := run(t, again, "true"); err != nil {
			t.Errorf("the account has run out: %s, %v", out, err)
		} else {
			again.Close()
		}
	}

	// The same with the transport of the scanner.
	err = v.credentials.Use(bg, core.System("engine"), key.ID, func(private, _ []byte) error {
		raw, err := ssh.ParseRawPrivateKey(private)
		if err != nil {
			return err
		}
		tr, err := collect.Open(m.Target, collect.OpenOptions{SSHSigner: signerOf(raw), Dial: core.NewDialer(testNetworks).DialContext, SSHHostKeyTypes: []string{hostKey.Type},
			SSHHostKey: func(ctx context.Context, _, keyType string, key []byte) error {
				return v.hostKeys.Verify(ctx, core.System("engine"), m.ID, keyType, key)
			}})
		if err != nil {
			return err
		}
		defer tr.Close()
		data, err := tr.ReadFile(bg, "/etc/os-release", 1<<16)
		if err != nil || len(data) == 0 {
			t.Errorf("the scanner reads %d bytes: %v", len(data), err)
		}
		return nil
	})
	no(t, err)

	// Once more, and then with another key: the first one stops working.
	install()
	again, err := v.login(m)
	no(t, err)
	again.Close()
	second := v.key("fleet-2027")
	setup, err = core.NewAccountSetup(v.reload(m), second)
	no(t, err)
	commands = commandsFor(setup, system)
	install()
	if _, err := v.login(m); err == nil {
		t.Error("the replaced key still works")
	}
	_, err = v.machines.Update(bg, operator, m.ID, core.MachineChange{CredentialID: &second.ID})
	no(t, err)
	again, err = v.login(m)
	no(t, err)
	again.Close()

	if system == "rocky" {
		again, err := v.login(m)
		no(t, err)
		defer again.Close()
		if out, err := run(t, again, "cat /etc/ssh/sshd_config"); err == nil {
			t.Errorf("the account reads sshd_config before anybody has allowed it: %d bytes", len(out))
		}
		steps, err := core.ReadSSHDConfig("provaset")
		no(t, err)
		for _, s := range steps {
			t.Log(c.paste(s.Text))
		}
		if out, err := run(t, again, "cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf"); err != nil || !strings.Contains(out, "AuthorizedKeysFile") {
			t.Errorf("the account does not read sshd_config: %v", err)
		}
		if _, err := run(t, again, "echo x >> /etc/ssh/sshd_config"); err == nil {
			t.Error("the account writes sshd_config")
		}
	}

	testExistingAccount(t, c, second)

	// And away again.
	t.Log(c.paste(commands.Remove[0].Text))
	if out, err := c.try("root", "ls -d /home/provaset || id provaset"); err == nil {
		t.Errorf("something is left: %s", out)
	}
	if _, err := v.login(m); err == nil {
		t.Error("the login works after the account was removed")
	}
}

// testExistingAccount: somebody has chosen the name of an account that belongs
// to a person, and this person is hostile.
func testExistingAccount(t *testing.T, c *container, key core.Credential) {
	add := "useradd --create-home --shell /bin/sh eve"
	if c.system == "alpine" {
		add = "adduser -D -s /bin/sh eve"
	}
	c.root(add + " && mkdir -p /root/.ssh && echo untouched > /root/.ssh/authorized_keys && echo secret > /root/secret && chmod 600 /root/secret")
	c.root("su eve -c 'mkdir -p ~/.ssh && ln -s /root/secret ~/.ssh/authorized_keys'")
	look := func() string {
		return c.root("ls -ld /home/eve /home/eve/.ssh /root /root/.ssh; ls -l /home/eve/.ssh /root/.ssh /root/secret; cat /root/secret /root/.ssh/authorized_keys; grep ^eve: /etc/passwd /etc/shadow")
	}
	before := look()
	setup, err := core.SetupFor("eve", key)
	no(t, err)
	commands := commandsFor(setup, c.system)
	for _, step := range commands.Commands[:2] {
		out := c.paste(step.Text)
		t.Log(out)
		if strings.Contains(step.Text, "authorized_keys") && !strings.Contains(out, "The key was not installed") {
			t.Errorf("the person is not told: %s", out)
		}
	}
	if after := look(); after != before {
		t.Errorf("the commands have changed an account of somebody else:\n%s\n%s", before, after)
	}
	// The account itself can add the key.
	if out, err := c.try("eve", "export HOME=/home/eve; rm ~/.ssh/authorized_keys; "+setup.Existing[0].Text); err != nil {
		t.Errorf("%v: %s", err, out)
	}
	if got := c.root("cat /home/eve/.ssh/authorized_keys"); got != setup.KeyLine+"\n" {
		t.Errorf("the key file has %q", got)
	}
}

func signerOf(raw any) crypto.Signer {
	return raw.(crypto.Signer)
}

// TestSetupScript runs the one file for many machines on a fresh system of each kind, twice, and
// then on one where the home directory belongs to somebody else. It needs Docker as above.
func TestSetupScript(t *testing.T) {
	images := os.Getenv("PROVASET_TARGETS")
	if images == "" {
		t.Skip("PROVASET_TARGETS is not set. testdata/targets/README.md says how to run this test")
	}
	for pair := range strings.SplitSeq(images, ",") {
		system, image, _ := strings.Cut(pair, "=")
		t.Run(system, func(t *testing.T) {
			for _, account := range []string{"provaset", "root"} {
				c := startContainer(t, system, image)
				v := newInventory(t)
				key := v.key("fleet'; touch /tmp/owned")
				m, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessSSH, Name: "web-01", Address: c.addr, User: account, CredentialID: key.ID})
				no(t, err)
				var shown ssh.PublicKey
				stop := errors.New("seen")
				if _, err := ssh.Dial("tcp", c.addr+":22", &ssh.ClientConfig{User: "x", HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { shown = k; return stop }}); !errors.Is(err, stop) {
					t.Fatal(err)
				}
				v.approve(v.fetched(m, shown))
				setup, err := core.NewAccountSetup(v.reload(m), key)
				no(t, err)
				file := setup.Script()
				put := exec.Command("docker", "exec", "-i", "-u", "root", c.name, "sh", "-c", "cat > /tmp/provaset-login.sh")
				put.Stdin = strings.NewReader(file)
				if out, err := put.CombinedOutput(); err != nil {
					t.Fatalf("%v: %s", err, out)
				}
				if out, err := c.try("nobody", "sh /tmp/provaset-login.sh"); err == nil || !strings.Contains(out, "Run this as root") {
					t.Errorf("without rights: %v, %s", err, out)
				}
				for range 2 {
					t.Logf("%s$ %s", system, c.root("sh /tmp/provaset-login.sh"))
					client, err := v.login(m)
					if err != nil {
						t.Fatalf("the login as %s fails after the file: %v", account, err)
					}
					if out, err := run(t, client, "id -un"); err != nil || out != account+"\n" {
						t.Errorf("the account: %q, %v", out, err)
					}
					client.Close()
				}
				if n := strings.TrimSpace(c.root("grep -c provaset-fleet " + setup.KeyFile)); n != "1" {
					t.Errorf("the key is there %s times", n)
				}
				if out, err := c.try("root", "ls /tmp/owned"); err == nil {
					t.Errorf("a name ran as a command: %s", out)
				}
				if account == "root" {
					continue
				}
				c.root("chown nobody /home/provaset")
				if out, err := c.try("root", "sh /tmp/provaset-login.sh"); err == nil || !strings.Contains(out, "belongs to somebody else") {
					t.Errorf("a directory of somebody else: %v, %s", err, out)
				}
			}
		})
	}
}
