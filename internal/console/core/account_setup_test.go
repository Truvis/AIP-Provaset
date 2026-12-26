package core_test

import (
	"strings"
	"testing"

	"provaset/internal/console/core"
)

// The commands themselves are tried on real systems in TestSetupCommands.
// This test is about what can get into them.
func TestSetupText(t *testing.T) {
	v := newInventory(t)
	for name, comment := range map[string]string{
		"fleet":                     "provaset-fleet",
		"Fleet 2027":                "provaset-Fleet-2027",
		"a'; rm -rf / #":            "provaset-a-rm-rf",
		"$(id)`id`":                 "provaset-id-id",
		"\"$HOME\\":                 "provaset-HOME",
		"ключ":                      "provaset",
		"--":                        "provaset",
		strings.Repeat("long ", 19): "provaset-" + strings.TrimRight(strings.Repeat("long-", 12), "-"),
	} {
		key := v.key(name)
		if !strings.HasSuffix(key.PublicKey, " "+comment) {
			t.Errorf("%q: the line ends in %q, want %q", name, key.PublicKey, comment)
		}
		s, err := core.SetupFor("provaset", key)
		no(t, err)
		if s.KeyLine != "restrict "+key.PublicKey || s.KeyFile != "/home/provaset/.ssh/authorized_keys" || s.Root {
			t.Errorf("%+v", s)
		}
		for _, sys := range s.Systems {
			for _, c := range append(sys.Commands, sys.Remove...) {
				if strings.ContainsAny(c.Text, "`$\"\\") || strings.Count(c.Text, "'")%2 != 0 || c.About == "" {
					t.Errorf("%s: %s", name, c.Text)
				}
			}
			if !strings.Contains(sys.Commands[1].Text, "echo 'restrict ssh-ed25519 ") {
				t.Errorf("the key has no restrict: %s", sys.Commands[1].Text)
			}
		}
	}
	key := v.key("other")
	// Whatever the database says.
	for _, account := range []string{"", "a b", "a;id", "-x", "a'b", "a\nb", "../x", "a/b", "$x"} {
		if _, err := core.SetupFor(account, key); err == nil {
			t.Errorf("commands are made for the account %q", account)
		}
		if _, err := core.ReadSSHDConfig(account); err == nil {
			t.Errorf("commands are made for the account %q", account)
		}
	}
	for _, line := range []string{"", "ssh-ed25519", "ssh-ed25519 AAAA", "ssh-ed25519 AAAA x' | sh #", "command=\"x\" ssh-ed25519 AAAA x", "ssh-ed25519 AAAA x\nssh-ed25519 BBBB y", "ssh-dss AAAA x"} {
		bad := key
		bad.PublicKey = line
		if _, err := core.SetupFor("provaset", bad); err == nil {
			t.Errorf("commands are made for the key %q", line)
		}
	}
	root, err := core.SetupFor("root", key)
	no(t, err)
	if !root.Root || len(root.Systems) != 0 || len(root.Existing) != 1 || root.KeyFile != "/root/.ssh/authorized_keys" {
		t.Errorf("root: %+v", root)
	}
	m := v.add("x'; id #", "10.0.0.1")
	s, err := core.NewAccountSetup(m, key)
	no(t, err)
	for _, sys := range s.Systems {
		for _, c := range sys.Commands {
			if strings.Contains(c.Text, "id #") {
				t.Errorf("the name of the machine is in the command: %s", c.Text)
			}
		}
	}
	web, err := v.machines.Create(bg, operator, core.NewMachine{Kind: core.AccessWeb, URL: "https://10.0.0.1"})
	no(t, err)
	_, err = core.NewAccountSetup(web, key)
	wantError(t, err, core.CodeConflict)
}
