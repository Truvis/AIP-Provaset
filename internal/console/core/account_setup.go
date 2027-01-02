package core

import (
	"net/url"
	"regexp"
	"strings"
)

// AccountSetup is what a person runs on a machine so that the console can log
// in: the commands of step 2 of "Add a machine" (CONSOLE.md section 6).
//
// The account is made so that it can do as little as possible, also when
// somebody steals the key:
//
//   - It has no password, and "*" in place of one. "!" would lock the account,
//     and then an sshd without PAM refuses the key too.
//   - The key has the option "restrict", which switches off forwarding of
//     ports, agent and X11, terminals and ~/.ssh/rc.
//   - Its home directory and the key file belong to root. The account cannot
//     take "restrict" away, add another key, or put a link in the place of the
//     file and wait until root runs the commands once more.
//   - An account that exists already is not touched: when the home directory
//     belongs to somebody else, the commands stop before they change anything.
//
// The account name and the key are the only text that is filled in. Both are
// checked again here, whatever the database says, so that nothing in them can
// end a quotation or begin a command.
type AccountSetup struct {
	Account string `json:"account"`
	// Root is true for the account root. There is nothing to create then, and
	// what the account cannot do is a promise of the console and no longer one
	// of the machine.
	Root bool `json:"root"`
	// KeyLine is the line for authorized_keys, with "restrict" in front.
	KeyLine string `json:"key_line"`
	KeyFile string `json:"key_file"`
	// Systems has the commands for a new account, by kind of system. It is
	// empty for root.
	Systems []SystemCommands `json:"systems"`
	// Existing adds the key to an account that is there already. The account
	// itself runs it, so it needs no other right.
	Existing []Command `json:"existing"`
}

// SystemCommands are commands for one kind of system.
type SystemCommands struct {
	System   string    `json:"system"`
	Commands []Command `json:"commands"`
	// Remove takes the account away again.
	Remove []Command `json:"remove"`
}

// Command is one step: a sentence about it, and the text to copy.
type Command struct {
	About string `json:"about"`
	Text  string `json:"text"`
}

// keyLineForm is what a stored public key looks like: type, key and a comment
// without any sign that means something to a shell.
var keyLineForm = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,2} [A-Za-z0-9._-]{1,100}$`)

// Account returns the account name of an SSH machine, "" for other ones.
func (m Machine) Account() string {
	if m.Kind != AccessSSH {
		return ""
	}
	u, err := url.Parse(m.Target)
	if err != nil {
		return ""
	}
	return u.User.Username()
}

// NewAccountSetup makes the commands for a machine and the key that it uses.
func NewAccountSetup(m Machine, c Credential) (AccountSetup, error) {
	account := m.Account()
	if account == "" {
		return AccountSetup{}, Conflictf("%s is not reached over SSH, so it needs no account.", m.Name)
	}
	if m.Windows() {
		return AccountSetup{}, Conflictf("%s is a Windows machine. One script sets it up, and there are no commands for it.", m.Name)
	}
	return SetupFor(account, c)
}

// SetupFor makes the commands for an account and a key.
func SetupFor(account string, c Credential) (AccountSetup, error) {
	if err := checkAccount(account); err != nil {
		return AccountSetup{}, err
	}
	if !keyLineForm.MatchString(c.PublicKey) {
		return AccountSetup{}, Conflictf("The public half of the key %s cannot be shown as a command.", c.Name)
	}
	home := "/home/" + account
	if account == "root" {
		home = "/root"
	}
	s := AccountSetup{Account: account, Root: account == "root", KeyLine: "restrict " + c.PublicKey, KeyFile: home + "/.ssh/authorized_keys"}
	s.Existing = []Command{{
		About: "Add the key to the keys of the account. Run it as " + account + ".",
		Text: lines(
			"mkdir -p ~/.ssh && chmod 700 ~/.ssh &&",
			"echo '"+s.KeyLine+"' >> ~/.ssh/authorized_keys &&",
			"chmod 600 ~/.ssh/authorized_keys"),
	}}
	if s.Root {
		return s, nil
	}
	s.Systems = []SystemCommands{
		{
			System: "Debian, Ubuntu, Red Hat, Rocky, Alma and SUSE, as a user who may use sudo",
			Commands: []Command{
				{
					About: "Create the account. The star means that no password fits, so only the key can log in.",
					Text: lines(
						"sudo useradd --no-create-home --home-dir "+home+" --shell /bin/sh --key PASS_MAX_DAYS=-1 "+account+" &&",
						"sudo usermod --password '*' "+account),
				},
				{
					About: "Install the public key. The directory belongs to root, so that not even the account can change it.",
					Text:  installKey("sudo ", home, s.KeyLine),
				},
				{
					About: "Only on Red Hat, Rocky and Alma: let the system label the new files.",
					Text:  "sudo restorecon -R " + home,
				},
			},
			Remove: []Command{{
				About: "Run it when nothing else uses the account.",
				Text:  "sudo userdel " + account + " && sudo rm -r " + home,
			}},
		},
		{
			System: "Alpine, as root",
			Commands: []Command{
				{
					About: "Create the account. The star means that no password fits, so only the key can log in.",
					Text: lines(
						"adduser -D -H -h "+home+" -s /bin/sh "+account+" &&",
						"echo '"+account+":*' | chpasswd -e"),
				},
				{
					About: "Install the public key. The directory belongs to root, so that not even the account can change it.",
					Text:  installKey("", home, s.KeyLine),
				},
			},
			Remove: []Command{{
				About: "Run it when nothing else uses the account.",
				Text:  "deluser " + account + " && rm -r " + home,
			}},
		},
	}
	return s, nil
}

// installKey can run again, also with another key. It changes nothing in a
// home directory that does not belong to root.
func installKey(sudo, home, keyLine string) string {
	file := home + "/.ssh/authorized_keys"
	return lines(
		sudo+"test ! -e "+home+" -o -O "+home+" &&",
		sudo+"install -d -m 755 -o root -g root "+home+" "+home+"/.ssh &&",
		"echo '"+keyLine+"' | "+sudo+"tee "+file+" &&",
		sudo+"chmod 644 "+file+" ||",
		"echo 'The key was not installed. Does "+home+" belong to somebody else?'")
}

// ReadSSHDConfig lets the account read the settings of the ssh server on
// systems where only root may, which are those of the Red Hat family. It gives
// the account nothing else.
func ReadSSHDConfig(account string) ([]Command, error) {
	if err := checkAccount(account); err != nil {
		return nil, err
	}
	return []Command{
		{About: "Let the account read the settings of the ssh server.", Text: "sudo setfacl -m u:" + account + ":r /etc/ssh/sshd_config"},
		{About: "The same for the directory next to it. RHEL 7 does not have it.", Text: "sudo setfacl -R -m u:" + account + ":rX /etc/ssh/sshd_config.d"},
	}, nil
}

func lines(s ...string) string { return strings.Join(s, "\n") }
