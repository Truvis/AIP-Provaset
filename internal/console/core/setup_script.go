package core

import "strings"

// Script is the whole set-up of a machine as one file, for somebody who has many machines and
// runs the same file on each. It does what the commands of Systems do, finds out by itself which
// system it is on, and can run again. Like them it changes nothing in a home directory that
// belongs to somebody else.
//
// The account and the key were checked by SetupFor: nothing in them can end a quotation.
func (s AccountSetup) Script() string {
	if s.Root {
		return lines("#!/bin/sh",
			"# Lets Provaset log in to this machine as root, with a key. Run it on every machine of the list.",
			"set -e",
			"key='"+s.KeyLine+"'",
			"file="+s.KeyFile,
			"if [ \"$(id -u)\" != 0 ]; then echo \"Run this as root: sudo sh $0\"; exit 1; fi",
			"mkdir -p /root/.ssh",
			"chmod 700 /root/.ssh",
			"touch \"$file\"",
			"chmod 600 \"$file\"",
			"grep -qxF \"$key\" \"$file\" || echo \"$key\" >> \"$file\"",
			"echo \"Provaset can log in to $(uname -n) as root.\"", "")
	}
	home := strings.TrimSuffix(s.KeyFile, "/.ssh/authorized_keys")
	return lines("#!/bin/sh",
		"# Lets Provaset log in to this machine with a key. Run it on every machine of the list.",
		"# It makes the user "+s.Account+" without a password. Provaset only reads.",
		"set -e",
		"user="+s.Account,
		"home="+home,
		"key='"+s.KeyLine+"'",
		"if [ \"$(id -u)\" != 0 ]; then echo \"Run this as root: sudo sh $0\"; exit 1; fi",
		"if [ -e \"$home\" ] && [ ! -O \"$home\" ]; then echo \"Nothing was changed: $home belongs to somebody else.\"; exit 1; fi",
		"if id \"$user\" >/dev/null 2>&1; then",
		"  echo \"The user $user is there already.\"",
		"elif command -v useradd >/dev/null 2>&1; then",
		"  useradd --no-create-home --home-dir \"$home\" --shell /bin/sh --key PASS_MAX_DAYS=-1 \"$user\"",
		"  usermod --password '*' \"$user\"",
		"else", // Alpine
		"  adduser -D -H -h \"$home\" -s /bin/sh \"$user\"",
		"  echo \"$user:*\" | chpasswd -e",
		"fi",
		"install -d -m 755 -o root -g root \"$home\" \"$home/.ssh\"",
		"echo \"$key\" > \"$home/.ssh/authorized_keys\"",
		"chmod 644 \"$home/.ssh/authorized_keys\"",
		"if command -v restorecon >/dev/null 2>&1; then restorecon -R \"$home\"; fi", // Red Hat and its relatives
		"echo \"Provaset can log in to $(uname -n) as $user.\"", "")
}
