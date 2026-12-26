package collect

import (
	"strings"
	"testing"

	"provaset/internal/model"
)

// A configuration can be on a file system that is not there in an offline
// scan: a link leads to nothing, or an empty file stands in its place. Neither
// says that nothing is set.
func TestFilesOnAnotherFileSystem(t *testing.T) {
	kv := func(p string) model.FactRequest {
		return model.FactRequest{Fact: model.FactKV, Path: p, Format: model.KVEquals}
	}
	files := map[string]string{
		"/etc/os-release": "ID=debian\n", "/etc/app/link.conf": "-> /mnt/app.conf", "/etc/linked": "-> /mnt/dir", "/etc/app/empty.conf": "", "/etc/app/comment.conf": "# nothing\n",
		"/etc/samba/smb.conf": "", "/etc/nginx/nginx.conf": "events {}\nhttp { include conf.d/*.conf; }\n", "/etc/nginx/conf.d/a.conf": "", "/etc/ssh/sshd_config": "",
	}
	reqs := []model.FactRequest{kv("/etc/app/link.conf"), kv("/etc/linked/x.conf"), kv("/etc/app/empty.conf"), kv("/etc/app/comment.conf"), kv("/etc/app/none.conf"),
		confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "global/server role"), nginxReq, sshdReq}
	for _, c := range []struct {
		name          string
		facts         *model.Facts
		known, absent string
	}{
		{"offline", collectOK(t, openTree(t, writeTree(t, files)), reqs...), "kv./etc/app/comment.conf kv./etc/app/none.conf",
			"kv./etc/app/link.conf kv./etc/linked/x.conf kv./etc/app/empty.conf ini./etc/samba/smb.conf nginx sshd"},
		{"live", collectOK(t, liveTree(t, writeTree(t, files), nil), reqs...), "kv./etc/app/comment.conf kv./etc/app/none.conf kv./etc/app/empty.conf ini./etc/samba/smb.conf nginx sshd",
			"kv./etc/app/link.conf kv./etc/linked/x.conf"},
	} {
		for _, p := range strings.Fields(c.known) {
			if reason := reasonOf(c.facts, p); reason != "" {
				t.Errorf("%s: %s is unknown: %s", c.name, p, reason)
			}
		}
		for _, p := range strings.Fields(c.absent) {
			if reasonOf(c.facts, p) == "" {
				t.Errorf("%s: %s is known", c.name, p)
			}
		}
	}
}

// Samba has no comment behind a value. A new one refuses the file, and an old
// one leaves the line out, so nothing else in the file can be relied on.
func TestSambaCommentBehindAValue(t *testing.T) {
	for line, known := range map[string]bool{
		"load printers = no":                   true,
		"load printers = no # why":             false,
		"load printers = \"no\"":               false,
		"server schannel = yes ; why":          false,
		"comment = a # b":                      true,
		"server string = \"quoted\" # is text": true,
	} {
		facts := collectOK(t, openTree(t, writeTree(t, map[string]string{"/etc/os-release": "ID=debian\n",
			"/etc/samba/smb.conf": "[global]\n" + line + "\nserver role = standalone\n"})), confReq(model.FactIni, "/etc/samba/smb.conf", model.IniSamba, "global/server role"))
		if _, got := facts.Ini["/etc/samba/smb.conf"]; got != known {
			t.Errorf("%q: known %v, want %v: %v", line, got, known, facts.Unknown)
		}
	}
}
