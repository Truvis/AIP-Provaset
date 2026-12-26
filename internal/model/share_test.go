package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// Nothing that somebody wrote as a value of a setting is left, and what a reader needs is.
func TestLeaveOutValues(t *testing.T) {
	const mark = "MARK"
	place := func(value, context string) []Setting {
		return []Setting{{Value: value, Args: []string{value, "on"}, Context: context}}
	}
	settings := func() Settings { return Settings{"a": place(mark, "main")} }
	f := &Facts{
		Nginx: &NginxFact{Version: "1.22.1", Directives: []NginxDirective{
			{Name: "proxy_set_header", Args: []string{"X-Vault", mark}, Context: "http/server/location", Block: 3},
			{Name: mark, Args: []string{"1"}, Context: "http/map"}, {Name: "mp4", Args: []string{}, Context: "http/server"}, {Name: "server_tokens", Args: []string{"off"}, Context: "http"}}},
		SSHD:       map[string]string{"permitrootlogin": "no", "versionaddendum": mark},
		KV:         map[string]map[string][]string{"/etc/app.conf": {"token2": {mark}, "enabled": {"yes"}, "x": {KVAmbiguous}, "* * curl -u u:" + mark + " https://h": {}}},
		Ini:        map[string]Settings{"/etc/samba/smb.conf": {"*/path": place("/srv/"+mark, mark), "global/workgroup": place(mark, "global")}},
		Directives: map[string]Settings{"/etc/redis/redis.conf": settings()}, XMLConf: map[string]Settings{"/x": settings()}, JSONConf: map[string]Settings{"/x": settings()}, YAMLConf: map[string]Settings{"/x": settings()},
		HTTPD:     &HTTPDFact{Directives: Settings{"location": place(mark, "VirtualHost/Location "+mark)}},
		PHP:       &PHPFact{SAPIs: []PHPSAPI{{Settings: settings()}}},
		Instances: map[string][]Instance{"sshd": {{Start: StartSystemd, Name: "ssh.service", Args: []string{"-D", "-o", "Banner=" + mark, "--token=" + mark}, Config: []string{"/etc/ssh/sshd_config"}, Settings: settings()}}},
	}
	if f.LeftOut() {
		t.Error("nothing was left out yet")
	}
	f.LeaveOutValues()
	if !f.LeftOut() {
		t.Error("nobody can tell that the values were left out")
	}
	out, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(out), mark); i >= 0 {
		t.Errorf("a value is left: %s", out[max(0, i-150):min(len(out), i+30)])
	}
	for _, want := range []string{`"proxy_set_header"`, `"http/server/location"`, `"mp4"`, `"off"`, `"permitrootlogin":"no"`, `"versionaddendum"`, `"token2"`, `"yes"`, `"/etc/ssh/sshd_config"`, `"-D","-o"`, `"context":"global"`, `"1.22.1"`, "VirtualHost/Location"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("%s is gone: %s", want, out)
		}
	}
	new(Facts).LeaveOutValues() // nothing to leave out
}
