package collect

import (
	"errors"
	"reflect"
	"testing"

	"provaset/internal/model"
)

// More than one program of a product can be on a target: a hand-built nginx
// next to the package of the distribution. Every one is asked, and when one gives
// no version, that of the product is not known either.
func TestOtherProgramsOfAProduct(t *testing.T) {
	const osRelease = "ID=debian\nVERSION_ID=\"12\"\n"
	says := func(version string) fakeCmd { return fakeCmd{stderr: "nginx version: nginx/" + version + "\n"} }
	cases := []struct {
		name    string
		files   map[string]string
		cmds    map[string]fakeCmd
		want    model.ProductFact
		unknown string // reason of product.nginx.others
	}{
		{"one program under two names of one directory",
			map[string]string{"usr/sbin/nginx": "ELF", "sbin": "-> usr/sbin"},
			map[string]fakeCmd{"nginx -v": says("1.22.1")}, model.ProductFact{Version: "1.22.1"}, ""},
		{"a build in /usr/local/nginx next to the package",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/nginx/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.22.1"), "/usr/sbin/nginx -v": says("1.22.1"), "/usr/local/nginx/sbin/nginx -v": says("1.28.3")},
			model.ProductFact{Version: "1.22.1", Others: []string{"1.28.3"}}, ""},
		{"another build comes first in the search order",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.30.9"), "/usr/local/sbin/nginx -v": says("1.30.9"), "/usr/sbin/nginx -v": says("1.28.3")},
			model.ProductFact{Version: "1.30.9", Others: []string{"1.28.3"}}, ""},
		{"two builds of one version",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.28.3"), "/usr/local/sbin/nginx -v": says("1.28.3"), "/usr/sbin/nginx -v": says("1.28.3")},
			model.ProductFact{Version: "1.28.3"}, ""},
		{"the second program does not run",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.30.9"), "/usr/local/sbin/nginx -v": says("1.30.9"), "/usr/sbin/nginx -v": {err: errors.New("exec format error")}},
			model.ProductFact{}, "/usr/sbin/nginx -v: exec format error"},
		{"the second program prints something else",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.30.9"), "/usr/local/sbin/nginx -v": says("1.30.9"), "/usr/sbin/nginx -v": {stdout: "hello"}},
			model.ProductFact{}, "printed no version"},
		{"a compatible product next to it has its own numbers",
			map[string]string{"usr/sbin/nginx": "ELF", "usr/local/sbin/nginx": "ELF"},
			map[string]fakeCmd{"nginx -v": says("1.30.9"), "/usr/local/sbin/nginx -v": says("1.30.9"), "/usr/sbin/nginx -v": {stderr: "nginx version: openresty/1.21.4.1\n"}},
			model.ProductFact{Version: "1.30.9"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.files["etc/os-release"] = osRelease
			facts := collectOK(t, liveTree(t, writeTree(t, c.files), c.cmds), productReq(model.ProductNginx))
			if got := facts.Product[model.ProductNginx]; !reflect.DeepEqual(got, c.want) {
				t.Errorf("product = %+v, want %+v", got, c.want)
			}
			if c.unknown == "" {
				wantKnown(t, facts, model.UnknownProductOthers(model.ProductNginx))
			} else {
				wantUnknown(t, facts, model.UnknownProductOthers(model.ProductNginx), c.unknown)
			}
		})
	}
}

// Offline nothing can be asked, so a second program is an open question.
func TestOtherProgramsOffline(t *testing.T) {
	files := map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "usr/sbin/nginx": "ELF", "sbin": "-> usr/sbin"}
	facts := collectOK(t, openTree(t, writeTree(t, files)), productReq(model.ProductNginx))
	wantUnknown(t, facts, "product.nginx", "/usr/sbin/nginx is there")
	wantKnown(t, facts, "product.nginx.others")

	files["usr/local/nginx/sbin/nginx"] = "ELF"
	facts = collectOK(t, openTree(t, writeTree(t, files)), productReq(model.ProductNginx))
	wantUnknown(t, facts, "product.nginx.others", "/usr/local/nginx/sbin/nginx is there next to /usr/sbin/nginx")
}
