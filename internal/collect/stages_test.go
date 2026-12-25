package collect

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"provaset/internal/model"
)

// Offline, a product is absent when none of its known binaries exist, and
// unknown when one does: the file cannot say which version it is.
func TestOfflineProduct(t *testing.T) {
	const osRelease = "ID=debian\nVERSION_ID=\"12\"\n"
	all := []model.FactRequest{productReq(model.ProductNginx), productReq(model.ProductOpenSSH), productReq(model.ProductHTTPD)}
	cases := []struct {
		name  string
		files map[string]string
		// unknown maps a product to the path its reason must name. The
		// other products must be known to be absent.
		unknown map[string]string
	}{
		{"nothing installed", map[string]string{"usr/sbin/": ""}, nil},
		{"distribution nginx", map[string]string{"usr/sbin/nginx": "ELF"}, map[string]string{"nginx": "/usr/sbin/nginx"}},
		{"nginx built from source", map[string]string{"usr/local/nginx/sbin/nginx": "ELF"}, map[string]string{"nginx": "/usr/local/nginx/sbin/nginx"}},
		{"sshd and apache2 on Debian", map[string]string{"usr/sbin/sshd": "ELF", "usr/sbin/apache2": "ELF"},
			map[string]string{"openssh": "/usr/sbin/sshd", "httpd": "/usr/sbin/apache2"}},
		{"httpd on the RHEL family", map[string]string{"usr/sbin/httpd": "ELF"}, map[string]string{"httpd": "/usr/sbin/httpd"}},
		{"httpd built from source", map[string]string{"usr/local/apache2/bin/httpd": "ELF"}, map[string]string{"httpd": "/usr/local/apache2/bin/httpd"}},
		{"merged /usr", map[string]string{"usr/sbin/sshd": "ELF", "sbin": "-> usr/sbin"}, map[string]string{"openssh": "/usr/sbin/sshd"}},
		{"a link inside the image is followed", map[string]string{"usr/sbin/nginx": "-> /opt/nginx/nginx", "opt/nginx/nginx": "ELF"},
			map[string]string{"nginx": "/usr/sbin/nginx"}},

		// The same limits as a live lookup, which would not find these.
		{"a dangling link is not a binary", map[string]string{"usr/sbin/nginx": "-> /opt/nginx/nginx"}, nil},
		{"a directory is not a binary", map[string]string{"usr/sbin/nginx/": ""}, nil},
		{"a build in another prefix is not seen", map[string]string{"opt/custom/sbin/nginx": "ELF"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.files["etc/os-release"] = osRelease
			facts := collectOK(t, openTree(t, writeTree(t, c.files)), all...)
			if len(facts.Product) != 0 || facts.Product == nil && len(c.unknown) < len(all) {
				t.Errorf("product = %v: no version can be known offline, and an absent product needs a collected group", facts.Product)
			}
			for _, r := range all {
				path := model.UnknownProduct(r.Name)
				if at, ok := c.unknown[r.Name]; ok {
					wantUnknown(t, facts, path, "offline rootfs: "+at+" is there")
				} else {
					wantKnown(t, facts, path)
				}
			}
		})
	}
}

// A place that cannot be checked makes the product unknown and never absent.
func TestOfflineProductUnreadable(t *testing.T) {
	tr := liveTree(t, writeTree(t, map[string]string{"etc/os-release": "ID=debian\n"}), nil)
	tr.live, tr.kind = false, model.TransportRootfs
	tr.fail["/usr/sbin/nginx"] = &fs.PathError{Op: "stat", Path: "/usr/sbin/nginx", Err: fs.ErrPermission}
	facts := collectOK(t, tr, productReq(model.ProductNginx), productReq(model.ProductOpenSSH))
	wantUnknown(t, facts, "product.nginx", "/usr/sbin/nginx: permission denied")
	wantKnown(t, facts, "product.openssh")
	if len(tr.calls) != 0 {
		t.Errorf("commands ran on an offline target: %v", tr.calls)
	}
}

// Every command of the product table is one the collector may run, so the
// offline lookup and the live one cover the same places.
func TestProductProbesUseKnownCommands(t *testing.T) {
	for name, p := range productProbes {
		if !model.IsKnownProduct(name) {
			t.Errorf("%s is not in the catalogue", name)
		}
		for _, argv := range p.commands {
			if !commands[argv[0]] {
				t.Errorf("%s: %s is not in the collector's command list", name, argv[0])
			}
		}
	}
}

// Collect followed by Extend gives what one Collect with every request gives.
func TestExtendEqualsCollect(t *testing.T) {
	fixedNow(t)
	reqs := []model.FactRequest{
		unitReq("ssh.service"), nginxReq, sshdReq, listenersReq, productReq(model.ProductNginx),
		kvReq("/etc/cups/cups-browsed.conf", model.KVSpace), fileReq("/etc/ssh/sshd_config"),
		sysctlReq("kernel.unprivileged_userns_clone"), procReq("sshd"),
	}
	want := collectOK(t, openFixture(t, "debian12"), reqs...)

	tr := openFixture(t, "debian12")
	got := collectOK(t, tr)
	if groups := got.Groups(); !reflect.DeepEqual(groups, []string{"os", "pkg"}) {
		t.Fatalf("without requests the facts hold %v, want os and pkg", groups)
	}
	for _, part := range [][]model.FactRequest{reqs[:2], reqs[2:], nil} {
		if err := Extend(context.Background(), tr, got, part); err != nil {
			t.Fatal(err)
		}
	}
	checkFactsSchema(t, got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("staged collection differs:\ngot  %+v\nwant %+v", got, want)
	}
}

func TestExtendErrors(t *testing.T) {
	tr := openFixture(t, "debian12")
	facts := collectOK(t, tr)
	if err := Extend(bg, tr, nil, nil); err == nil {
		t.Error("nil facts were accepted")
	}
	if err := Extend(bg, nil, facts, nil); err == nil || !strings.Contains(err.Error(), "no transport") {
		t.Errorf("nil transport: %v", err)
	}
	if err := Extend(bg, tr, facts, []model.FactRequest{fileReq("/etc/shadow")}); err == nil || !strings.HasPrefix(err.Error(), "invalid fact request") {
		t.Errorf("a denied path: %v", err)
	}
	if facts.File != nil {
		t.Error("something was collected for an invalid request")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := Extend(ctx, tr, facts, []model.FactRequest{listenersReq}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: %v", err)
	}
}

func TestCheckTarget(t *testing.T) {
	good := []string{
		"local:", "rootfs:/mnt/image", "rootfs:/", "ssh://scan@host1", "ssh://scan@host1:2222", "ssh://scan@[::1]:22",
		"docker:lab-debian12", "docker:0123456789ab",
	}
	for _, target := range good {
		if err := CheckTarget(target); err != nil {
			t.Errorf("CheckTarget(%q) = %v", target, err)
		}
	}
	bad := []string{
		"", "localhost", "local:x", "rootfs:", "ssh://host1", "ssh://scan@", "ssh://scan@host1/path", "ssh://scan@host1:0",
		"docker:", "docker:-rm", "docker:a b", "http://host1", "https://host1", "ftp://host1", "/mnt/image",
	}
	for _, target := range bad {
		if err := CheckTarget(target); !errors.Is(err, ErrUnsupportedTarget) {
			t.Errorf("CheckTarget(%q) = %v, want ErrUnsupportedTarget", target, err)
		}
	}
	for _, target := range []string{"ssh://scan:hunter2@host1", "http://scan:hunter2@host1", "ssh://scan:hunter2@host1/x"} {
		if err := CheckTarget(target); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("CheckTarget(%q) = %v: must fail without repeating the password", "ssh://scan:***@host1", err)
		}
	}
}
