package collect

import "testing"

func TestPortOwner(t *testing.T) {
	const head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	const passwd = "root:x:0:0:root:/root:/bin/bash\nredis:x:105:112::/var/lib/redis:/usr/sbin/nologin\n"
	row := func(address, state, uid string) string {
		return "   0: " + address + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000   " + uid + "        0 23456 1 0000000000000000 100 0 0 10 0\n"
	}
	for name, c := range map[string]struct{ tcp, tcp6, passwd, want string }{
		"redis of the package":             {row("00000000:18EB", "0A", "105"), "", passwd, "redis"},
		"on IPv6 as well":                  {row("00000000:18EB", "0A", "105"), row("00000000000000000000000000000000:18EB", "0A", "105"), passwd, "redis"},
		"a container behind docker-proxy":  {row("00000000:18EB", "0A", "0"), "", passwd, "root"},
		"two accounts":                     {row("0100007F:18EB", "0A", "105"), row("00000000000000000000000000000000:18EB", "0A", "0"), passwd, ""},
		"another port":                     {row("00000000:0016", "0A", "0"), "", passwd, ""},
		"a connection and no server":       {row("00000000:18EB", "01", "105"), "", passwd, ""},
		"an account without a name":        {row("00000000:18EB", "0A", "4711"), "", passwd, ""},
		"a number with two names":          {row("00000000:18EB", "0A", "105"), "", passwd + "other:x:105:1::/:/bin/sh\n", ""},
		"a table that nobody understands":  {"0: zz:18EB 0 0A 0 0 0 105\n", "", passwd, ""},
		"a passwd that is not as expected": {row("00000000:18EB", "0A", "105"), "", "redis\n", ""},
	} {
		files := map[string]string{"/etc/passwd": c.passwd, "/proc/net/tcp": head + c.tcp}
		if c.tcp6 != "" {
			files["/proc/net/tcp6"] = head + c.tcp6
		}
		host := liveTree(t, t.TempDir(), nil)
		host.overlay = files
		if got := PortOwner(t.Context(), host, "tcp", 6379); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
