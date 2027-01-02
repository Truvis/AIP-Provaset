package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"provaset/internal/content"
	"provaset/internal/model"
)

// docker runs one command of the docker CLI.
func docker(args ...string) string {
	out, err := tryDocker(args...)
	if err != nil {
		stop("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return out
}

func tryDocker(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// lab is a Docker network of this run with its containers.
type lab struct {
	name   string // the prefix of everything that this run makes
	prefix string // "172.30.77."
	hosts  []string
}

// newLab finds a free network in 172.30.0.0/15 or so. Other programs have
// networks too, so it tries some.
func newLab(name string) *lab {
	l := &lab{name: name}
	for range 20 {
		l.prefix = fmt.Sprintf("172.%d.%d.", 28+rand.IntN(3), rand.IntN(250))
		if _, err := tryDocker("network", "create", "--internal=false", "--subnet", l.prefix+"0/24", name); err == nil {
			return l
		}
	}
	stop("no free network was found")
	return nil
}

func (l *lab) remove() {
	for _, h := range l.hosts {
		tryDocker("rm", "-f", h)
	}
	if l.prefix != "" {
		tryDocker("network", "rm", l.name)
	}
}

// host starts a machine with an ssh server. command is for an image that does
// not start it by itself.
func (l *lab) host(name, image string, last int, command ...string) *machine {
	m := &machine{name: name, container: l.name + "-" + name, address: fmt.Sprintf("%s%d", l.prefix, last)}
	l.hosts = append(l.hosts, m.container)
	docker(append([]string{"run", "-d", "--name", m.container, "--network", l.name, "--ip", m.address, image}, command...)...)
	// The commands of the console use sudo. The images of the lab have none,
	// and here everything runs as root anyway.
	m.sh(`printf '#!/bin/sh\nexec "$@"\n' > /usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo`)
	m.up()
	return m
}

// files unpacks the file system of an image into a directory, as if the disk of
// a machine that is off were mounted there.
func (l *lab) files(image, dir string) {
	name := l.name + "-files"
	l.hosts = append(l.hosts, name)
	docker("create", "--name", name, "--network", "none", image, "true")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		stop("%v", err)
	}
	export := exec.Command("docker", "export", name)
	unpack := exec.Command("tar", "-x", "-C", dir, "--no-same-owner", "--exclude", "dev/*")
	pipe, err := export.StdoutPipe()
	if err != nil {
		stop("%v", err)
	}
	unpack.Stdin = pipe
	if err := errors.Join(unpack.Start(), export.Run(), unpack.Wait()); err != nil {
		stop("the files of %s: %v", image, err)
	}
	docker("rm", "-f", name)
}

type machine struct {
	name, container, address string
	id                       string // in the console
}

func (m *machine) sh(script string) string { return docker("exec", m.container, "sh", "-ec", script) }

// up waits for the ssh server.
func (m *machine) up() {
	wait("the ssh server of "+m.name, 20*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", m.address+":22", time.Second)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

func (m *machine) logins() int {
	return strings.Count(docker("logs", m.container), "Accepted publickey")
}

// console is the binary with its files.
type console struct {
	binary, dir, config string
	port                int
	env                 []string
	cmd                 *exec.Cmd
	log                 *output
	roots               *tls.Config
	exited              chan error
}

// output collects what a process writes.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// run calls a subcommand that ends by itself.
func (c *console) run(args ...string) (string, error) {
	cmd := exec.Command(c.binary, append([]string{"console"}, args...)...)
	cmd.Env = c.env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (c *console) must(args ...string) string {
	out, err := c.run(args...)
	if err != nil {
		stop("provaset console %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (c *console) address() string { return fmt.Sprintf("https://localhost:%d", c.port) }

// start runs the console until its health check is good.
func (c *console) start() {
	c.cmd = exec.Command(c.binary, "console", "--config", c.config)
	c.cmd.Env = c.env
	log := &output{}
	if c.log != nil {
		log.Write([]byte(c.log.String()))
	}
	mark := len(log.String())
	c.log = log
	c.cmd.Stdout, c.cmd.Stderr = log, log
	if err := c.cmd.Start(); err != nil {
		stop("%v", err)
	}
	c.exited = make(chan error, 1)
	go func(cmd *exec.Cmd, exited chan error) { exited <- cmd.Wait() }(c.cmd, c.exited)
	wait("the console", 60*time.Second, func() bool {
		select {
		case err := <-c.exited:
			stop("the console has ended: %v\n%s", err, log.String()[mark:])
		default:
		}
		_, err := c.run("health", "--config", c.config)
		return err == nil
	})
	if c.roots != nil {
		return
	}
	// The certificate is self-signed. A person compares the fingerprint in the
	// browser, and so does this program.
	printed := regexp.MustCompile(`SHA-256 fingerprint in the browser:\s+([0-9A-Fa-f:]+)`).FindStringSubmatch(log.String()[mark:])
	if printed == nil {
		stop("the console does not print the fingerprint of its certificate:\n%s", log)
	}
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", c.port), &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	if err != nil {
		stop("%v", err)
	}
	defer conn.Close()
	cert := conn.ConnectionState().PeerCertificates[0]
	if sum := fmt.Sprintf("%X", sha256.Sum256(cert.Raw)); !strings.EqualFold(strings.ReplaceAll(printed[1], ":", ""), sum) {
		stop("the certificate has the fingerprint %s, and the console prints %s", sum, printed[1])
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	c.roots = &tls.Config{RootCAs: pool}
}

// end sends a signal and waits for the process. It returns how it ended.
func (c *console) end(sig syscall.Signal) error {
	if c.cmd == nil {
		return nil
	}
	c.cmd.Process.Signal(sig)
	defer func() { c.cmd = nil }()
	select {
	case err := <-c.exited:
		return err
	case <-time.After(20 * time.Second):
		c.cmd.Process.Kill()
		<-c.exited
		return errors.New("the console did not end within 20 seconds")
	}
}

// signContent signs the sample detections with a key of this run and puts the
// public half into the trust directory.
func signContent(source, dir, trust string) {
	must := func(err error) {
		if err != nil {
			stop("content: %v", err)
		}
	}
	public, private, err := content.GenerateKeyPair("lab-1")
	must(err)
	data, err := json.Marshal(public)
	must(err)
	must(os.WriteFile(filepath.Join(trust, "lab-1.json"), data, 0o644))
	must(os.MkdirAll(filepath.Join(dir, "detections"), 0o755))
	files, err := filepath.Glob(filepath.Join(source, "*.json"))
	must(err)
	if len(files) == 0 {
		stop("there are no detections in %s. Run this program in the root of the repository", source)
	}
	now := time.Now().UTC()
	x := model.Index{SchemaVersion: model.SchemaVersion, ContentVersion: 1, GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.AddDate(0, 0, 14), MinEngine: "0.1.0"}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		must(err)
		var det model.Detection
		must(json.Unmarshal(raw, &det))
		must(os.WriteFile(filepath.Join(dir, model.EntryPath(det.ID)), raw, 0o644))
		x.Entries = append(x.Entries, model.IndexEntry{ID: det.ID, Path: model.EntryPath(det.ID), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Size: int64(len(raw)), Tier: det.Validation.Tier})
	}
	x.Normalize()
	index, err := json.Marshal(x)
	must(err)
	sig, err := content.SignIndex(index, private)
	must(err)
	signature, err := json.Marshal(sig)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "index.json"), index, 0o644))
	must(os.WriteFile(filepath.Join(dir, "index.json.sig"), signature, 0o644))
}

// useRelease takes content that "make content-release-dev" has made and signed,
// with the version data of real feeds. trusted is the public key of it.
func useRelease(release, trusted, trust string) {
	data, err := os.ReadFile(trusted)
	if err != nil {
		stop("the key of the release: %v", err)
	}
	if err := os.WriteFile(filepath.Join(trust, "release.json"), data, 0o644); err != nil {
		stop("%v", err)
	}
	if _, err := os.Stat(filepath.Join(release, "index.json.sig")); err != nil {
		stop("the release: %v", err)
	}
}

// deb is a package of Debian, pinned by its digest. The last one of a list has the version that
// the machine shows afterwards.
type deb struct{ name, path, sha256, version string }

// file is its name in the directory of the packages. Two versions of one stand there.
func (d deb) file() string { return d.name + "-" + d.sha256[:8] + ".deb" }

// packages are the update that repairs the vulnerable machine: openssh
// 1:9.2p1-2+deb12u3 of Debian 12 (DSA-5724-1) and the libssl3 that it needs,
// in the order of installation. latest are those that end every flaw of OpenSSH that
// the detections know: 1:9.2p1-2+deb12u5 (DSA-5868-1).
var (
	packages = []deb{
		{"libssl3", "debian/20240705T000000Z/pool/main/o/openssl/libssl3_3.0.13-1~deb12u1_amd64.deb", "8e88b98b3fc634721d0899f498d4cf2e62405faaab6582123c7923b1ec8129e1", ""},
		{"openssh-client", "debian-security/20240705T000000Z/pool/updates/main/o/openssh/openssh-client_9.2p1-2%2Bdeb12u3_amd64.deb", "a9a0600c9d8d2b2d40295ed0ca868a2d248920dc38a31351e334f62ea48ebf04", ""},
		{"openssh-sftp-server", "debian-security/20240705T000000Z/pool/updates/main/o/openssh/openssh-sftp-server_9.2p1-2%2Bdeb12u3_amd64.deb", "c8de5562a1580d7dcbb20d67c350afd2c4d2880f77af8374a2ebd2f3fe9c62ab", ""},
		{"openssh-server", "debian-security/20240705T000000Z/pool/updates/main/o/openssh/openssh-server_9.2p1-2%2Bdeb12u3_amd64.deb", "08ffb1599d05a815ce7d82e84570ab42b0b6152cba8e421a51ab1ba0709ed706", newBuild},
	}
	latest = []deb{
		{"libssl3", "debian/20250218T092602Z/pool/main/o/openssl/libssl3_3.0.15-1~deb12u1_amd64.deb", "d7897e6c55a8d9e229dcf16b0b1d472d7f7be741b2b3b2ac624908ff63215a93", ""},
		{"openssh-client", "debian-security/20250218T092602Z/pool/updates/main/o/openssh/openssh-client_9.2p1-2%2Bdeb12u5_amd64.deb", "3be286e86edc4c40a5941671f8bf685664050bdecf41e6dff50cbb430b952953", ""},
		{"openssh-sftp-server", "debian-security/20250218T092602Z/pool/updates/main/o/openssh/openssh-sftp-server_9.2p1-2%2Bdeb12u5_amd64.deb", "8d9b3e6be5d80be562a30bf6122771d6a02335c2e7e4be97e1571c6d4ecf2cf6", ""},
		{"openssh-server", "debian-security/20250218T092602Z/pool/updates/main/o/openssh/openssh-server_9.2p1-2%2Bdeb12u5_amd64.deb", "c01207db226f83b6a1c8041826a4934166ec87d92a0957a9560b37cbd953fb06", lastBuild},
	}
)

// fetchPackages downloads them once and checks the digests.
func fetchPackages(dir string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		stop("%v", err)
	}
	for _, p := range slices.Concat(packages, latest) {
		file := filepath.Join(dir, p.file())
		good := func() bool {
			data, err := os.ReadFile(file)
			return err == nil && fmt.Sprintf("%x", sha256.Sum256(data)) == p.sha256
		}
		if good() {
			continue
		}
		resp, err := http.Get("https://snapshot.debian.org/archive/" + p.path)
		if err != nil {
			stop("the update cannot be fetched: %v", err)
		}
		f, err := os.Create(file)
		if err != nil {
			stop("%v", err)
		}
		_, err = f.ReadFrom(resp.Body)
		resp.Body.Close()
		if err = errors.Join(err, f.Close()); err != nil || !good() {
			stop("the package %s is not the pinned one (%s, %v)", p.name, resp.Status, err)
		}
	}
}

// today fetches the builds that the pages name, from the servers of Debian as apt does. Version
// data is of today, and so is the build that closes what it knows. Its name is all that is
// known of it before, so no digest is pinned.
func today(dir, openssh, openssl string) []deb {
	fetch := func(source, name, version string) deb {
		_, file, epoch := strings.Cut(version, ":")
		if !epoch {
			file = version
		}
		said := ""
		for _, host := range []string{"https://security.debian.org/debian-security/pool/updates/main/o/", "https://deb.debian.org/debian/pool/main/o/"} {
			resp, err := http.Get(host + source + "/" + name + "_" + url.PathEscape(file) + "_amd64.deb")
			if err != nil {
				said += err.Error() + " "
				continue
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if said += resp.Status + " "; err != nil || resp.StatusCode != http.StatusOK {
				continue
			}
			d := deb{name: name, sha256: fmt.Sprintf("%x", sha256.Sum256(data)), version: version}
			if err := os.WriteFile(filepath.Join(dir, d.file()), data, 0o644); err != nil {
				stop("%v", err)
			}
			return d
		}
		stop("Debian does not have %s %s, which the page names: %s", name, version, said)
		return deb{}
	}
	return []deb{fetch("openssl", "libssl3", openssl), fetch("openssh", "openssh-client", openssh), fetch("openssh", "openssh-sftp-server", openssh), fetch("openssh", "openssh-server", openssh)}
}

func writePEM(file, kind string, der []byte) {
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o644); err != nil {
		stop("%v", err)
	}
}
