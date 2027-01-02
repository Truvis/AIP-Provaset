// Command console_e2e runs the web console from the outside, without its Go
// packages behind it: it starts the real binary with a fresh configuration,
// claims it with the setup token, and works with real machines in Docker
// containers over SSH. It uses the JSON API for data, and for everything else
// the pages: it reads their forms, fills them and sends them as a browser does.
//
//	go run ./lab/console_e2e
//	go run ./lab/console_e2e -race          # the binary with the race detector
//	go run ./lab/console_e2e -keep          # leave files and containers for a look
//	go run ./lab/console_e2e -keep -until scan       # the same after one step
//	go run ./lab/console_e2e -only "go the whole"    # one step that needs none of the others
//	go run ./lab/console_e2e -release dist/content -trust .dev-keys/dev-1.public.json
//
// With a release of "make content-release-dev" that has row bundles, the run
// also proves the findings of version data, on a Rocky Linux and on the files of
// a Red Hat system too. Without one it signs the detections of the repository
// itself, and says that it leaves this part out.
//
// It needs the docker CLI and an image of lab/fixtures: ssh-vuln, OpenSSH with
// CVE-2024-6387. lab/run.sh builds it. The update that repairs a machine is
// fetched from snapshot.debian.org once and is pinned by its digest.
//
// Every step says what it proves. The first one that fails ends the run with
// exit code 1. Containers, network and files of the run are removed. Nothing is
// contacted but the containers of the run, a webhook server inside this program
// and snapshot.debian.org.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"provaset/internal/tools/webform"
)

const (
	password = "a tram to the harbour"
	cve      = "CVE-2024-6387"
	oldBuild = "1:9.2p1-2+deb12u2"
	newBuild = "1:9.2p1-2+deb12u3"
	// lastBuild has the repairs of every detection about OpenSSH.
	lastBuild = "1:9.2p1-2+deb12u5"
	hookKey   = "a shared key of enough letters"
)

// failure is what stop panics with.
type failure string

func stop(format string, args ...any) { panic(failure(fmt.Sprintf(format, args...))) }

// wrongs is how many pages said something else than they have to.
var wrongs int

// wrong says what a page does not say, and the run goes on.
func wrong(format string, args ...any) {
	wrongs++
	fmt.Printf("  WRONG: "+format+"\n", args...)
}

// check ends the run when something is not as it has to be.
func check(ok bool, format string, args ...any) {
	if !ok {
		stop(format, args...)
	}
}

// patience multiplies every limit of wait. The race detector makes the console about ten
// times slower, and then a limit says nothing about it.
var patience time.Duration = 1

func wait(what string, limit time.Duration, f func() bool) {
	limit *= patience
	for end := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		if f() {
			return
		}
		if time.Now().After(end) {
			stop("%s: nothing after %s", what, limit)
		}
	}
}

// run is one run of this program.
type run struct {
	dir        string
	c          *console
	l          *lab
	seen       *transcript
	admin, api *client
	hook       *hook
	// repaired gets the update, stays is switched off and replaced.
	repaired, stays *machine
	key             string
	publicKey       string // the part in base64
	secrets         []string
	image           string
	packages        string
	// release is content with version data, trust the public key of it. rocky
	// has no version data, files is a Red Hat system without a login.
	release, trust         string
	rockyImage, filesImage string
	rocky, files           *machine
	until, only            string
	// executive is a report of this run.
	executive string
	// openssh is the page of the one thing to fix on both machines.
	openssh string
	// approvedBy is who approved the version data, "" for nobody.
	approvedBy string
	// inPart is set when it has the lists of distributions and nothing about other programs.
	inPart bool
	// before are the findings of version data that the update ends.
	before []string
}

func main() {
	race := flag.Bool("race", false, "build the binary with the race detector")
	binary := flag.String("binary", "", "use this binary and build none")
	image := flag.String("image", "provaset-lab/ssh-vuln:lab", "image with the vulnerable ssh server")
	scratch := flag.String("dir", "", "make the directory of the run in this one. Without it in the temporary directory of the system")
	cache := flag.String("cache", filepath.Join(os.TempDir(), "provaset-console-e2e-packages"), "directory that keeps the update between runs")
	release := flag.String("release", "", "directory with signed content that has row bundles, from make content-release-dev")
	trust := flag.String("trust", filepath.Join(".dev-keys", "dev-1.public.json"), "public key of -release")
	rocky := flag.String("rocky", "provaset-lab/rpm:lab", "image of a Rocky Linux with an ssh server, for -release")
	files := flag.String("files", "provaset-lab/rhel-minor:lab", "image of a Red Hat system, for -release")
	keep := flag.Bool("keep", false, "leave containers and files for a look")
	only := flag.String("only", "", "after the first three steps only those whose names begin like this, with commas between them, when they need nothing of the others: -only \"go the whole way\"")
	until := flag.String("until", "", "end after the step whose name begins like this, for a look with -keep: -until repair")
	flag.Parse()

	if *race {
		patience = 10
	}
	r := &run{until: *until, only: *only, image: *image, seen: &transcript{}, packages: *cache, release: *release, trust: *trust, rockyImage: *rocky, filesImage: *files}
	code := 0
	func() {
		defer r.clean(*keep)
		defer func() {
			if p := recover(); p != nil {
				f, ok := p.(failure)
				if !ok {
					r.clean(*keep)
					panic(p)
				}
				word := "FAILED"
				if r.only != "" || r.until != "" {
					word = "ENDED"
				}
				fmt.Printf("  %s: %s\n", word, string(f))
				if r.c != nil && r.c.log != nil {
					file := filepath.Join(os.TempDir(), "provaset-console-e2e.log")
					os.WriteFile(file, []byte(r.c.log.String()), 0o600)
					fmt.Printf("  the log of the console is in %s\n", file)
				}
				code = 1
			}
		}()
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-signals
			r.clean(*keep)
			os.Exit(130)
		}()
		r.steps(*binary, *scratch, *race)
	}()
	os.Exit(code)
}

var cleaning sync.Once

func (r *run) clean(keep bool) {
	cleaning.Do(func() {
		if keep {
			fmt.Printf("kept: the files in %s, containers with the prefix %s\n", r.dir, r.l.name)
			return
		}
		if r.c != nil && r.c.cmd != nil {
			r.c.end(syscall.SIGKILL)
		}
		if r.l != nil {
			r.l.remove()
		}
		if r.dir != "" {
			os.RemoveAll(r.dir)
		}
	})
}

func (r *run) steps(binary, scratch string, race bool) {
	for i, s := range []struct {
		name string
		f    func()
	}{
		{"prepare the binary, the configuration and signed content", func() { r.prepare(binary, scratch, race) }},
		{"claim the fresh console with its setup token", r.setup},
		{"make a key, a token for programs and a webhook", r.keys},
		{"add two machines and run the commands of the console on them", r.machines},
		{"approve their host keys after a comparison", r.hostKeys},
		{"check the access through the API", r.access},
		{"scan through the API and read findings, fixes and the chain of checks", r.scan},
		{"look at what the version data found, apart from the detections", r.versionData},
		{"repair a machine: open until sshd was restarted, then resolved", r.repair},
		{"stop a machine: its finding stays, and the access page says why", r.stopped},
		{"replace its host key: no login, an alert, and an admin decides", r.replaced},
		{"accept a risk and take it back", r.exception},
		{"add a system without version data and one from its files", r.otherSystems},
		{"make every type of report in every format", r.reports},
		{"let a schedule start a scan on its own", r.schedule},
		{"check the messages that the webhook got", r.messages},
		{"what each role and each token may do", r.roles},
		{"kill the console in the middle of a scan", r.killed},
		{"stop it in the middle of a scan with SIGTERM", r.terminated},
		{"stop everything in the middle of a scan, start again, and go on", r.stopAll},
		{"back up while it runs, lose the data, restore", r.backup},
		{"replace the master key", r.rotate},
		{"ask a web server that hides its version: not decided, and not clean", r.silentServer},
		{"remove sshd while it runs: its finding stays open until it is stopped", r.removed},
		{"go the whole way by hand, in the forms: add, compare, scan, take it on, update, scan again", r.byHand},
		{"look for secrets in everything that the console sent, logged and stored", r.leaks},
	} {
		if i > 2 && r.only != "" && !slices.ContainsFunc(strings.Split(r.only, ","), func(x string) bool { return strings.HasPrefix(s.name, strings.TrimSpace(x)) }) {
			continue
		}
		begin := time.Now()
		fmt.Printf("- %s\n", s.name)
		before := wrongs
		s.f()
		word := "ok"
		if wrongs > before {
			word = fmt.Sprintf("%d WRONG", wrongs-before)
		}
		fmt.Printf("  %s, %s\n", word, time.Since(begin).Round(100*time.Millisecond))
		if r.until != "" && strings.HasPrefix(s.name, r.until) {
			stop("the run ends here, as -until asks. This is no full run")
		}
	}
	if race {
		check(!strings.Contains(r.c.log.String(), "DATA RACE"), "the race detector has found something:\n%.4000s", r.c.log)
		fmt.Println("no data race was reported")
	}
	check(wrongs == 0, "%d times a page does not say what it has to. The lines with WRONG name them", wrongs)
	check(r.only == "", "these steps work. With -only it is no full run")
	fmt.Println("everything works")
}

func (r *run) prepare(binary, scratch string, race bool) {
	if scratch != "" {
		if err := os.MkdirAll(scratch, 0o700); err != nil {
			stop("%v", err)
		}
	}
	// Always a new directory: it is deleted at the end, and what stands next to
	// it is not.
	var err error
	if r.dir, err = os.MkdirTemp(scratch, "provaset-console-e2e-"); err != nil {
		stop("%v", err)
	}
	if binary == "" {
		binary = filepath.Join(r.dir, "provaset")
		args := []string{"build", "-o", binary}
		if race {
			args = append(args, "-race")
		}
		if out, err := exec.Command("go", append(args, "./cmd/provaset")...).CombinedOutput(); err != nil {
			stop("go build: %v\n%s", err, out)
		}
	}
	if out, err := tryDocker("image", "inspect", "--format", "{{.Id}}", r.image); err != nil {
		stop("the image %s is not there. lab/run.sh builds it. %s", r.image, out)
	}
	fetchPackages(r.packages)

	home := filepath.Join(r.dir, "console")
	r.c = &console{binary: binary, dir: home, config: filepath.Join(home, "console.yaml"), env: append(os.Environ(), "GORACE=halt_on_error=0", "SSL_CERT_FILE="+filepath.Join(r.dir, "hook.pem"))}
	r.c.must("init", "--dir", home)
	source := filepath.Join(r.dir, "content")
	if r.release == "" {
		signContent(filepath.Join("content", "detections"), source, filepath.Join(home, "trust"))
	} else {
		if source, err = filepath.Abs(r.release); err != nil {
			stop("%v", err)
		}
		useRelease(source, r.trust, filepath.Join(home, "trust"))
		for _, image := range []string{r.rockyImage, r.filesImage} {
			if out, err := tryDocker("image", "inspect", "--format", "{{.Id}}", image); err != nil {
				stop("the image %s is not there. lab/run.sh builds it. %s", image, out)
			}
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		stop("%v", err)
	}
	r.c.port = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	r.l = newLab("provaset-ce2e-" + strconv.FormatInt(time.Now().UnixNano()%1e9, 36))
	r.hook = newHook(filepath.Join(r.dir, "hook.pem"))

	raw, err := os.ReadFile(r.c.config)
	if err != nil {
		stop("%v", err)
	}
	config := string(raw)
	for _, change := range [][2]string{
		{`(?m)^  listen: .*$`, fmt.Sprintf("  listen: 127.0.0.1:%d", r.c.port)},
		{`(?m)^  public_url: .*$`, "  public_url: " + r.c.address()},
		{`(?m)^  source: .*$`, "  source: " + source},
		{`(?m)^  notification_networks: \[\]$`, "  notification_networks: [127.0.0.1/32]"},
	} {
		re := regexp.MustCompile(change[0])
		check(len(re.FindAllString(config, -1)) == 1, "the configuration of init has another form: %s", change[0])
		config = re.ReplaceAllLiteralString(config, change[1])
	}
	if r.release != "" {
		root := filepath.Join(r.dir, "files")
		r.l.files(r.filesImage, root)
		check(strings.Contains(config, "\nmounts: []\n"), "the configuration of init has another form: mounts")
		config = strings.Replace(config, "\nmounts: []\n", "\nmounts:\n  - name: red-hat\n    path: "+root+"\n", 1)
	}
	if err := os.WriteFile(r.c.config, []byte(config), 0o644); err != nil {
		stop("%v", err)
	}
	r.c.must("check-config", "--config", r.c.config)
	fmt.Printf("  machines on %s0/24, console on port %d\n", r.l.prefix, r.c.port)
}

func (r *run) setup() {
	r.c.start()
	r.admin = newClient(r.c.address(), r.c.roots, r.seen)
	token := regexp.MustCompile(`one-time setup token:\s+(\S+)`).FindStringSubmatch(r.c.log.String())
	check(token != nil, "the console prints no setup token:\n%s", r.c.log)

	a := r.admin.do("GET", "/", "", nil)
	check(a.status == 303 && a.next() == "/setup", "a console without a user answers %d", a.status)
	check(r.admin.do("GET", "/api/v1/machines", "", nil).status == 503, "the API answers before the setup")
	fields := url.Values{"token": {"guessed"}, "dn": {"Anna Smith"}, "name": {"admin"}, "pw": {password}, "pw2": {password}}
	page := r.admin.page("/setup")
	page.submit("/setup", fields, 400)
	time.Sleep(1100 * time.Millisecond) // the wait after a wrong token
	fields.Set("token", token[1])
	page.submit("/setup", fields, 303)
	check(r.admin.cookies["__Host-session"] != "", "no session after the setup")
	check(r.admin.do("GET", "/setup", "", nil).status != 200 && r.admin.raw("/setup", fields).status != 303, "the setup is still open")
	r.admin.page("/", "Add your first machine") // and no green state
	r.secrets = append(r.secrets, password)
	wait("the first content", 30*time.Second, func() bool { return at(r.admin.get("/api/v1/content"), "active") == true })
	r.admin.page("/settings/content", "Up to date")
}

// idIn returns the id at the end of an address.
func idIn(address string) string {
	id := regexp.MustCompile(`[a-z2-7]{26}`).FindString(address)
	check(id != "", "there is no id in %q", address)
	return id
}

func (r *run) keys() {
	r.key = idIn(r.admin.page("/settings/logins/new").submit("/settings/logins/new", url.Values{"how": {"new"}, "name": {"fleet"}}, 303).next())
	r.publicKey = r.admin.page("/settings/logins/" + r.key).read(`restrict ssh-ed25519 ([A-Za-z0-9+/=]+)`)

	a := r.admin.page("/settings/api/tokens/new").submit("/settings/api/tokens/new", url.Values{"name": {"e2e"}, "role": {"operator"}}, 200)
	r.api = newClient(r.c.address(), r.c.roots, &transcript{}) // it never sees a page
	r.api.seen = r.seen
	r.api.token = a.read(`(provaset_[a-z0-9]{20,})`)
	r.seen.mu.Lock()
	r.seen.all.Reset() // the token is shown once, here. From now on it must not appear again
	r.seen.mu.Unlock()
	r.secrets = append(r.secrets, r.api.token, hookKey)

	fields := url.Values{"name": {"Lab"}, "url": {r.hook.url}, "sec": {hookKey}}
	for _, kind := range []string{"finding.exposed", "finding.known_exploited", "scan.failed", "machine.unreachable", "host_key.changed", "report.ready"} {
		fields.Set("event-"+strings.ReplaceAll(kind, ".", "-"), "now")
	}
	to := "/settings/notifications/" + idIn(r.admin.page("/settings/notifications/new?kind=webhook").submit("/settings/notifications/new", fields, 303).next())
	r.admin.page(to).submit(to+"/test", nil, 303)
	r.admin.page(to, "Delivered")
	check(r.hook.count("destination.test") == 1, "the webhook has got no test message")
}

func (r *run) machines() {
	r.repaired, r.stays = r.l.host("web-01", r.image, 10), r.l.host("db-01", r.image, 11)
	for _, m := range []*machine{r.repaired, r.stays} {
		made := r.api.call("POST", "/api/v1/machines", map[string]any{"kind": "ssh", "name": m.name, "address": m.address, "credential_id": r.key, "tags": []string{"lab"}, "owner": "Lab", "importance": "high", "internet": "no"}, 201)
		m.id = text(made, "id")
		r.install(m)
	}
	again := r.api.do("POST", "/api/v1/machines", "application/json", strings.NewReader(`{"kind":"ssh","address":"`+r.stays.address+`"}`))
	check(again.status >= 400, "one address is there twice")
	refused := r.api.do("POST", "/api/v1/machines", "application/json", strings.NewReader(`{"kind":"ssh","address":"169.254.169.254"}`))
	check(refused.status == 400, "the address of cloud metadata is accepted: %s", refused.body)
}

// install runs the commands of the page on the machine, as a person would copy
// them: the account and the public key. The next one is for systems with
// SELinux.
func (r *run) install(m *machine) {
	page := r.admin.page("/machines/new?machine="+m.id+"&step=key", "Run this on "+m.name)
	commands := regexp.MustCompile(`(?s)<div class="cmd[^"]*"><code[^>]*>(.*?)</code>`).FindAllStringSubmatch(string(page.body), -1)
	done := ""
	for _, c := range commands {
		command := html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(c[1], ""))
		// The others are for Alpine, which has no sudo, and for systems with SELinux.
		if !strings.HasPrefix(command, "sudo ") || strings.Contains(command, "restorecon") || strings.Contains(done, command) {
			continue
		}
		m.sh(command)
		done += command
	}
	check(strings.Contains(done, "useradd") && strings.Contains(done, "authorized_keys"), "the page does not make the account with its key: %s", page.main())
}

func (r *run) hostKeys() {
	for _, m := range []*machine{r.repaired, r.stays} {
		r.approve(m)
	}
}

func (r *run) approve(m *machine) {
	at0 := "/api/v1/machines/" + m.id
	r.admin.page("/settings/logins/host-keys", m.name, "Ask again").submit("/settings/logins/host-keys", url.Values{"silent": {m.id}}, 303)
	wait("the host key of "+m.name, 30*time.Second, func() bool { return text(r.api.get(at0), "host_key") == "pending" })
	key := "/settings/logins/host-keys/" + m.id
	page := r.admin.page(key, "Compare it on "+m.name)
	_, fingerprint, _ := strings.Cut(page.find(`name="shown" value="([^"]+)"`), "/")
	scan := r.api.call("POST", "/api/v1/scans", map[string]any{"machine_ids": []string{m.id}}, 201)
	r.ended(text(scan, "id"))
	check(m.logins() == 0, "somebody has logged in to %s before its host key was approved", m.name)
	// Another key than the one that waits cannot be approved.
	page.submit(key+"/decide", url.Values{"do": {"compare"}, "line": {"256 SHA256:" + strings.Repeat("A", 43) + " root@lab (ED25519)"}}, 303)
	refused := r.admin.raw(key+"/decide", url.Values{"do": {"approve"}, "shown": {page.find(`name="shown" value="([^"]+)"`)}})
	check(refused.status == 303 && text(r.api.get(at0), "host_key") == "pending", "another key than the one of the machine is approved: %d %s", refused.status, refused.main())

	printed := m.sh(page.read(`((?:sudo )?ssh-keygen -l -f /etc/ssh/ssh_host_[a-z0-9]+_key\.pub)`))
	check(strings.Contains(printed, fingerprint), "the machine prints %s, the console shows %s", printed, fingerprint)
	page.submit(key+"/decide", url.Values{"do": {"compare"}, "line": {printed}}, 303)
	r.admin.page(key, "It is the right one").submit(key+"/decide", url.Values{"do": {"approve"}}, 303)
	check(text(r.api.get(at0), "host_key") == "approved", "the host key of %s is not approved", m.name)
}

// alone are words that hold only as long as the detections are all there is. The lists of
// version data find more every day.
func (r *run) alone(words ...string) []string {
	if r.release != "" {
		return nil
	}
	return words
}

// leads opens an address of the console before design A. Links in mails that were
// sent before have to go on working.
func (r *run) leads(from, to string) {
	a := r.admin.do("GET", from, "", nil)
	if a.status != 301 || a.next() != to && !strings.HasPrefix(a.next(), to+"#") {
		wrong("%s answers %d to %q and does not lead to %s", from, a.status, a.next(), to)
	}
}

// ended waits for the end of a scan and returns it.
func (r *run) ended(id string) any {
	var scan any
	wait("the end of the scan "+id, 3*time.Minute, func() bool {
		scan = r.api.get("/api/v1/scans/" + id)
		s := text(scan, "state")
		return s != "queued" && s != "running"
	})
	return scan
}

func (r *run) checkAgain(m *machine) any {
	return r.ended(text(r.api.call("POST", "/api/v1/scans", map[string]any{"machine_ids": []string{m.id}}, 201), "id"))
}

func (r *run) finding(m *machine) any {
	return at(r.api.get("/api/v1/findings?detection="+cve+"&machine="+m.id), "items.0")
}

func (r *run) access() {
	scan := r.ended(text(r.api.call("POST", "/api/v1/access/check", map[string]any{"ids": []string{r.repaired.id, r.stays.id}}, 201), "id"))
	check(text(scan, "state") == "completed" && text(scan, "kind") == "access", "the access check: %v", scan)
	for _, m := range []*machine{r.repaired, r.stays} {
		result := r.api.get("/api/v1/machines/" + m.id + "/access")
		check(text(result, "error") == "" && number(result, "facts_summary.packages") > 50 && text(result, "facts_summary.os.version_id") == "12", "%s: %v", m.name, result)
		check(m.logins() > 0, "no login at %s", m.name)
	}
	total := number(r.api.get("/api/v1/findings/counts"), "total")
	check(total == 0, "an access check has made %d findings", total)
}

func (r *run) scan() {
	scan := r.ended(text(r.api.call("POST", "/api/v1/scans", map[string]any{"tags": []string{"lab"}}, 201), "id"))
	check(text(scan, "state") == "completed" && number(scan, "machines") == 2, "the scan: %v", scan)
	for _, m := range []*machine{r.repaired, r.stays} {
		f := r.finding(m)
		check(text(f, "verdict") == "exposed" && text(f, "state") == "open" && text(f, "installed_version") == oldBuild && text(f, "fixed_version") == newBuild, "%s: %v", m.name, f)
	}
	d := r.api.get("/api/v1/findings/" + text(r.finding(r.stays), "id"))
	links := list(d, "chain.links")
	check(len(links) == 3 && text(links[0], "kind") == "version" && text(links[0], "outcome") == "holds", "the first link of the chain: %v", at(d, "chain"))
	check(text(links[1], "outcome") == "holds" && len(list(links[1], "reads")) > 0 && len(list(links[1], "missing")) == 0, "the condition: %v", links[1])
	check(strings.HasPrefix(text(links[1], "quotes.0.url"), "https://") && text(links[1], "quotes.0.quote") != "", "the condition has no source: %v", links[1])
	fixes := list(r.api.get("/api/v1/fixes"), "items")
	found := false
	for _, f := range fixes {
		if text(f, "package") == "openssh" && text(f, "kind") == "update" {
			found = true
			check(number(f, "machines") == 2 && at(r.api.get("/api/v1/fixes/"+text(f, "key")), "key") == at(f, "key"), "the fix: %v", f)
		}
	}
	check(found, "no update for openssh: %v", fixes)
	// The dashboard names the one thing to do, and the list has one row for both machines.
	// With version data there are more, and OpenSSH comes first: it is the one that applies here.
	r.admin.page("/", r.alone("1 to fix", "1 High", "One step closes 1 CVE that applies here")...).has("OpenSSH is out of date", "Update to 1:9.2p1-2+deb12u", "on db-01, web-01", "all 2 machines")
	r.openssh = r.admin.page("/vulnerabilities", r.alone("1 to fix", "1 of 2 CVEs Yes")...).has("db-01, web-01").find(`href="(/vulnerabilities/[A-Za-z0-9_-]+)"[^>]*>OpenSSH is out of date`)
	// What is installed, what closes it, what to type, and why it applies here: all of it on one page.
	page := r.admin.page(r.openssh, oldBuild+" to 1:9.2p1-2+deb12u", "Run this on db-01 and web-01", "No restart of the machine", "Yes on all 2 machines",
		"There: The fix is missing "+oldBuild, "There: An ssh server is set to start, or one is running", "There: LoginGraceTime is not 0 for every ssh server LoginGraceTime 120", newBuild)
	r.admin.page("/cve/CVE-2025-26465", "2 machines have it", "VerifyHostKeyDNS is not set in /etc/ssh/ssh_config").hasNot("could not be opened")
	check(strings.Contains(page.find(`(?s)<div class="cmd[^"]*"><code[^>]*>(.*?)</code>`), "--only-upgrade"), "the page has no command to copy: %s", page.main())
	r.admin.page("/cve/"+cve, "2 machines have it", "db-01", "web-01", "LoginGraceTime 120")
	r.admin.page("/machines/"+r.stays.id, r.alone("1 High", "1 of 2 CVEs Yes")...).has("Debian 12", "Scanned today", "OpenSSH is out of date")
	r.leads("/findings/"+text(d, "finding.id"), r.openssh) // a link in a mail of before
	a := r.api.do("GET", "/api/v1/findings/export?state=open&columns=machine,detection_id,verdict", "", nil)
	rows, _ := strconv.Atoi(a.header.Get("Provaset-Rows"))
	check(rows > 0 && strings.Count(string(a.body), "\n") == rows+1, "the export says %d rows: %s", rows, a.body)
}

// update installs packages of Debian on a machine, as apt would. The sshd that runs stays the old one.
func (r *run) update(m *machine, list []deb) {
	files := ""
	for _, p := range list {
		files += " /tmp/" + p.name + ".deb"
		docker("cp", filepath.Join(r.packages, p.file()), m.container+":/tmp/"+p.name+".deb")
	}
	out := m.sh("dpkg --force-confold -i" + files + " 2>&1 || true")
	version := m.sh("dpkg-query -W -f '${Version} ${Status}' openssh-server")
	check(version == list[len(list)-1].version+" install ok installed", "the update was not installed (%s):\n%s", version, out)
}

func (r *run) repair() {
	r.update(r.repaired, packages)
	before := r.finding(r.repaired)
	again := func() any {
		// "Check again" on the finding.
		scan := r.ended(text(r.api.call("POST", "/api/v1/findings/check", map[string]any{"ids": []string{text(before, "id")}}, 201), "id"))
		check(text(scan, "state") == "completed" && number(scan, "machines") == 1, "check again: %v", scan)
		return scan
	}
	// The package has the fix, and the sshd that runs is the old one. That is no
	// end, and every page that knows it says so.
	again()
	if r.until == "repair half" {
		stop("look")
	}
	f := r.finding(r.repaired)
	check(text(f, "state") == "open" && text(f, "verdict") == "version_unknown" && text(f, "fix.kind") == "restart", "an update without a restart: %v", f)
	r.leads("/findings/"+text(f, "id"), r.openssh) // the same thing as before, with its person and its date
	// The page names one flaw of each machine, and with version data that can be another one.
	r.admin.page(r.openssh, r.alone("sshd still runs from a program file of before the update: it has to be restarted")...).has("Restart sshd", "Yes on 1 machine", "not checked on 1")
	r.admin.page("/machines/"+r.repaired.id, "An update waits for a restart: sshd runs since before it.")
	r.admin.page("/cve/"+cve, "1 machine has it, 1 not known", "The update is installed, the old version still runs")
	r.admin.page("/", r.alone("1 to fix")...).has("on db-01, web-01").hasNot("OpenSSH client is out of date")
	check(len(list(r.api.get("/api/v1/machines?restart=true"), "items")) == 1, "the machines that wait for a restart")
	docker("restart", "-t", "2", r.repaired.container)
	r.repaired.up()
	scan := again()
	f = r.finding(r.repaired)
	check(len(list(r.api.get("/api/v1/machines?restart=true"), "items")) == 0, "a machine still waits for a restart")
	check(text(f, "state") == "resolved" && text(f, "resolution") == "fixed_version" && text(f, "id") == text(before, "id"), "after the update: %v", f)
	check(text(r.finding(r.stays), "state") == "open", "the finding of the other machine is gone too")
	changes := r.api.get("/api/v1/scans/" + text(scan, "id") + "/changes?kind=resolved")
	check(number(changes, "counts.resolved") >= 1, "what the scan changed: %v", changes)
	history := r.api.get("/api/v1/findings/" + text(f, "id") + "/history")
	check(len(list(history, "items")) == 3, "the history: %v", history)
	r.admin.page("/cve/"+cve, "1 machine has it").hasNot("1 not known")
	r.admin.page("/machines/"+r.repaired.id+"/history", "openssh-server updated "+oldBuild+" to "+newBuild).hasNot("waits for a restart")
	// The other flaw of OpenSSH needs a later build, so the thing is still there, with that flaw only.
	r.admin.page(r.openssh, r.alone("For CVE-2025-26465")...).has(newBuild).hasNot("it has to be restarted", "Restart sshd")
	r.versionsRepaired()
}

func (r *run) stopped() {
	before := r.finding(r.stays)
	docker("stop", "-t", "2", r.stays.container)
	scan := r.checkAgain(r.stays)
	check(text(scan, "state") == "failed" || text(scan, "state") == "completed_with_errors", "a scan of a machine that is off: %v", scan)
	f := r.finding(r.stays)
	check(text(f, "state") == "open" && text(f, "last_seen_at") == text(before, "last_seen_at"), "the finding of a machine that is off: %v", f)
	m := r.api.get("/api/v1/machines/" + r.stays.id)
	check(text(m, "last_error") != "" && text(m, "access.error_kind") == "unreachable" && text(m, "last_good_scan_at") != "", "the machine: %v", m)
	r.admin.page("/settings/logins/refused", "db-01", "No answer")
	// Nobody takes the numbers for those of all machines: the dashboard names it, with the way to repair it.
	r.admin.page("/", "db-01 was not read", "Not scanned db-01 No answer Fix")
	r.admin.page("/machines", "db-01", "Not scanned No answer")
	r.admin.page(r.openssh, "db-01", "Not scanned since: no answer")
	r.admin.page("/scans/"+text(scan, "id"), "Not scanned", "No answer", "Fix")
	r.admin.page("/machines/"+r.stays.id, "It did not answer", "What stands here is from")
	r.hook.expect("machine.unreachable")
}

func (r *run) replaced() {
	docker("start", r.stays.container)
	r.stays.up()
	r.stays.sh("rm /etc/ssh/ssh_host_*_key*; ssh-keygen -A >/dev/null; kill -HUP 1")
	time.Sleep(time.Second)
	r.stays.up()
	logins := r.stays.logins()
	scan := r.checkAgain(r.stays)
	check(text(scan, "state") == "failed", "a scan of a machine with another host key: %v", scan)
	check(r.stays.logins() == logins, "somebody has logged in to a machine with an unknown host key")
	check(text(r.finding(r.stays), "state") == "open", "a refused scan has closed the finding")
	check(text(r.api.get("/api/v1/machines/"+r.stays.id), "host_key") == "changed", "the change is not visible")
	r.hook.expect("host_key.changed")

	r.admin.page("/settings", "A host key has changed")
	r.admin.page("/settings/logins/host-keys", "db-01", "Changed today")
	key := "/settings/logins/host-keys/" + r.stays.id
	page := r.admin.page(key, "db-01 shows another host key", "Until ", "Since today")
	first := r.admin.raw(key+"/decide", url.Values{"do": {"approve"}, "shown": {page.find(`name="shown" value="([^"]+)"`)}})
	check(first.status == 303 && text(r.api.get("/api/v1/machines/"+r.stays.id), "host_key") == "changed", "a changed key is approved like a first one: %d %s", first.status, first.main())
	page.submit(key+"/change", url.Values{"what": {"keep"}}, 400) // nobody compared, no reason
	page.submit(key+"/change", url.Values{"what": {"keep"}, "why": {"The lab made new keys"}}, 303)
	check(text(r.api.get("/api/v1/machines/"+r.stays.id), "host_key") == "approved", "the changed key does not count")
	scan = r.checkAgain(r.stays)
	check(text(scan, "state") == "completed" && text(r.finding(r.stays), "state") == "open", "after the approval: %v", scan)
}

func (r *run) exception() {
	id := text(r.finding(r.stays), "id")
	end := time.Now().AddDate(0, 0, 30).Format(time.DateOnly)
	open := number(r.api.get("/api/v1/findings/counts?state=open"), "total")
	bad := r.api.do("POST", "/api/v1/exceptions", "application/json", strings.NewReader(`{"kind":"accepted_risk","scope":"finding","ids":["`+id+`"],"expires_at":"`+end+`"}`))
	check(bad.status == 400 && text(bad.data, "error.field") == "reason", "an exception without a reason: %s", bad.body)
	made := r.api.call("POST", "/api/v1/exceptions", map[string]any{"kind": "accepted_risk", "scope": "finding", "ids": []string{id}, "reason": "Only the lab can reach it", "expires_at": end}, 201)
	f := r.finding(r.stays)
	check(text(f, "state") == "accepted" && text(f, "verdict") == "exposed" && number(made, "findings") == 1, "an accepted finding: %v", f)
	check(number(r.api.get("/api/v1/findings/counts?state=open"), "total") == open-1, "it is still counted as open")
	r.checkAgain(r.stays)
	check(text(r.finding(r.stays), "state") == "accepted", "a scan has ended the exception")
	r.api.call("POST", "/api/v1/exceptions/revoke", map[string]any{"ids": []string{text(made, "exceptions.0.id")}}, 200)
	check(text(r.finding(r.stays), "state") == "open", "the finding does not come back")

	// The same by hand, for the whole thing on both machines.
	r.admin.page(r.openssh+"?ask=accepted", "Accept the risk").submit(r.openssh, url.Values{"reason": {""}, "until": {end}}, 422)
	r.admin.page(r.openssh+"?ask=accepted").submit(r.openssh, url.Values{"reason": {"The lab ends tonight"}, "until": {end}}, 303)
	r.admin.page(r.openssh, "Accepted", "Anna Smith accepted the risk The lab ends tonight")
	r.admin.page("/vulnerabilities").hasNot("OpenSSH is out of date")
	r.admin.page("/vulnerabilities?st=accepted", "OpenSSH is out of date")
	check(text(r.finding(r.stays), "state") == "accepted" && text(r.finding(r.stays), "verdict") == "exposed", "an accepted finding: %v", r.finding(r.stays))
	r.admin.page(r.openssh).submit(r.openssh, url.Values{"status": {"open"}}, 303)
	r.admin.page("/vulnerabilities", "OpenSSH is out of date")
	check(text(r.finding(r.stays), "state") == "open" && number(r.api.get("/api/v1/findings/counts?state=open"), "total") == open, "not everything came back")
}

func (r *run) reports() {
	r.api.call("PATCH", "/api/v1/findings/"+text(r.finding(r.stays), "id"), map[string]any{"owner": "Lab", "due_at": time.Now().AddDate(0, 0, 14).Format(time.DateOnly), "note": "waits for the window"}, 200)
	begins := map[string]string{"pdf": "%PDF-", "html": "<!doctype html>", "xlsx": "PK\x03\x04", "json": "{", "zip": "PK\x03\x04", "docx": "PK\x03\x04", "pptx": "PK\x03\x04"}
	files := 0
	form, _ := webform.Find(string(r.admin.page("/reports").body), "/reports")
	kinds := form.Names["type"]
	check(len(kinds) == 5, "%d kinds of reports", len(kinds))
	// The page shows each of them before anybody makes it, also with the lists of a whole
	// distribution behind it. It gives up after a moment, and with these lists the race detector
	// needs more than that.
	slow := patience > 1 && r.release != ""
	if slow {
		fmt.Println("  not looked at: the previews, which the race detector makes too slow with version data")
	}
	for _, kind := range kinds {
		if kind != "machine" && !slow { // that one has to be chosen
			r.admin.page("/reports?type="+kind).hasNot("No preview", "too large to show here")
		}
	}
	// The kinds of version 1 are still there for who asks for them through the API.
	catalogue := at(r.api.get("/api/v1/report-catalogue"), "types").([]any)
	check(len(catalogue) >= len(kinds)+9, "%d types in the catalogue", len(catalogue))
	types := 0
	for _, x := range catalogue {
		kind, formats := text(x, "type"), []string{}
		if kind == "vulnerability" || kind == "cve" || kind == "machine" { // about one thing: the browser makes them
			continue
		}
		types++
		for _, f := range at(x, "formats").([]any) {
			formats = append(formats, fmt.Sprint(f))
		}
		check(len(formats) > 0, "the catalogue has no file for %s", kind)
		body := map[string]any{"type": kind, "title": "Lab " + kind, "formats": formats}
		if period := text(x, "period.kind"); period != "" && period != "<nil>" {
			body["period"] = map[string]any{"kind": "last_days", "days": 30}
		}
		made := r.api.call("POST", "/api/v1/reports", body, 201)
		id := text(made, "reports.0.id")
		var report any
		wait("the report "+kind, 3*time.Minute, func() bool {
			report = r.api.get("/api/v1/reports/" + id)
			return text(report, "state") == "ready" || text(report, "state") == "failed"
		})
		check(text(report, "state") == "ready", "the report %s: %v", kind, report)
		r.admin.page("/reports/"+id, "Lab "+kind, "Made by")
		if kind == "executive" {
			r.executive = id
		}
		for _, format := range formats {
			a := r.api.do("GET", "/api/v1/reports/"+id+"/files/"+format, "", nil)
			check(a.status == 200 && strings.HasPrefix(strings.ToLower(string(a.body[:min(20, len(a.body))])), strings.ToLower(begins[format])), "%s as %s: %d %.60q", kind, format, a.status, a.body)
			check(a.header.Get("Provaset-SHA256") == fmt.Sprintf("%x", sha256.Sum256(a.body)), "%s as %s has another digest", kind, format)
			check(strings.HasPrefix(a.header.Get("Content-Disposition"), "attachment;"), "%s as %s is no download", kind, format)
			switch format {
			case "zip", "xlsx":
				z, err := zip.NewReader(bytes.NewReader(a.body), int64(len(a.body)))
				check(err == nil && len(z.File) > 2, "%s as %s: %v", kind, format, err)
			case "json":
				check(json.Valid(a.body), "%s: the JSON is broken", kind)
				r.versionReport(kind, a.body)
			case "html":
				check(!regexp.MustCompile(`(?i)<script|src=["']?http|url\(["']?http`).Match(a.body), "%s as HTML asks another server or has a script", kind)
			}
			files++
		}
	}
	fmt.Printf("  %d files of %d types\n", files, types)
	r.hook.expect("report.ready")
}

func (r *run) schedule() {
	when := time.Now().UTC().Add(time.Minute).Truncate(time.Minute)
	if time.Until(when) < 15*time.Second {
		when = when.Add(time.Minute)
	}
	s := r.api.call("POST", "/api/v1/schedules", map[string]any{"name": "Lab", "tags": []string{"lab"}, "enabled": true, "cadence": map[string]any{"kind": "daily", "hour": when.Hour(), "minute": when.Minute(), "zone": "UTC"}}, 201)
	id := text(s, "id")
	check(text(s, "next_run_at") == when.Format(time.RFC3339), "the next run is %s and not %s", text(s, "next_run_at"), when)
	var scan any
	wait("the schedule", 3*time.Minute, func() bool {
		scan = at(r.api.get("/api/v1/scans?schedule="+id), "items.0")
		return scan != nil
	})
	scan = r.ended(text(scan, "id"))
	check(text(scan, "trigger") == "schedule" && text(scan, "state") == "completed" && number(scan, "machines") == 2, "the scan of the schedule: %v", scan)
	s = r.api.get("/api/v1/schedules/" + id)
	check(text(s, "next_run_at") == when.AddDate(0, 0, 1).Format(time.RFC3339), "the run after it: %v", s)
	off := false
	r.api.call("PATCH", "/api/v1/schedules/"+id, map[string]any{"enabled": off}, 200)
}

func (r *run) messages() {
	r.hook.mu.Lock()
	defer r.hook.mu.Unlock()
	check(len(r.hook.problems) == 0, "messages that cannot be trusted: %v", r.hook.problems)
	check(r.hook.kinds["finding.exposed"] > 0, "no message about an exposed finding: %v", r.hook.kinds)
	for _, never := range []string{hookKey, r.api.token, "/home/provaset", "LoginGraceTime"} {
		check(!strings.Contains(r.hook.all.String(), never), "a message has %q", never)
	}
	fmt.Printf("  %v\n", r.hook.kinds)
}

func (r *run) roles() {
	page := r.admin.page("/settings/users/new").submit("/settings/users/new", url.Values{"name": {"vera"}, "dn": {"V. Example"}, "role": {"viewer"}}, 200)
	first := page.read(`([a-z]{4}-[a-z]{4}-[0-9]{4}-[a-z]{4}-[a-z]{4})`)
	viewer := newClient(r.c.address(), r.c.roots, r.seen)
	viewer.page("/login").submit("/login", url.Values{"name": {"vera"}, "pw": {first}}, 303)
	check(viewer.do("GET", "/machines", "", nil).status != 200, "a one-time password opens the console")
	viewer.page("/account").submit("/account/password", url.Values{"new": {"nine grey herons"}, "rep": {"nine grey herons"}}, 303)
	r.secrets = append(r.secrets, "nine grey herons")
	viewer.page("/machines", "web-01")
	for _, x := range [][2]string{{"POST", "/api/v1/scans"}, {"POST", "/api/v1/exceptions"}, {"PATCH", "/api/v1/findings"}, {"GET", "/api/v1/credentials"}, {"GET", "/settings/users"}, {"GET", "/settings/audit"}, {"POST", "/credentials/generate"}} {
		a := viewer.do(x[0], x[1], "application/json", strings.NewReader("{}"))
		check(a.status == 403, "a viewer gets %d for %s %s", a.status, x[0], x[1])
	}
	check(r.api.do("POST", "/api/v1/targets", "application/json", strings.NewReader(`{"off":true}`)).status == 403, "a token of an operator sets due dates")
	check(r.api.do("GET", "/machines", "", nil).status != 200, "a token opens a page")
	nobody := newClient(r.c.address(), r.c.roots, r.seen)
	check(nobody.do("GET", "/api/v1/machines", "", nil).status == 401, "the API answers without a token")
	r.admin.page("/settings/audit?out=denied&when=any", "vera", "Asked for something without the role")
}

// slowScan starts a scan that hangs: one machine is paused.
func (r *run) slowScan() string {
	docker("pause", r.stays.container)
	id := text(r.api.call("POST", "/api/v1/scans", map[string]any{"tags": []string{"lab"}}, 201), "id")
	wait("the scan to run", 30*time.Second, func() bool {
		p := r.api.get("/api/v1/scans/" + id + "/progress")
		return text(p, "state") == "running" && number(p, "done") == 1 && number(p, "counts.running") == 1
	})
	page := r.admin.page("/machines/"+r.stays.id, "Scanning "+r.stays.name, "Open the scan")
	check(strings.Contains(string(page.body), `href="/scans/`+id+`"`), "the page of a machine does not lead to its scan")
	return id
}

func (r *run) killed() {
	before := r.finding(r.stays)
	id := r.slowScan()
	r.c.end(syscall.SIGKILL)
	docker("unpause", r.stays.container)
	r.c.start()
	r.afterRestart(id, before)
}

func (r *run) afterRestart(id string, before any) {
	scan := r.api.get("/api/v1/scans/" + id)
	check(text(scan, "state") == "interrupted", "the scan after a restart: %v", scan)
	states := map[string]int{}
	for _, t := range list(r.api.get("/api/v1/scans/"+id+"/targets"), "items") {
		states[text(t, "state")]++
	}
	check(states["interrupted"] == 1 && states["completed"] == 1, "its machines: %v", states)
	f := r.finding(r.stays)
	check(text(f, "state") == "open" && text(f, "last_seen_at") == text(before, "last_seen_at"), "a scan that was cut off has changed the finding: %v", f)
	r.admin.page("/") // the session is still there
	check(text(r.checkAgain(r.stays), "state") == "completed", "no scan works after the restart")
}

func (r *run) terminated() {
	before := r.finding(r.stays)
	id := r.slowScan()
	begin := time.Now()
	err := r.c.end(syscall.SIGTERM)
	docker("unpause", r.stays.container)
	check(err == nil, "the console does not end with 0: %v", err)
	took := time.Since(begin)
	check(took < 10*time.Second, "it took %s to end, and Docker would have killed it", took)
	fmt.Printf("  it ended after %s\n", took.Round(10*time.Millisecond))
	r.c.start()
	r.afterRestart(id, before)
}

// stopAll presses the button for an emergency while a machine is being read,
// and looks on the machine itself whether somebody is still connected.
func (r *run) stopAll() {
	before := r.finding(r.stays)
	id := r.slowScan()
	begin := time.Now()
	a := r.admin.page("/stop", "1 machine is being read").submit("/stop", url.Values{"reason": {"storage alarm"}}, 303)
	took := time.Since(begin)
	docker("unpause", r.stays.container)
	r.admin.page(a.next(), "Nothing is connected to a machine any more", "Not scanned 1 machine")
	fmt.Printf("  the page came back after %s\n", took.Round(10*time.Millisecond))
	// A line of the table of the system is a connection to port 22 (0016) that is
	// open (01).
	connected := func() int {
		n := 0
		for _, l := range strings.Split(docker("exec", r.stays.container, "cat", "/proc/net/tcp"), "\n") {
			if f := strings.Fields(l); len(f) > 3 && strings.HasSuffix(f[1], ":0016") && f[3] == "01" {
				n++
			}
		}
		return n
	}
	check(connected() == 0, "%d connections to the ssh server are open after the stop", connected())
	scan := r.api.get("/api/v1/scans/" + id)
	check(text(scan, "state") == "cancelled" && number(scan, "machines_failed") == 0, "the scan after the stop: %v", scan)
	f := r.finding(r.stays)
	check(text(f, "state") == "open" && text(f, "last_seen_at") == text(before, "last_seen_at"), "the stop has changed the finding: %v", f)

	check(r.c.end(syscall.SIGTERM) == nil, "the console does not end")
	r.c.start()
	r.admin.page("/", "All scans are stopped", "storage alarm")
	r.api.call("POST", "/api/v1/scans", map[string]any{"tags": []string{"lab"}}, 409)
	check(connected() == 0, "the console connects after its start, and everything is stopped")

	a = r.admin.page("/stop", "All scans are stopped").submit("/stop/lift", nil, 303)
	check(a.next() == "/scans/"+id, "after the end the page is %s", a.next())
	a = r.admin.page(a.next(), "Stopped by Anna Smith", "1 of 2 machines were scanned before. What was open on the others still is.", "Scan the other 1").submit("/scans", nil, 303)
	rest := strings.TrimPrefix(a.next(), "/scans/")
	wait("the scan of the rest", time.Minute, func() bool { return text(r.api.get("/api/v1/scans/"+rest), "state") == "completed" })
	check(number(r.api.get("/api/v1/scans/"+rest), "machines") == 1, "the rest is more than one machine")
}

func (r *run) backup() {
	file := filepath.Join(r.dir, "backup.db")
	r.c.must("backup", "--config", r.c.config, "--output", file)
	marked := r.api.call("PATCH", "/api/v1/machines/"+r.stays.id, map[string]any{"notes": "after the backup"}, 200)
	check(text(marked, "notes") != "", "the change after the backup")
	total := number(r.api.get("/api/v1/findings/counts"), "total")
	check(r.c.end(syscall.SIGTERM) == nil, "the console does not end")
	data := filepath.Join(r.c.dir, "data")
	if err := os.Rename(data, data+"-lost"); err != nil {
		stop("%v", err)
	}
	if err := os.Mkdir(data, 0o700); err != nil {
		stop("%v", err)
	}
	raw, err := os.ReadFile(file)
	check(err == nil, "%v", err)
	if err := os.WriteFile(filepath.Join(data, "console.db"), raw, 0o600); err != nil {
		stop("%v", err)
	}
	r.c.roots = nil // the self-signed certificate was lost too, and a new one is made
	r.c.start()
	r.admin.http.Transport.(*http.Transport).TLSClientConfig = r.c.roots
	r.api.http.Transport.(*http.Transport).TLSClientConfig = r.c.roots
	m := r.api.get("/api/v1/machines/" + r.stays.id)
	check(text(m, "notes") == "", "the backup has a change that was made after it")
	check(number(r.api.get("/api/v1/findings/counts"), "total") == total, "findings are missing after the restore")
	r.admin.page("/reports/"+r.executive, "Lab executive", "Made by")
	check(text(r.checkAgain(r.stays), "state") == "completed", "the restored key does not open the machine")
}

func (r *run) rotate() {
	check(r.c.end(syscall.SIGTERM) == nil, "the console does not end")
	fresh := make([]byte, 32)
	rand.Read(fresh)
	next := filepath.Join(r.c.dir, "master-2.key")
	if err := os.WriteFile(next, []byte(base64.StdEncoding.EncodeToString(fresh)+"\n"), 0o600); err != nil {
		stop("%v", err)
	}
	r.c.must("rotate-master-key", "--config", r.c.config, "--new-key-file", next)
	if out, err := r.c.run("check-config", "--config", r.c.config); err != nil {
		stop("%s", out)
	}
	cmd := exec.Command(r.c.binary, "console", "--config", r.c.config)
	cmd.Env = r.c.env
	out, err := cmd.CombinedOutput()
	check(err != nil && strings.Contains(string(out), "master"), "the console starts with the old master key: %v %s", err, out)
	raw, err := os.ReadFile(r.c.config)
	check(err == nil, "%v", err)
	if err := os.WriteFile(r.c.config, regexp.MustCompile(`(?m)^master_key_file: .*$`).ReplaceAll(raw, []byte("master_key_file: "+next)), 0o644); err != nil {
		stop("%v", err)
	}
	r.c.start()
	check(text(r.checkAgain(r.stays), "state") == "completed", "the key does not open the machine after the rotation")
	r.secrets = append(r.secrets, base64.StdEncoding.EncodeToString(fresh), string(fresh))
}

// silentServer asks the program itself, on the address that the machines of the
// lab know as their gateway: an nginx with server_tokens off.
func (r *run) silentServer() {
	ln, err := net.Listen("tcp", r.l.prefix+"1:0")
	if err != nil {
		stop("%v", err)
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", "nginx") })}
	go server.Serve(ln)
	defer server.Close()
	id := text(r.api.call("POST", "/api/v1/machines", map[string]any{"kind": "web", "name": "shop", "url": "http://" + ln.Addr().String()}, 201), "id")
	scan := r.checkAgain(&machine{id: id})
	m := r.api.get("/api/v1/machines/" + id)
	check(text(scan, "state") == "completed" && text(m, "version_state") == "undecided" && text(m, "last_error") == "", "a server that hides its version: %v", m)
	r.admin.page("/machines/"+id, "The server shows no version that a detection could compare, so nothing could be decided.", "Nothing could be compared").hasNot("Nothing to fix", "0 Critical")
	r.admin.page("/", "Last scan", "shop. Nothing could be compared", "Not compared").hasNot("Nothing to fix")
	r.admin.page("/machines?st=not_compared", "shop", "The server shows no version")
}

// removed takes the package away and leaves the server: in a container nothing
// stops it. The scan then logs in through the very program that is said to be gone.
func (r *run) removed() {
	before := r.finding(r.stays)
	check(text(before, "state") == "open", "the finding before: %v", before)
	r.stays.sh("dpkg --purge --force-all openssh-server openssh-sftp-server openssh-client >/dev/null 2>&1; test ! -e /usr/sbin/sshd")
	scan := r.checkAgain(r.stays)
	check(text(scan, "state") == "completed", "the scan through a removed server: %v", scan)
	f := r.finding(r.stays)
	check(text(f, "id") == text(before, "id") && text(f, "state") == "open" && text(f, "verdict") == "version_unknown" && text(f, "fix.kind") == "stop", "a server without its package: %v", f)
	r.leads("/findings/"+text(f, "id"), r.openssh)
	r.admin.page(r.openssh, "Stop the old program on db-01", "The package is gone, and its program still runs.")
	r.admin.page("/cve/"+cve, "db-01", "No machine is known to have it", "The package is gone, and its program still runs").hasNot("No machine has it")
	r.admin.page("/machines/"+r.stays.id, "No package of it is installed any more, and it still runs: sshd.")
}

// byHand does with the forms of the pages alone what the steps before do with the API: a
// machine, its login, its key, the first scan, somebody who takes care, a scan that finds the
// same again, the update that the page names, and the scan that closes it. Nothing here needs
// JavaScript.
func (r *run) byHand() {
	m := r.l.host("cache-01", r.image, 13)
	a := r.admin.page("/machines/new", "Add a machine").submit("/machines", url.Values{"addr": {m.address}, "mname": {m.name}, "mowner": {"Lab"}}, 303)
	m.id = idIn(a.next())
	page := r.admin.page(a.next(), "Run this on "+m.name, "Let Provaset in")
	m.sh(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page.find(`(?s)<div class="cmd[^"]*"><code[^>]*>(.*?)</code>`), "")))
	page = r.admin.page(page.submit("/machines/"+m.id+"/host-key/fetch", nil, 303).next(), "Compare the key", "Show the key on "+m.name+" itself")
	check(m.logins() == 0, "somebody has logged in to %s before its key was compared", m.name)
	// The whole output of the command, as somebody selects it. A field of one line has no line breaks.
	printed := strings.ReplaceAll(m.sh(html.UnescapeString(page.find(`<code[^>]*>([^<]*ssh-keygen -l [^<]*)</code>`))), "\n", " ")
	other := page.submit("/machines/"+m.id+"/host-key", url.Values{"line": {"256 SHA256:" + strings.Repeat("A", 43) + " root@lab (ED25519)"}}, 303).next()
	page = r.admin.page(r.admin.page(other, "These are two different keys").find(`href="([^"]*)"[^>]*>(?:<svg.{0,200}?</svg>)?Compare again`), "Compare the key")
	page.submit("/machines/"+m.id+"/host-key", url.Values{"line": {printed}}, 303)
	wait("the check of the login", time.Minute, func() bool {
		page = r.admin.page("/machines/new?machine=" + m.id)
		return strings.Contains(page.text, "Start the first scan")
	})
	page.has("Login provaset", "Software", "packages")
	page.submit("/machines/"+m.id+"/check", nil, 303)
	first := text(r.api.get("/api/v1/scans?machine="+m.id), "items.0.id")
	r.ended(first)
	page = r.admin.page("/machines/"+m.id, "Scanned today", "OpenSSH is out of date", "Update to 1:9.2p1-2+deb12u")
	r.admin.page("/scans/"+first, "New", "OpenSSH is out of date") // what the scan has found stands on its page
	at0 := page.find(`href="(/vulnerabilities/[A-Za-z0-9_-]+)[^"]*"[^>]*>OpenSSH is out of date`)

	// Somebody takes it on. What people say closes nothing: the next scan finds the same.
	form := r.admin.page(at0, "Nobody", m.name)
	form.submit(at0, url.Values{"status": {"in_progress"}, "person": {form.find(`<option value="(user:[a-z2-7]{26})"[^>]*>Anna Smith<`)}}, 303)
	r.admin.page(at0, "Anna Smith took it", "Anna Smith began with it")
	r.admin.page("/vulnerabilities?who=me", "OpenSSH is out of date", "Anna Smith")
	look := func() answer {
		to := r.admin.page(at0).submit(at0+"/check", nil, 303).next()
		r.ended(regexp.MustCompile(`scan=([a-z2-7]{26})`).FindStringSubmatch(to)[1])
		return r.admin.page(to)
	}
	look().has("the update is not installed yet")

	list, build := latest, lastBuild
	if r.release != "" {
		build = r.admin.page(at0).read(` to (1:9\.2p1-2\+deb12u\d+) `)
		openssl := page.read(`OpenSSL is out of date Update to (3\.0\.[0-9a-z.~+-]+)`)
		list = today(r.packages, build, openssl)
	}
	r.update(m, list)
	docker("restart", "-t", "2", m.container)
	m.up()
	switch done := look(); {
	case r.only == "": // the others have it still
		done.has(m.name + " is fixed. Still")
	case r.release != "": // it is the only machine, and Debian has no repair for some of the flaws yet
		done.has(m.name+" has the update", "closed").hasNot("the update is not installed yet")
	default:
		done.has("Fixed today", m.name)
	}
	r.admin.page(at0, "Anna Smith took it") // and who did it is not forgotten
	r.admin.page("/machines/"+m.id+"/history", "Fixed: OpenSSH is out of date", "openssh-server updated "+oldBuild+" to "+build)
	r.admin.page("/cve/"+cve, m.name, build+" has the fix")
	r.admin.page("/scans/"+text(r.api.get("/api/v1/scans?machine="+m.id), "items.0.id"), "Fixed", build+" is installed")
	r.admin.page("/machines/" + m.id).hasNot("OpenSSH is out of date")
}

func (r *run) leaks() {
	first := r.hook.count("destination.test")
	to := r.admin.page("/settings/notifications").find(`href="(/settings/notifications/[a-z2-7]{26})"`)
	r.admin.page(to).submit(to+"/test", nil, 303) // the secret of the webhook survived the rotation
	check(r.hook.count("destination.test") == first+1, "the webhook gets nothing after the rotation")
	r.messages()

	r.admin.page("/settings/logins/"+r.key, r.publicKey)
	audit := r.admin.do("GET", "/settings/audit/export", "", nil)
	check(audit.status == 200 && bytes.Count(audit.body, []byte("\n")) > 50, "the audit log: %d", audit.status)
	check(r.c.end(syscall.SIGTERM) == nil, "the console does not end")
	backup, _ := os.ReadFile(filepath.Join(r.dir, "backup.db"))
	// The search itself: what has to be there is found.
	// A page writes "+" as "&#43;", so a key in base64 has to be looked for in
	// what a browser reads, too.
	public, answers := r.publicKey, r.seen.all.Bytes()
	read := []byte(html.UnescapeString(string(answers)))
	check(bytes.Contains(read, []byte(public)) && bytes.Contains(backup, []byte(public)) && strings.Contains(r.c.log.String(), "msg=request"), "the search for secrets does not see the text it looks through")
	never := append([]string{"OPENSSH PRIVATE KEY", "openssh-key-v1", "$argon2id$"}, r.secrets...)
	for where, body := range map[string][]byte{"an answer": answers, "the text of an answer": read, "the log": []byte(r.c.log.String()), "the database": backup} {
		for _, s := range never {
			if where == "the database" && s == "$argon2id$" { // the hashes of passwords belong there
				continue
			}
			check(!bytes.Contains(body, []byte(s)), "%s has %.12q...", where, s)
		}
	}
	check(!strings.Contains(r.c.log.String(), "panic") && !strings.Contains(r.c.log.String(), "level=ERROR"), "the log has an error:\n%s", errorsOf(r.c.log.String()))
	fmt.Printf("  looked at %d answers with %d KB\n", r.seen.n, r.seen.all.Len()>>10)
}

func errorsOf(log string) string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "level=ERROR") || strings.Contains(l, "panic") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// hook is a receiver of webhooks that checks every signature.
type hook struct {
	url      string
	mu       sync.Mutex
	kinds    map[string]int
	problems []string
	all      bytes.Buffer
}

func newHook(certFile string) *hook {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		stop("%v", err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "webhook of the lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		stop("%v", err)
	}
	writePEM(certFile, "CERTIFICATE", der)
	h := &hook{kinds: map[string]int{}}
	s := httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	h.url = s.URL + "/hook"
	return h
}

func (h *hook) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.all.Write(body)
	problem := func(format string, args ...any) { h.problems = append(h.problems, fmt.Sprintf(format, args...)) }
	stamp := r.Header.Get("Provaset-Timestamp")
	mac := hmac.New(sha256.New, []byte(hookKey))
	fmt.Fprintf(mac, "%s.%s", stamp, body)
	if want := fmt.Sprintf("sha256=%x", mac.Sum(nil)); !hmac.Equal([]byte(want), []byte(r.Header.Get("Provaset-Signature"))) {
		problem("a wrong signature")
	}
	if n, _ := strconv.ParseInt(stamp, 10, 64); time.Since(time.Unix(n, 0)).Abs() > 5*time.Minute {
		problem("the timestamp %q", stamp)
	}
	var message struct {
		Events []struct{ Kind, Subject, URL string }
	}
	if err != nil || json.Unmarshal(body, &message) != nil || len(message.Events) == 0 {
		problem("a message without events: %.200s", body)
	}
	for _, e := range message.Events {
		h.kinds[e.Kind]++
	}
}

func (h *hook) count(kind string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.kinds[kind]
}

func (h *hook) expect(kind string) {
	wait("a message of the kind "+kind, time.Minute, func() bool { return h.count(kind) > 0 })
}
