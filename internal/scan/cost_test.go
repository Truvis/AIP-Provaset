package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/content"
	"provaset/internal/model"
	"provaset/internal/realtest/ask"
	"provaset/internal/spectest"
)

// What a scan costs a machine. Nobody had counted it when four lines of work came together, and a
// scan had grown to twice the commands of version 1. So two machines of the lab are recorded with
// every command and its answer, and this test scans the recordings with everything that the
// repository has: the detections, the conditions and the real tests.
//
// A new number is no fault by itself. Whoever needs more commands records the machines again and
// writes the number here, where a reviewer sees it (docs/SCAN_CONTROL.md section 8.4):
//
//	PROVASET_RECORD=openssh=<container>,nginx=<container> go test ./internal/scan -run TestWhatAScanCosts
//
// with containers of lab/images/ssh-vuln and lab/images/nginx-vuln-on.
var recordedMachines = []struct {
	name, account string
	commands      int // that the scan sends
	kilobytes     int // of answers
}{
	{"openssh", "nobody", 145, 187},
	{"nginx", "root", 163, 242},
}

// moreThanRecorded is how many commands beyond its recording new content may bring to a machine.
const moreThanRecorded = 5

type recordedAnswer struct {
	Out  []byte `json:"out,omitempty"`
	Err  string `json:"err,omitempty"`
	Code int    `json:"code,omitempty"`
}

// recordedMachine is an SSH server that answers from a recording, or asks a container and records.
type recordedMachine struct {
	container, account string

	mu      sync.Mutex
	answers map[string]recordedAnswer
	sent    []string
	bytes   int
	unknown []string
}

func TestWhatAScanCosts(t *testing.T) {
	set, err := content.LoadDir(filepath.Join(spectest.RepoRoot(t), "content"), true)
	if err != nil {
		t.Fatal(err)
	}
	record := map[string]string{}
	for _, pair := range strings.Split(os.Getenv("PROVASET_RECORD"), ",") {
		if name, container, ok := strings.Cut(pair, "="); ok {
			record[name] = container
		}
	}
	for _, c := range recordedMachines {
		t.Run(c.name, func(t *testing.T) {
			file := filepath.Join("testdata", "machines", c.name+".json.gz")
			m := &recordedMachine{container: record[c.name], account: c.account, answers: map[string]recordedAnswer{}}
			if m.container == "" {
				m.load(t, file)
			}
			rep := m.scan(t, set)
			checkReport(t, rep)
			tr := rep.Targets[0]
			if tr.Error != "" || len(tr.Findings) == 0 || tr.Inventory == nil || len(tr.Inventory.Programs) == 0 {
				t.Fatalf("nothing was scanned: %q, %d findings, %+v", tr.Error, len(tr.Findings), tr.Inventory)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.container != "" {
				m.save(t, file)
			}
			twice := map[string]int{}
			for _, line := range m.sent {
				if twice[line]++; twice[line] == 2 && !strings.Contains(line, "'/proc") {
					t.Errorf("sent again, and the answer cannot be another one: %s", line)
				}
			}
			again := len(m.sent) - len(twice)
			t.Logf("%d commands, %d of them again, %d KB of answers, %d not recorded, %d findings", len(m.sent), again, m.bytes>>10, len(m.unknown), len(tr.Findings))
			if len(m.sent) > c.commands+moreThanRecorded {
				t.Errorf("the scan sends %d commands, and %d are written down", len(m.sent), c.commands)
			}
			if m.bytes>>10 > c.kilobytes*11/10 {
				t.Errorf("the machine sends %d KB, and %d are written down", m.bytes>>10, c.kilobytes)
			}
			if len(m.sent) < c.commands-15 {
				t.Errorf("the scan sends %d commands, which is less than the %d that are written down. Write the new number down", len(m.sent), c.commands)
			}
			if again > 15 {
				t.Errorf("%d commands are sent again", again)
			}
			if len(m.unknown) > moreThanRecorded {
				t.Errorf("%d commands are not recorded:\n%s", len(m.unknown), strings.Join(m.unknown, "\n"))
			}
		})
	}
}

// scan scans the recording over SSH.
func (m *recordedMachine) scan(t *testing.T, set *content.Set) *model.Report {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go m.serve(l, signer)
	o := Options{testLedger: &ask.Ledger{}, testRest: -1}
	o.Open.SSHSigner = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	o.Open.SSHInsecureHostKey, o.Open.Warn, o.Open.Rest = true, io.Discard, -1
	rep, err := Run(context.Background(), set, []string{"ssh://scan@" + l.Addr().String()}, o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// TestTheAddedPartIsServed: before a person has read one, every detection of the repository comes in
// the part that may only add, and nothing of it has been asked by somebody else. What that part may
// ask has to be enough for all of them, with as much again for the days that come. CVE-2024-6387
// was not judged on a machine with one ssh server, where the limit was 100 commands.
func TestTheAddedPartIsServed(t *testing.T) {
	all, err := content.LoadDir(filepath.Join(spectest.RepoRoot(t), "content"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range recordedMachines {
		t.Run(c.name, func(t *testing.T) {
			sent := map[bool]int{}
			for _, with := range []bool{false, true} {
				set := *all
				set.Detections, set.Tests, set.Added = nil, nil, nil
				if with {
					added := *all
					added.Tests = nil
					set.Added, set.AddedInfo = &added, &model.AddedInfo{Status: model.BundleCurrent}
				}
				m := &recordedMachine{account: c.account, answers: map[string]recordedAnswer{}}
				m.load(t, filepath.Join("testdata", "machines", c.name+".json.gz"))
				tr := m.scan(t, &set).Targets[0]
				if tr.Error != "" || with && len(tr.Findings) == 0 {
					t.Fatalf("nothing was scanned: %q, %d findings", tr.Error, len(tr.Findings))
				}
				for _, x := range tr.Incomplete {
					if strings.Contains(x, "automatic detection") {
						t.Error(x)
					}
				}
				sent[with] = len(m.sent)
			}
			n := sent[true] - sent[false]
			t.Logf("%d commands without them and %d with them", sent[false], sent[true])
			if n < 20 || n > addedCommands/2 {
				t.Errorf("the added part sends %d commands, and %d are allowed", n, addedCommands)
			}
		})
	}
}

func (m *recordedMachine) load(t *testing.T, file string) {
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(z).Decode(&m.answers); err != nil {
		t.Fatal(err)
	}
}

func (m *recordedMachine) save(t *testing.T, file string) {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err := errors.Join(json.NewEncoder(z).Encode(m.answers), z.Close(), os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, b.Bytes(), 0o644)); err != nil {
		t.Fatal(err)
	}
}

func (m *recordedMachine) serve(l net.Listener, signer ssh.Signer) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
			config.AddHostKey(signer)
			_, channels, requests, err := ssh.NewServerConn(conn, config)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(requests)
			for c := range channels {
				channel, asked, err := c.Accept()
				if err != nil {
					return
				}
				go func() {
					defer channel.Close()
					for r := range asked {
						var p struct{ Line string }
						if r.Type != "exec" || ssh.Unmarshal(r.Payload, &p) != nil {
							r.Reply(false, nil)
							continue
						}
						r.Reply(true, nil)
						a := m.answer(p.Line)
						channel.Write(a.Out)
						channel.Stderr().Write([]byte(a.Err))
						channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(a.Code)}))
						return
					}
				}()
			}
		}()
	}
}

// answer is the one of the recording. A file that nobody asked for then is not there.
func (m *recordedMachine) answer(line string) recordedAnswer {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, line)
	a, known := m.answers[line]
	if !known && m.container != "" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", "exec", "-u", m.account, m.container, "sh", "-c", line)
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			a.Code = exit.ExitCode()
		} else if err != nil {
			a.Code = 255
		}
		a.Out, a.Err = out.Bytes(), errs.String()
		m.answers[line], known = a, true
	}
	if !known {
		m.unknown = append(m.unknown, line)
		_, files, _ := strings.Cut(line, " '--' ")
		for _, file := range strings.Fields(files) {
			a.Err += "stat: cannot statx " + file + ": No such file or directory\n"
		}
		a.Code = 1
	}
	m.bytes += len(a.Out)
	return a
}
