package collect

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"provaset/internal/model"
)

// much asks for facts of every kind that a scan of a usual server needs.
var much = []model.FactRequest{{Fact: model.FactKernel}, {Fact: model.FactSSHD}, {Fact: model.FactNginx}, {Fact: model.FactListeners},
	{Fact: model.FactUnit, Name: "ssh.service"}, {Fact: model.FactInstances, Name: "sshd"}, {Fact: model.FactFile, Path: "/etc/ssh/sshd_config"}}

// TestConnectionThatBreaks: a machine that is cut off in the middle has not told
// everything, whatever the place. Collect says so and returns no facts.
func TestConnectionThatBreaks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		whole := debianDevice(200, 20)
		tr := whole.open(t)
		login := whole.bytes()
		facts, err := Collect(t.Context(), tr, much)
		if err != nil || facts.OS == nil || len(facts.Pkg) != 200 || facts.SSHD == nil || facts.Nginx == nil || len(facts.Instances["sshd"]) == 0 {
			t.Fatalf("the whole machine: %v, %+v", err, facts.Unknown)
		}
		all := whole.bytes() - login
		tr.Close()
		const places = 10
		for i := range places {
			d := debianDevice(200, 20)
			d.cutAt = login + all*(i+1)/(places+1)
			tr := d.open(t)
			begin := time.Now()
			facts, err := Collect(t.Context(), tr, much)
			switch {
			case err == nil:
				t.Errorf("cut after %d of %d bytes: no error, and %d facts are not known", d.cutAt-login, all, len(facts.Unknown))
			case facts != nil || !errors.Is(err, ErrConnectionLost) || errors.Is(err, ErrNoLongerAnswers):
				t.Errorf("cut after %d of %d bytes: %v, facts %v", d.cutAt-login, all, err, facts != nil)
			case strings.Contains(err.Error(), "refused"): // the console takes that for a closed port
				t.Errorf("the text says that something was refused: %v", err)
			}
			if took := time.Since(begin); took > 5*time.Second {
				t.Errorf("cut after %d of %d bytes: noticed after %s", d.cutAt-login, all, took)
			}
			asked := len(d.asked())
			if _, err := tr.Stat(t.Context(), "/etc/os-release"); !errors.Is(err, ErrConnectionLost) || len(d.asked()) != asked {
				t.Errorf("the next command: %v", err)
			}
			tr.Close()
		}
	})
}

// TestConnectionThatBreaksLater: the same in the second half of a scan, which
// asks with Extend.
func TestConnectionThatBreaksLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := debianDevice(20, 5)
		tr := d.open(t)
		facts, err := Collect(t.Context(), tr, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.mu.Lock()
		d.cutAt = d.sent + 300
		d.mu.Unlock()
		if err := Extend(t.Context(), tr, facts, much); !errors.Is(err, ErrConnectionLost) {
			t.Errorf("%v", err)
		}
	})
}

// TestAnswerThatIsCutOff: servers send the exit code when the program ends, and
// some of its output can still be on the way. When the connection ends right
// there, the command looks good and half of the packages are missing. The end has
// to be known at once, and not a moment later: this can be the last command.
func TestAnswerThatIsCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for i := range 60 {
			d := debianDevice(20, 2)
			d.special = func(argv []string, ch ssh.Channel) bool {
				if !readsList(argv) {
					return false
				}
				text := d.files[dpkgStatus]
				half := strings.Index(text[len(text)/2:], "\n\n") + len(text)/2 + 2
				io.WriteString(ch, text[:half])
				exitStatus(ch, 0)
				d.mu.Lock()
				d.cutAt = d.sent // the next byte is lost
				d.mu.Unlock()
				io.WriteString(ch, text[half:])
				return true
			}
			tr := d.open(t)
			if i%2 == 0 {
				if facts, err := Collect(t.Context(), tr, nil); !errors.Is(err, ErrConnectionLost) {
					t.Fatalf("%v, and %d of 20 packages", err, len(facts.Pkg))
				}
			} else if data, err := tr.ReadFile(t.Context(), dpkgStatus, 1<<20); !errors.Is(err, ErrConnectionLost) {
				t.Fatalf("%v, and %d bytes of %d", err, len(data), len(d.files[dpkgStatus]))
			}
			tr.Close()
		}
	})
}

// TestMachineThatGoesSilent: the connection holds and nothing comes any more. Two
// time limits are enough, and not one for each question that is left.
func TestMachineThatGoesSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		whole := debianDevice(200, 20)
		tr := whole.open(t)
		login := whole.bytes()
		if _, err := Collect(t.Context(), tr, much); err != nil {
			t.Fatal(err)
		}
		all := whole.bytes() - login
		tr.Close()
		for i := range 10 {
			d := debianDevice(200, 20)
			d.stallAt = login + all*(i+1)/11
			tr := d.open(t)
			begin := time.Now()
			facts, err := Collect(t.Context(), tr, much)
			if facts != nil || !errors.Is(err, ErrNoLongerAnswers) || !errors.Is(err, ErrConnectionLost) || errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("silent after %d of %d bytes: %v", d.stallAt-login, all, err)
			}
			if took := time.Since(begin); took < DefaultCommandTimeout || took > 45*time.Second {
				t.Errorf("silent after %d of %d bytes: given up after %s", d.stallAt-login, all, took)
			}
			tr.Close()
		}
	})
}

// TestConnectionThatBreaksWhileProgramsAreSearched: the search for programs and libraries
// outside of packages asks a lot, and each reader takes an error for a gap. A machine that
// was cut off, or that says nothing any more, has no list of programs.
func TestConnectionThatBreaksWhileProgramsAreSearched(t *testing.T) {
	for name, change := range map[string]func(d *device){
		"nothing happens": func(*device) {},
		"it ends":         func(d *device) { d.cutAt = d.sent + 300 },
		"it is silent":    func(d *device) { d.stallAt = d.sent + 300 },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := busyDevice()
				tr := d.open(t)
				facts, err := Collect(t.Context(), tr, nil)
				if err != nil {
					t.Fatal(err)
				}
				d.mu.Lock()
				change(d)
				d.mu.Unlock()
				err = Parts(t.Context(), tr, facts, func(model.PartKind) bool { return true }, func(model.PartKind, string) bool { return true })
				if name == "nothing happens" && err != nil || name != "nothing happens" && !errors.Is(err, ErrConnectionLost) {
					t.Error(err)
				}
			})
		})
	}
}

// TestProcessOfAContainerWithManyGroups: the status of a process names every group of its
// user before the number space, and the readers of programs have to see it all the same.
func TestProcessOfAContainerWithManyGroups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := busyDevice()
		inContainer(d, 150, "0::/lxc.payload.web/init.scope", "Name:\tjava\nGroups:\t"+strings.Repeat("1234567890 ", 9000)+"\nNSpid:\t150\t1\n")
		tr := d.open(t)
		c := &collector{t: tr, live: true, facts: &model.Facts{}}
		if got := c.containerProcesses(t.Context(), []string{"150", "1001"}); !got["150"] || got["1001"] {
			t.Errorf("%v", got)
		}
	})
}

// TestOneCommandGoesWrong: what the server does to a single command costs one
// fact, and the scan goes on.
func TestOneCommandGoesWrong(t *testing.T) {
	nginx := func(argv []string) bool { return slices.Contains(argv, "/etc/nginx/nginx.conf") }
	for name, change := range map[string]func(*device){
		"refused": func(d *device) { d.refuses = nginx },
		"without a status": func(d *device) {
			d.special = func(argv []string, _ ssh.Channel) bool { return nginx(argv) }
		},
		"never ends": func(d *device) {
			d.special = func(argv []string, _ ssh.Channel) bool {
				if nginx(argv) {
					d.sleep(time.Minute)
				}
				return nginx(argv)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := debianDevice(20, 5)
				change(d)
				tr := d.open(t)
				facts, err := Collect(t.Context(), tr, []model.FactRequest{{Fact: model.FactFile, Path: "/etc/nginx/nginx.conf"}, {Fact: model.FactSSHD}})
				if err != nil {
					t.Fatal(err)
				}
				if facts.OS == nil || len(facts.Pkg) != 20 || facts.SSHD == nil || !facts.IsUnknown(model.UnknownFile("/etc/nginx/nginx.conf")) {
					t.Errorf("%+v", facts)
				}
				if tr.Lost() != nil {
					t.Error(tr.Lost())
				}
			})
		})
	}
	t.Run("a channel that is not opened", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := debianDevice(20, 5)
			d.rejects = 3 // the first one asks whether the machine has the command timeout
			tr := d.open(t)
			for i := range 3 {
				if _, err := tr.Stat(t.Context(), "/etc/os-release"); (err != nil) != (i == 1) {
					t.Errorf("command %d: %v", i+1, err)
				}
			}
		})
	})
}

// TestTimeLimitsInARow: one good answer between two time limits, and the machine
// is slow and not gone.
func TestTimeLimitsInARow(t *testing.T) {
	for order, lost := range map[string]bool{"xoxoxo": false, "xoxx": true, "xx": true, "ooxo": false} {
		synctest.Test(t, func(t *testing.T) {
			d := debianDevice(3, 2)
			d.special = func(argv []string, _ ssh.Channel) bool {
				if argv[len(argv)-1] == "/slow" {
					d.sleep(time.Minute)
				}
				return false
			}
			tr := d.open(t)
			for i, c := range order {
				p := map[rune]string{'x': "/slow", 'o': "/etc/os-release"}[c]
				_, err := tr.Stat(t.Context(), p)
				if c == 'x' != errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s, command %d: %v", order, i+1, err)
				}
			}
			if got := tr.Lost(); (got != nil) != lost || lost && !errors.Is(got, ErrNoLongerAnswers) {
				t.Errorf("%s: %v", order, got)
			}
		})
	}
}

// TestSlowCommandsOfAMachineThatAnswers: a machine with the command timeout ends a slow
// command itself. That is an answer, so the machine is not lost. After three of them
// nothing more is asked, and what was read counts.
func TestSlowCommandsOfAMachineThatAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := debianDevice(3, 2)
		d.limits = true
		d.special = func(argv []string, _ ssh.Channel) bool {
			if argv[len(argv)-1] == "/slow" {
				d.sleep(time.Minute)
				return true
			}
			return false
		}
		tr := d.open(t)
		for i := range maxSlow {
			begin := time.Now()
			if _, err := tr.Stat(t.Context(), "/slow"); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrConnectionLost) {
				t.Errorf("command %d: %v", i+1, err)
			}
			if took := time.Since(begin); took < DefaultCommandTimeout || took > DefaultCommandTimeout+lateGrace {
				t.Errorf("command %d ended after %s", i+1, took)
			}
		}
		if _, err := tr.Stat(t.Context(), "/etc/os-release"); !errors.Is(err, errTooSlow) || tr.Lost() != nil {
			t.Errorf("%v, lost: %v", err, tr.Lost())
		}
	})
}

// TestCancelledIsNotLost: the end of a scan closes the connection as well, and
// the reason stays the end of the scan.
func TestCancelledIsNotLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := debianDevice(20, 5)
		d.takes = func([]string) time.Duration { return time.Second }
		tr := d.open(t)
		ctx, cancel := context.WithCancel(t.Context())
		stop := context.AfterFunc(ctx, func() { tr.Close() }) // as the scanner does
		defer stop()
		time.AfterFunc(1500*time.Millisecond, cancel)
		if _, err := Collect(ctx, tr, much); !errors.Is(err, context.Canceled) || errors.Is(err, ErrConnectionLost) {
			t.Error(err)
		}
	})
}
