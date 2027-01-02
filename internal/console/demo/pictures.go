package demo

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"

	"provaset/internal/model"
)

// The pictures of the README show what is true today: no person has read a check or approved
// version data. And what the one server has, and what "Does it apply here?" says about it, is a
// real scan with the program and the content of the same tree, of a Debian 13 with the one
// kernel whose flaws were read. lab/console_ui/answers.py makes sample/pictures.json from the
// report of such a scan.

var forPictures bool

// ForPictures changes the sample for the whole program. Call it before anything else of this package.
func ForPictures() {
	forPictures, batchName, sampleNetwork.Reviewed = true, "", false
	oneRunning, oneNewest = scanOfPictures().running, scanOfPictures().newest
	samplePrograms["rsyslog"] = sampleProgram{"rsyslogd", "root", "rsyslog.service", []model.OpenPort{{Proto: "udp", Address: "0.0.0.0", Port: 514}}}
	samplePrograms["docker.io"] = sampleProgram{"dockerd", "root", "docker.service", nil}
	samplePrograms["chrony"] = sampleProgram{"chronyd", "_chrony", "chrony.service", []model.OpenPort{{Proto: "udp", Address: "127.0.0.1", Port: 323}}}
	samplePrograms["cron"] = sampleProgram{"cron", "root", "cron.service", nil}
}

// pictureScan is the scan: the two builds of the kernel, what was found, and the answers.
type pictureScan struct {
	running, newest string
	one             oneFile
	conditions      map[string]model.ConditionRead
	answers         map[string]model.Finding // by CVE
}

var scanOfPictures = sync.OnceValue(func() *pictureScan {
	var file struct {
		Running, Newest string
		Conditions      []model.ConditionRead
		Answers         []struct {
			Applies *model.Applies
			InUse   *model.Use `json:"in_use"`
		}
		Packages map[string]struct {
			Binary, Installed string
			Flaws             []struct {
				ID, Severity, Fixed string
				KEV                 bool
				Answer              int
			}
		}
	}
	data, err := files.ReadFile("sample/pictures.json")
	if err = cmp.Or(err, json.Unmarshal(data, &file)); err != nil {
		panic("demo: pictures.json: " + err.Error())
	}
	s := &pictureScan{running: file.Running, newest: file.Newest, conditions: map[string]model.ConditionRead{}, answers: map[string]model.Finding{}}
	for _, c := range file.Conditions {
		s.conditions[c.ID] = c
	}
	s.one.Other = map[string]onePackage{}
	for name, p := range file.Packages {
		var flaws [][]any
		for _, f := range p.Flaws {
			a := file.Answers[f.Answer]
			s.answers[f.ID] = model.Finding{Applies: a.Applies, InUse: a.InUse}
			x := []any{f.ID, f.ID, f.Severity, f.Fixed}
			if f.KEV {
				x = append(x, 1)
			}
			flaws = append(flaws, x)
		}
		if name == "linux" {
			s.one.Kernel = flaws
		} else {
			s.one.Other[name] = onePackage{p.Binary, p.Installed, flaws}
		}
	}
	return s
})

// pictureAnswer gives a flaw of the one server the answer of the scan, and says whether it has one.
func (m *machine) pictureAnswer(r *model.Finding) bool {
	if !forPictures || m.Name != oneName {
		return false
	}
	x, ok := scanOfPictures().answers[r.ID]
	if ok {
		r.Applies, r.InUse = x.Applies, x.InUse
		if m.conditions == nil {
			m.conditions = maps.Clone(scanOfPictures().conditions)
		}
	}
	return ok
}

// needsRing reports whether the test about io_uring belongs to a flaw.
func needsRing(f *finding) bool {
	if forPictures {
		return f.Applies != nil && slices.ContainsFunc(f.Applies.Takes, func(names []string) bool { return slices.Contains(names, "iouring-for-accounts") })
	}
	return strings.HasPrefix(f.Fix.Package, "linux") && numberOf(f.DetectionID)%40 == 15
}

// approvers is who approved a file of version data.
func approvers() []string {
	if batchName == "" {
		return []string{}
	}
	return []string{batchName}
}

// picturePackages is what else runs on the one server.
func (m *machine) picturePackages() {
	if !forPictures {
		return
	}
	m.packages["openssh-server"] = [2]string{scanOfPictures().one.Other["openssh"].Installed, "openssh"}
	for name, p := range map[string][2]string{"nginx": {"1.26.3-3+deb13u1", "nginx"}, "docker.io": {"26.1.5+dfsg1-9+b9", "docker.io"}, "chrony": {"4.6.1-3", "chrony"}, "cron": {"3.0pl1-197", "cron"}, "rsyslog": {"8.2504.0-1", "rsyslog"}} {
		m.packages[name] = p
	}
}
