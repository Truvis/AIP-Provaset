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
// version data. And the one server answers "Does it apply here?" as a real Debian 13 did.
//
// sample/answers.json comes from a scan of a Debian 13 that was started for it (kernel
// 6.12.122-1). A flaw of the sample that the scan found has the answer of the scan. The others
// are repaired in that kernel. They have the answer of a flaw of the same kind, for example of
// one in a driver for a card that is not there, or "Not checked".

var forPictures bool

// ForPictures changes the sample for the whole program. Call it before anything else of this package.
func ForPictures() {
	forPictures, batchName, sampleNetwork.Reviewed = true, "", false
	samplePrograms["rsyslog"] = sampleProgram{"rsyslogd", "root", "rsyslog.service", []model.OpenPort{{Proto: "udp", Address: "0.0.0.0", Port: 514}}}
	samplePrograms["docker.io"] = sampleProgram{"dockerd", "root", "docker.service", nil}
	samplePrograms["chrony"] = sampleProgram{"chronyd", "_chrony", "chrony.service", []model.OpenPort{{Proto: "udp", Address: "127.0.0.1", Port: 323}}}
	samplePrograms["cron"] = sampleProgram{"cron", "root", "cron.service", nil}
}

var readAnswers = sync.OnceValues(func() (map[string]model.ConditionRead, map[string]model.Finding) {
	var file struct {
		Conditions []model.ConditionRead
		Answers    []struct {
			Applies *model.Applies
			InUse   *model.Use `json:"in_use"`
			Flaws   []string
		}
	}
	data, err := files.ReadFile("sample/answers.json")
	if err = cmp.Or(err, json.Unmarshal(data, &file)); err != nil {
		panic("demo: answers.json: " + err.Error())
	}
	conditions, flaws := map[string]model.ConditionRead{}, map[string]model.Finding{}
	for _, c := range file.Conditions {
		conditions[c.ID] = c
	}
	for _, a := range file.Answers {
		for _, id := range a.Flaws {
			flaws[id] = model.Finding{Applies: a.Applies, InUse: a.InUse}
		}
	}
	return conditions, flaws
})

// pictureAnswer gives a flaw of the one server the answer of the scan, and says whether it has one.
func (m *machine) pictureAnswer(r *model.Finding) bool {
	if !forPictures || m.Name != oneName {
		return false
	}
	conditions, flaws := readAnswers()
	x, ok := flaws[r.ID]
	if ok {
		r.Applies, r.InUse = x.Applies, x.InUse
		if m.conditions == nil {
			m.conditions = maps.Clone(conditions)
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
	for name, p := range map[string][2]string{"nginx": {"1.26.3-3+deb13u1", "nginx"}, "docker.io": {"26.1.5+dfsg1-9+b9", "docker.io"}, "chrony": {"4.6.1-3", "chrony"}, "cron": {"3.0pl1-197", "cron"}, "rsyslog": {"8.2504.0-1", "rsyslog"}} {
		m.packages[name] = p
	}
}
