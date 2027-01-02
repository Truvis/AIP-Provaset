package document

import (
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/internal/windows"
)

// Facts turns the answers into a facts document. name is the target's id.
// What was refused, failed or was not asked is unknown with the reason.
func (d *Document) Facts(name string) *model.Facts {
	f := &model.Facts{
		Target:        &model.TargetInfo{ID: name, Transport: model.TransportFacts, CollectedAt: d.CollectedAt.UTC().Truncate(time.Second)},
		NotApplicable: []string{model.FactPkg, model.FactUnit, model.FactSysctl, model.FactKernel, model.FactKmod},
	}
	r := reader{d, f}
	r.os()
	r.updates()
	r.settings()
	r.network()
	r.programs()
	f.Normalize()
	return f
}

type reader struct {
	d *Document
	f *model.Facts
}

// get reads one answer into v and returns its state. An answer that is not
// there counts as one that failed.
func (r reader) get(id string, v any) string {
	a, ok := r.d.Answers[id]
	if !ok {
		return StateFailed
	}
	if a.State == StateOK {
		if err := json.Unmarshal(a.Value, v); err != nil { // Parse has checked the form
			return StateFailed
		}
	}
	return a.State
}

// why says in words why an answer is not known.
func (r reader) why(id string) string {
	a, ok := r.d.Answers[id]
	switch {
	case !ok:
		return "the recorder did not ask for it"
	case a.State == StateMissing:
		return "the machine does not have this value"
	case a.State == StateRefused && r.d.Account == "standard":
		return "the machine refused the answer to an ordinary account"
	case a.State == StateRefused:
		return "the machine refused the answer"
	case a.Why == "NotKept": // docs/WINDOWS_OWN_PC.md
		return "the recorder read it on a private PC and did not keep it"
	case a.Why != "":
		return "the question failed on the machine: " + a.Why
	}
	return "the question failed on the machine"
}

func (r reader) unknown(path, id string) { r.f.AddUnknown(path, r.why(id)) }

// known returns the answer of a yes or no question, nil when nobody knows. A
// value that is missing counts as no.
func (r reader) known(id string) *bool {
	var b bool
	switch r.get(id, &b) {
	case StateOK:
		return &b
	case StateMissing:
		return model.Bool(false)
	}
	return nil
}

func (r reader) os() {
	os := &model.OSFact{ID: model.FamilyWindows, Family: model.FamilyWindows, PrettyName: "Windows"}
	r.f.OS = os
	if r.get("os.installation", &os.Installation) != StateOK {
		r.unknown("os.installation", "os.installation")
	}
	if r.get("os.edition", &os.Edition) != StateOK {
		r.unknown("os.edition", "os.edition")
	}
	if r.get("os.arch", &os.Arch) != StateOK {
		r.unknown("os.arch", "os.arch")
	}
	var major, minor, update int
	var build, display string
	// Windows 8.1, Server 2012 R2 and older write 6.3 as a text and have no numbers.
	var older string
	if r.get("os.major", &major) == StateMissing && r.get("os.version_text", &older) == StateOK {
		if _, err := fmt.Sscanf(older, "%d.%d", &major, &minor); err != nil {
			older = ""
		}
	}
	for id, v := range map[string]any{"os.major": &major, "os.minor": &minor, "os.build": &build} {
		if r.get(id, v) != StateOK && (older == "" || id == "os.build") {
			r.unknown(model.UnknownOS, id)
			r.unknown("os.build", id)
			return
		}
	}
	if s := r.get("os.display", &display); s != StateOK && s != StateMissing {
		r.unknown(model.UnknownOS, "os.display")
	}
	line, _ := strconv.Atoi(build)
	if reason := windows.Identify(os, [3]int{major, minor, line}, display); reason != "" {
		r.f.AddUnknown(model.UnknownOS, reason)
	}
	if r.get("os.ubr", &update) != StateOK {
		r.unknown("os.build", "os.ubr")
		return
	}
	os.Build = fmt.Sprintf("%d.%d.%s.%d", major, minor, build, update)
}

func (r reader) updates() {
	u := &model.WinUpdateFact{}
	r.f.WinUpdate = u
	var list []update
	switch r.get("update.kb", &list) {
	case StateOK:
		u.KB = make([]model.WinKB, 0, len(list))
		for _, kb := range list {
			u.KB = append(u.KB, model.WinKB{ID: kb.ID, Installed: kb.Installed})
		}
	default:
		r.unknown("winupdate.kb", "update.kb")
	}
	if r.get("update.last_boot", &u.LastBoot) != StateOK {
		r.unknown("winupdate.last_boot", "update.last_boot")
	}
	r.build("started_build", "update.started_build", &u.StartedBuild)
	r.build("kernel_file", "update.kernel_file", &u.KernelFile)
	r.build("lcu_version", "update.lcu_version", &u.LCUVersion)
	r.rollup(u)
	// Three signs of Windows. One yes is enough. No needs both keys of the
	// registry: an ordinary account may not be allowed to ask the update agent.
	pending, required, agent := r.known("update.reboot_pending"), r.known("update.reboot_required"), r.known("update.agent_restart")
	switch {
	case pending != nil && *pending, required != nil && *required, agent != nil && *agent:
		u.RestartDue = model.Bool(true)
	case pending == nil:
		r.unknown("winupdate.restart_due", "update.reboot_pending")
	case required == nil:
		r.unknown("winupdate.restart_due", "update.reboot_required")
	default:
		u.RestartDue = model.Bool(false)
	}
}

// build reads one of the builds beside the one of the registry. Whether it fits
// to the release is for internal/windows to say.
func (r reader) build(name, id string, into *string) {
	var text string
	if r.get(id, &text) != StateOK {
		r.unknown("winupdate."+name, id)
		return
	}
	b, err := windows.ParseBuild(text)
	if err != nil {
		r.f.AddUnknown("winupdate."+name, "the answer is no build of Windows")
		return
	}
	*into = b.String()
}

// rollup looks for the newest monthly update of this release in the store. An
// update from the time before a new release has another build line. Microsoft
// does not describe the numbers of the state, so they are not looked at: an
// update that was not installed in full counts too, and that can only make the
// newest one too new. internal/windows uses it as an upper end and never as a
// proof.
func (r reader) rollup(u *model.WinUpdateFact) {
	var list []rollup
	if r.get("update.rollups", &list) != StateOK {
		r.unknown("winupdate.newest_rollup", "update.rollups")
		return
	}
	newest := -1
	for _, p := range list {
		part := strings.Split(p.Version, ".") // 26100.10248.1.8: the last two are not the build
		build := "10.0." + part[0] + "." + part[1]
		if n, ok := windows.UpdateOf(r.f.OS, build); ok && n > newest {
			newest, u.NewestRollup = n, build
		}
	}
	if newest < 0 {
		r.f.AddUnknown("winupdate.newest_rollup", "the store of Windows names no monthly update of this release")
	}
}

func (r reader) settings() {
	r.f.WinReg = map[string]model.WinRegFact{}
	for _, n := range model.WinRegNames() {
		var v any
		switch r.get("reg."+n, &v) {
		case StateOK:
			s := model.WinRegFact{Exists: true}
			switch x := v.(type) {
			case string:
				s.Value = x
			case float64:
				s.Value = strconv.FormatInt(int64(x), 10)
			}
			r.f.WinReg[n] = s
		case StateMissing:
			r.f.WinReg[n] = model.WinRegFact{}
		default:
			r.unknown("winreg."+n, "reg."+n)
		}
	}
	r.f.WinSvc = map[string]model.WinSvcFact{}
	for _, n := range model.WinSvcNames() {
		var start int
		switch r.get("svc."+n+".start", &start) {
		case StateOK:
			s := model.WinSvcFact{Exists: true, Start: model.WinStarts()[start], Running: r.known("svc." + n + ".running")}
			if s.Running == nil {
				r.unknown("winsvc."+n+".running", "svc."+n+".running")
			}
			r.f.WinSvc[n] = s
		case StateMissing:
			r.f.WinSvc[n] = model.WinSvcFact{Running: model.Bool(false)}
		default:
			r.unknown("winsvc."+n, "svc."+n+".start")
		}
	}
	r.f.WinRole = map[string]model.WinRoleFact{}
	for _, n := range model.WinRoleNames() {
		if b := r.known("role." + n); b != nil {
			r.f.WinRole[n] = model.WinRoleFact{Installed: *b}
		} else {
			r.unknown("winrole."+n, "role."+n)
		}
	}
	// A machine without the interface has no Secure Boot: "missing" is no.
	s := &model.SecureBootFact{Enabled: r.known("secureboot.enabled")}
	if s.Enabled == nil {
		r.unknown("secureboot.enabled", "secureboot.enabled")
	}
	var revoked bool
	if r.get("secureboot.ca2011_in_dbx", &revoked) == StateOK {
		s.CA2011Revoked = &revoked
	} else {
		r.unknown("secureboot.ca2011_revoked", "secureboot.ca2011_in_dbx")
	}
	r.f.SecureBoot = s
}

func (r reader) network() {
	var list []listener
	if r.get("net.listeners", &list) != StateOK {
		r.unknown(model.UnknownListeners, "net.listeners")
		return
	}
	r.f.Listeners = make([]model.Listener, 0, len(list))
	for _, l := range list {
		r.f.Listeners = append(r.f.Listeners, model.Listener{Proto: l.Proto, Address: strings.ToLower(l.Address), Port: l.Port})
	}
}
