package document

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"encoding/json/jsontext"

	"provaset/internal/model"
)

// question is one line of the closed table. The scripts below scripts/windows
// hold the same names. A test keeps the two lists in step.
type question struct {
	form func(jsontext.Value) error
}

// Forms of an answer.
func boolean(v jsontext.Value) error { return decode[bool](v, nil) }

func number(most int64) func(jsontext.Value) error {
	return func(v jsontext.Value) error {
		return decode(v, func(n int64) error {
			if n < 0 || n > most {
				return fmt.Errorf("the number %d is out of range", n)
			}
			return nil
		})
	}
}

func text(pattern string) func(jsontext.Value) error {
	re := regexp.MustCompile("^(" + pattern + ")$")
	return func(v jsontext.Value) error {
		return decode(v, func(s string) error {
			if len(s) > 100 || !re.MatchString(s) {
				return errors.New("the text does not have the expected form")
			}
			return nil
		})
	}
}

// decode reads v as a T and nothing else: a number is no text and null is no
// value.
func decode[T any](v jsontext.Value, check func(T) error) error {
	var x *T
	if err := json.Unmarshal(v, &x, strict); err != nil {
		return errors.New("the value has the wrong type")
	}
	if x == nil {
		return errors.New("the value is null")
	}
	if check == nil {
		return nil
	}
	return check(*x)
}

type listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// update is one entry of the list of updates.
type update struct {
	ID        string `json:"id"`
	Installed string `json:"installed,omitempty"`
	// Text is the day as Windows wrote it. The order of day and month follows
	// no rule that holds everywhere, so the text is kept beside the day.
	Text string `json:"text,omitempty"`
}

// rollup is one monthly update in the servicing store of Windows. Microsoft does
// not describe the numbers of the state. They are only recorded, for test W5.
type rollup struct {
	Version string    `json:"version"`
	State   *int64    `json:"state,omitempty"`
	At      time.Time `json:"at,omitzero"`
}

const (
	maxUpdates   = 2000
	maxListeners = 20000
	dword        = 1<<32 - 1
)

var (
	kbRE      = regexp.MustCompile(`^KB[0-9]{5,9}$`)
	dayRE     = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
	dayTextRE = regexp.MustCompile(`^[0-9]{1,4}[./-][0-9]{1,2}[./-][0-9]{1,4}$`)
	packageRE = regexp.MustCompile("^" + fileVersion + "$")
)

func updates(v jsontext.Value) error {
	return decode(v, func(list []update) error {
		if len(list) > maxUpdates {
			return errors.New("the list is too long")
		}
		for _, kb := range list {
			if !kbRE.MatchString(kb.ID) || kb.Installed != "" && !dayRE.MatchString(kb.Installed) || kb.Text != "" && !dayTextRE.MatchString(kb.Text) {
				return errors.New("an update has no usable number or day")
			}
		}
		return nil
	})
}

func rollups(v jsontext.Value) error {
	return decode(v, func(list []rollup) error {
		if len(list) > maxUpdates {
			return errors.New("the list is too long")
		}
		for _, r := range list {
			if !packageRE.MatchString(r.Version) || r.State != nil && (*r.State < 0 || *r.State > dword) || !r.At.IsZero() && !usable(r.At) {
				return errors.New("a package has no usable version, state or time")
			}
		}
		return nil
	})
}

func listeners(v jsontext.Value) error {
	return decode(v, func(list []listener) error {
		if len(list) > maxListeners {
			return errors.New("the list is too long")
		}
		for _, l := range list {
			addr, err := netip.ParseAddr(l.Address)
			if err != nil || addr.Zone() != "" || l.Proto != "tcp" && l.Proto != "udp" || l.Port < 0 || l.Port > 65535 {
				return errors.New("a listener has no usable protocol, address or port")
			}
		}
		return nil
	})
}

func moment(v jsontext.Value) error {
	return decode(v, func(t time.Time) error {
		if !usable(t) {
			return errors.New("the time is out of range")
		}
		return nil
	})
}

func usable(t time.Time) bool { return t.Year() >= 2000 && t.Year() <= 2200 }

const (
	fileVersion = `[0-9]{1,5}(\.[0-9]{1,7}){3}`
	// editions is made of the words of which Microsoft makes the names of its
	// editions. A free text would be the one place where a name could pass. The
	// scripts have the same line, and a test compares them.
	editions = `(Server|Enterprise|Professional|Education|Core|IoT|Cloud|PPIPro)(Standard|Datacenter|Solution|Turbine|Storage|Workgroup|Web|Rdsh|HyperCore|HyperV|AzureStackHCI|Enterprise|Education|Workstation|SingleLanguage|CountrySpecific|Edition|UAP|Eval|ACor|Cor){0,4}(N|S|SN|G|GN|K|SK)?(Eval)?`
	language = `[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?`
)

// questions is everything that a document can answer.
var questions = table()

func table() map[string]question {
	t := map[string]question{
		// Which Windows it is.
		"os.version_text": {text(`[0-9]{1,2}\.[0-9]`)}, // the only one that Server 2012 R2 and older have
		"os.major":        {number(99)},
		"os.minor":        {number(99)},
		"os.build":        {text(`[1-9][0-9]{3,4}`)},
		"os.ubr":          {number(9_999_999)},
		"os.display":      {text(`[0-9]{2}H[12]`)},
		"os.installation": {text(`Server|Server Core|Client`)},
		"os.edition":      {text(editions)},
		"os.arch":         {text(`x64|arm64|x86`)},
		// Updates and restarts.
		"update.kb":              {updates},
		"update.reboot_pending":  {boolean},
		"update.reboot_required": {boolean},
		"update.file_renames":    {boolean}, // weak sign: any program can set it. Only recorded
		"update.last_boot":       {moment},
		// The next eight are for test W5. Four of them are witnesses beside
		// the number in the registry (docs/PLATFORMS.md section 2.5): the build
		// that was started, from event 12 of the System log, the file of the
		// kernel, LCUVer and the store. The rest is only recorded.
		"update.agent_restart":      {boolean}, // of the Windows Update Agent. A yes counts
		"update.packages_pending":   {boolean},
		"update.reboot_in_progress": {boolean},
		"update.kernel_file":        {text(fileVersion)}, // of ntoskrnl.exe on the disk
		"update.lcu_version":        {text(fileVersion)}, // LCUVer in the registry
		"update.rollups":            {rollups},
		"update.started_build":      {text(fileVersion)},
		"update.started_at":         {moment},
		// About the run, to explain from far away why an answer is missing.
		"run.powershell":   {text(`[0-9]{1,2}(\.[0-9]{1,5}){1,3}`)},
		"run.language":     {text(language)}, // of Windows
		"run.dates":        {text(language)}, // that dates and numbers follow
		"run.login":        {text(`interactive|network|batch|service|other`)},
		"run.admin_unused": {boolean}, // an administrator without the rights of one
		// What can be reached.
		"net.listeners":               {listeners},
		"secureboot.enabled":          {boolean},
		"secureboot.ca2011_in_dbx":    {boolean},
		"rights.uninstall_64":         {number(100_000)}, // how many entries the account can see. No names
		"rights.uninstall_32":         {number(100_000)},
		"rights.net_framework":        {number(dword)},
		"rights.smb_settings":         {boolean},
		"rights.iis_config":           {boolean},
		"ssh.server_file":             {text(fileVersion)},
		"ssh.block_present":           {boolean},
		"ssh.force_command":           {boolean},
		"ssh.permit_tty_no":           {boolean},
		"ssh.tcp_forwarding_no":       {boolean},
		"ssh.only_public_key":         {boolean},
		"ssh.password_off_everywhere": {boolean},
		"task.present":                {boolean},
		"task.as_system":              {boolean},
	}
	// Whether an account that is no administrator could change a file of the
	// set-up (test W4).
	for _, file := range []string{"program", "facts", "ssh_config", "ssh_key"} {
		t["guard."+file+"_writable_by_others"] = question{boolean}
	}
	programQuestions(t)
	for _, n := range model.WinRegNames() {
		t["reg."+n] = question{setting}
	}
	for _, n := range model.WinSvcNames() {
		t["svc."+n+".start"] = question{number(int64(len(model.WinStarts()) - 1))}
		t["svc."+n+".running"] = question{boolean}
	}
	for _, n := range model.WinRoleNames() {
		t["role."+n] = question{boolean}
	}
	return t
}

// setting is a number of the registry, or a short word for the one setting that
// Windows also reads as text (EnableCertPaddingCheck).
func setting(v jsontext.Value) error {
	if v.Kind() == '"' {
		return text(`[0-9]{1,10}`)(v)
	}
	return number(dword)(v)
}

// Questions returns the names of all questions, sorted.
func Questions() []string {
	out := make([]string, 0, len(questions))
	for id := range questions {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
