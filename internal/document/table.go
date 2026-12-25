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

const (
	maxUpdates   = 2000
	maxListeners = 20000
	dword        = 1<<32 - 1
)

var (
	kbRE  = regexp.MustCompile(`^KB[0-9]{5,9}$`)
	dayRE = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
)

func updates(v jsontext.Value) error {
	return decode(v, func(list []model.WinKB) error {
		if len(list) > maxUpdates {
			return errors.New("the list is too long")
		}
		for _, kb := range list {
			if !kbRE.MatchString(kb.ID) || kb.Installed != "" && !dayRE.MatchString(kb.Installed) {
				return errors.New("an update has no usable number or day")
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
		if t.Year() < 2000 || t.Year() > 2200 {
			return errors.New("the time is out of range")
		}
		return nil
	})
}

const fileVersion = `[0-9]{1,5}(\.[0-9]{1,7}){3}`

// questions is everything that a document can answer.
var questions = table()

func table() map[string]question {
	t := map[string]question{
		// Which Windows it is.
		"os.major":        {number(99)},
		"os.minor":        {number(99)},
		"os.build":        {text(`[1-9][0-9]{3,4}`)},
		"os.ubr":          {number(9_999_999)},
		"os.display":      {text(`[0-9]{2}H[12]`)},
		"os.installation": {text(`Server|Server Core|Client`)},
		"os.edition":      {text(`[A-Za-z0-9]{1,64}`)},
		"os.arch":         {text(`x64|arm64|x86`)},
		// Updates and restarts.
		"update.kb":              {updates},
		"update.reboot_pending":  {boolean},
		"update.reboot_required": {boolean},
		"update.file_renames":    {boolean}, // weak sign: any program can set it. Only recorded
		"update.last_boot":       {moment},
		"update.kernel_file":     {text(fileVersion)}, // of ntoskrnl.exe. Only recorded, for test W5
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
