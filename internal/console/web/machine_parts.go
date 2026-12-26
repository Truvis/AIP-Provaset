package web

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/model"
)

// What the pages about machines, access, scans and schedules say about a
// machine. Everything follows from core.Machine, core.TroubleOf and the
// result of the access check.

// quietMark is a Mark that needs no attention and has no icon.
const quietMark = "quiet"

// troubleMark names the state of the access of a machine that has no current
// answer, in the few words of a column.
func troubleMark(t core.Trouble) Mark {
	text := core.TroubleLabel(t)
	switch t {
	case core.TroubleKeyWaits:
		text = "Host key waits"
	case core.TroubleNotSetUp:
		text = "Key to be installed"
	case core.TroubleNeverScanned:
		text = "First scan waits"
	case core.TroubleOutdated:
		text = "Last scan is old"
	case core.TroubleRepaired:
		text = "Next scan waits"
	}
	return Mark{Text: text, Icon: "no-read", Kind: "attend"}
}

// accessMark is the state of the access in a list.
func accessMark(m core.Machine) Mark {
	if !m.Enabled {
		return Mark{Text: "Scans paused", Icon: "pause", Kind: "off"}
	}
	if t := core.TroubleOf(m); t != core.TroubleNone {
		mark := troubleMark(t)
		if t == core.TroubleKeyWaits && m.HostKey == core.HostKeyApproved {
			mark.Text = "Next scan waits" // approved since the scan that was refused
		}
		return mark
	}
	switch {
	case m.Kind == core.AccessWeb:
		return Mark{Text: "Header only", Kind: quietMark}
	case len(m.Access.Lost) > 0:
		return Mark{Text: "Less than before", Icon: "no-read", Kind: "attend"}
	case len(m.Access.Unknown) > 0:
		return Mark{Text: count(len(m.Access.Unknown), "value", "values") + " not read", Kind: quietMark}
	}
	return Mark{Text: "Full", Kind: quietMark}
}

// beforeMark is the same for the state before an access check.
func beforeMark(b *core.AccessBefore) Mark {
	switch {
	case b == nil:
		return Mark{}
	case b.Trouble != core.TroubleNone:
		return troubleMark(b.Trouble)
	case len(b.Lost) > 0:
		return Mark{Text: "Less than before", Icon: "no-read", Kind: "attend"}
	}
	return Mark{Text: "Read fully", Icon: "check"}
}

// LastGood is the last good scan of a machine in a cell.
type LastGood struct {
	Text        string
	Late, Never bool
}

func newLastGood(now time.Time, m core.Machine) LastGood {
	switch {
	case m.LastGoodScanAt.IsZero():
		return LastGood{Text: "Never", Never: true}
	case core.TroubleOf(m) != core.TroubleNone || !m.Enabled:
		return LastGood{Text: day(now, m.LastGoodScanAt) + ", " + ago(now, m.LastGoodScanAt), Late: true}
	}
	return LastGood{Text: sentence(moment(now, m.LastGoodScanAt))}
}

// systemOf is what stands beside the name of a machine: its system, or its
// address while that is not known.
func systemOf(m core.Machine) string {
	switch {
	case m.Kind == core.AccessWeb:
		return "web address"
	case m.OS != "":
		return core.Visible(m.OS, 60)
	}
	return core.Visible(m.Address(), 80)
}

func machineHref(id string) string { return "/machines/" + id }

// issueOf is the entry of a machine without a current answer.
func issueOf(m core.Machine) (core.MachineIssue, bool) { return m.Issue(time.Time{}) }

// kindLabel says how a machine is reached.
func kindLabel(m core.Machine) string {
	switch m.Kind {
	case core.AccessWeb:
		scheme, _, _ := strings.Cut(m.Target, "://")
		return strings.ToUpper(core.Visible(scheme, 10)) + ", header only"
	case core.AccessRootfs:
		return "Mounted file system"
	}
	return "SSH"
}

func importanceLabel(i core.Importance) string { return sentence(string(i)) }

func internetLabel(r core.Reach) string {
	switch r {
	case core.ReachYes:
		return "Reachable"
	case core.ReachNo:
		return "Not reachable"
	}
	return "Not known"
}

// ---------- what was read ----------

// sourceName is what a fact is about, for people.
func sourceName(fact string) string {
	switch fact {
	case "os":
		return "System and release"
	case "pkg":
		return "Installed packages"
	case "unit":
		return "Services: enabled and running"
	case "proc":
		return "Running programs"
	case "listeners", "listening":
		return "Open ports"
	case "sshd":
		return "Settings of the ssh server"
	case "nginx":
		return "Settings of nginx"
	case "httpd":
		return "Settings of Apache"
	case "php":
		return "Settings of PHP"
	case "product":
		return "Versions of programs"
	case "file":
		return "Files: owner and rights"
	case "sysctl":
		return "Settings of the kernel"
	case "kernel":
		return "Running kernel"
	case "kmod":
		return "Modules of the kernel"
	case "http":
		return "Name and version of the web server"
	case "instances":
		return "Places that start a server"
	}
	file, ok := settingsFile(fact)
	if !ok {
		if head, _, found := strings.Cut(fact, "."); found && head != fact {
			if name := sourceName(head); name != head {
				return name + ", " + core.Visible(strings.TrimPrefix(fact, head+"."), 100)
			}
		}
		return core.Visible(fact, 100)
	}
	if file == "/etc/ssh/ssh_config" {
		return "Settings of the ssh client"
	}
	base := path.Base(file)
	if name, ok := strings.CutSuffix(base, ".conf"); ok && name != "" {
		return "Settings of " + core.Visible(name, 60)
	}
	return "Settings in " + core.Visible(file, 120)
}

// settingsFile is the file whose settings a fact has, if it is one of a file.
func settingsFile(fact string) (file string, ok bool) {
	kind, file, _ := strings.Cut(fact, ".")
	switch kind {
	case model.FactKV, model.FactIni, model.FactDirectives, model.FactXMLConf, model.FactJSONConf, model.FactYAMLConf:
		return file, strings.HasPrefix(file, "/")
	}
	return "", false
}

// sourceShort is the same for a narrow column.
func sourceShort(fact string) string {
	switch fact {
	case "sshd":
		return "sshd settings"
	case "pkg":
		return "packages"
	case "unit":
		return "services"
	}
	if file, ok := settingsFile(fact); ok {
		return core.Visible(path.Base(file), 40)
	}
	if name, ok := strings.CutPrefix(fact, "instances."); ok {
		return "places that start " + core.Visible(name, 40)
	}
	return core.Visible(fact, 40)
}

// sourceFrom is where a fact is read. mono is true for a file or a command.
func sourceFrom(fact string, eco model.Ecosystem) (text string, mono bool) {
	switch fact {
	case "os":
		return "/etc/os-release", true
	case "pkg":
		return strings.TrimPrefix(cmp.Or(managers[eco], "the package database"), "the "), false
	case "unit":
		return "systemctl", true
	case "proc":
		return "process list", false
	case "listeners", "listening":
		return "ss -H -lntu", true
	case "sshd":
		return "sshd -T", true
	case "nginx":
		return "nginx -T", true
	case "httpd", "php":
		return "its configuration files", false
	case "product":
		return "the programs themselves", false
	case "sysctl":
		return "/proc/sys", true
	case "kernel":
		return "uname -r", true
	case "kmod":
		return "/proc/modules", true
	case "http":
		return "header Server of one request", true
	}
	if file, ok := settingsFile(fact); ok {
		return core.Visible(file, 200), true
	}
	if strings.HasPrefix(fact, "instances") {
		return "processes, units and start scripts", false
	}
	return "", false
}

// SourceRow is a line of the table "What was read".
type SourceRow struct {
	Name   string
	Result Mark
	From   string
	Mono   bool
	Needed Segment
}

func newSourceRow(x core.AccessSource, eco model.Ecosystem) SourceRow {
	row := SourceRow{Name: sourceName(x.Fact), Result: Mark{Icon: "check"}}
	row.From, row.Mono = sourceFrom(x.Fact, eco)
	nouns := map[string][2]string{"pkg": {"package", "packages"}, "unit": {"service", "services"}, "listeners": {"port", "ports"}, "listening": {"port", "ports"}, "proc": {"program", "programs"}, "file": {"file", "files"}, "kmod": {"module", "modules"}, "instances": {"place", "places"}}
	kind, _, _ := strings.Cut(x.Fact, ".")
	noun, ok := nouns[kind]
	if !ok {
		noun = [2]string{"setting", "settings"}
	}
	switch {
	case !x.Read:
		row.Result = Mark{Text: "Not read", Icon: "no-read", Kind: "attend"}
		if strings.Contains(x.Reason, "permission denied") {
			row.Result.Text = "Not read, permission denied"
		}
	case x.Value != "":
		row.Result.Text = core.Visible(x.Value, 80)
	default:
		row.Result.Text = count(x.N, noun[0], noun[1])
	}
	switch n := len(x.Detections); {
	case x.All:
		row.Needed = Segment{Text: "All detections", Href: "/detections"}
	case n == 1:
		row.Needed = Segment{Text: "1 detection", Href: "/detections/" + x.Detections[0]}
	case n > 1:
		row.Needed = Segment{Text: count(n, "detection", "detections"), Href: "/detections"}
	default:
		row.Needed = Segment{Text: "No detection now"}
	}
	return row
}

// LostFact is something that a machine no longer lets the account read, or
// never did: what depends on it and how to change that.
type LostFact struct {
	Fact, Name string
	// Until is the day of the last scan that could read it.
	Until      string
	Since      string
	Detections []string
	Findings   []Segment
	Reason     string
	Commands   []Command
	Text       string
}

// openAgain are the commands that make a fact readable for an account, and a
// sentence about them. They are empty when nobody knows one.
func openAgain(account, fact string) (commands []Command, text string) {
	if file, ok := strings.CutPrefix(fact, "kv."); ok {
		// A value in a file and the file itself have one remedy.
		if i := strings.LastIndexByte(file, '.'); i > strings.LastIndexByte(file, '/') && !fileExists(file) {
			file = file[:i]
		}
		if c := core.ReadCommand(account, file); c != "" {
			return []Command{newCommand(c)}, "This lets the account read this one file. The package acl has the command."
		}
		return nil, ""
	}
	if head, _, _ := strings.Cut(fact, "."); head != "sshd" {
		return nil, ""
	}
	list, err := core.ReadSSHDConfig(account)
	if err != nil {
		return nil, ""
	}
	var b strings.Builder
	for i, c := range list {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(c.Text)
	}
	return []Command{newCommand(b.String())}, "Only root may open the settings of the ssh server on Red Hat systems. These two lines let the account read them and nothing else. RHEL 7 has no second path: leave that line out there."
}

// fileExists tells the name of a file from a value in it: the usual ends of a
// file name.
func fileExists(file string) bool {
	return slices.Contains([]string{".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".xml", ".config", ".env"}, path.Ext(file))
}

// ---------- installing the key ----------

// KeySetup are the commands that let the console into a machine.
type KeySetup struct {
	core.AccountSetup
	// Main are the commands for most systems, Other those for the rest.
	Main  SystemTasks
	Other []SystemTasks
	Again Command // puts the public key back, for a machine that has the account
	// Existing adds the key to an account that somebody has made.
	Existing []Task
	// Label is what root cannot do without on systems with SELinux.
	Label string
	// Windows is set for a Windows machine, and the others but Again are empty then.
	Windows *WindowsTasks
}

// SystemTasks are the commands for one kind of system.
type SystemTasks struct {
	System string
	Tasks  []Task
}

func tasksOf(list []core.Command) []Task {
	out := make([]Task, len(list))
	for i, c := range list {
		x := newCommand(c.Text)
		out[i] = Task{Text: c.About, Command: &x}
	}
	return out
}

func newKeySetup(account string, c core.Credential) (*KeySetup, error) {
	s, err := core.SetupFor(account, c)
	if err != nil {
		return nil, err
	}
	out := &KeySetup{AccountSetup: s, Existing: tasksOf(s.Existing)}
	if len(s.Existing) > 0 {
		out.Again = newCommand(s.Existing[0].Text)
	}
	for i, x := range s.Systems {
		tasks := SystemTasks{System: x.System, Tasks: tasksOf(x.Commands)}
		if i == 0 {
			out.Main = tasks
			if len(x.Commands) > 1 {
				out.Again = newCommand(x.Commands[1].Text)
			}
			if len(x.Commands) > 2 {
				out.Label = x.Commands[2].Text
			}
		} else {
			out.Other = append(out.Other, tasks)
		}
	}
	return out, nil
}

// removeCommands take the account off a machine again.
func removeCommands(m core.Machine, c core.Credential) []Task {
	if m.Windows() {
		if s, err := core.WindowsSetupFor(c, ""); err == nil {
			return tasksOf([]core.Command{s.Undo})
		}
		return nil
	}
	s, err := core.NewAccountSetup(m, c)
	if err != nil || len(s.Systems) == 0 {
		return nil
	}
	return tasksOf(s.Systems[0].Remove)
}

// hostKeyFile is the file of a host key on a usual system. The machine prints
// its fingerprint with ssh-keygen.
func hostKeyFile(keyType string) string {
	kind := "ed25519"
	switch {
	case strings.Contains(keyType, "ecdsa"):
		kind = "ecdsa"
	case strings.Contains(keyType, "rsa"):
		kind = "rsa"
	}
	return "/etc/ssh/ssh_host_" + kind + "_key.pub"
}

func printCommand(keyType string) Command {
	return newCommand("ssh-keygen -l -f " + hostKeyFile(keyType))
}

// ---------- fields that several forms have ----------

// ownerSelect is the choice of an owner among those that are known. The value
// "=" in front keeps an owner apart from the words of the form.
func (s *Server) ownerNames(ctx context.Context, r *Request) ([]string, error) {
	owners, err := s.opts.Services.Findings.Owners(ctx, r.Principal)
	return owners, err
}

// ownerInput is the field for the owner of a machine: text, with the owners
// that are known as suggestions, so that a new team needs no page of its own.
func (s *Server) ownerInput(ctx context.Context, r *Request, form *Form, id, hint string) (Field, error) {
	owners, err := s.ownerNames(ctx, r)
	if err != nil {
		return Field{}, err
	}
	return form.Field(Field{ID: id, Label: "Owner", MaxLength: core.MaxOwner, Autocomplete: "off", Suggest: owners, Hint: hint}), nil
}

// splitTags reads tags that are separated by commas.
func splitTags(s string) []string {
	out := []string{}
	for t := range strings.SplitSeq(s, ",") {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// credentials reads every stored key. A viewer gets none.
func (s *Server) credentialList(ctx context.Context, r *Request) ([]core.Credential, error) {
	if !r.Principal.Roles.Has(core.RoleOperator) {
		return nil, nil
	}
	return everything(ctx, func(ctx context.Context, page core.Page) (core.List[core.Credential], error) {
		return s.opts.Services.Credentials.List(ctx, r.Principal, page)
	}, 1000)
}

// everything reads a list page by page, up to about max rows.
func everything[T any](ctx context.Context, list func(ctx context.Context, page core.Page) (core.List[T], error), max int) ([]T, error) {
	var out []T
	for page := (core.Page{Limit: core.MaxPageSize}); ; {
		part, err := list(ctx, page)
		if err != nil {
			return nil, err
		}
		out = append(out, part.Items...)
		if page.Cursor = part.Next; page.Cursor == "" || len(out) >= max {
			return out, nil
		}
	}
}

// KeyChoice is a stored key as one of several to choose from.
type KeyChoice struct {
	core.Credential
	On bool
	// New is the entry that makes a key.
	New bool
}

func keyOptions(keys []core.Credential) []Option {
	var out []Option
	for _, k := range keys {
		out = append(out, Option{Value: k.ID, Text: core.Visible(k.Name, 60)})
	}
	return out
}

// joinWords writes names as "a, b and c".
func joinWords(names []string) string {
	switch n := len(names); n {
	case 0:
		return ""
	case 1:
		return names[0]
	default:
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
}

// someNames writes the first names and how many there are besides.
func someNames(names []string, most int) string {
	if len(names) <= most+1 {
		return joinWords(names)
	}
	return strings.Join(names[:most], ", ") + " and " + num(len(names)-most) + " more"
}

// inWords writes a small number as a word: "those two".
func inWords(n int) string {
	if words := []string{2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine"}; n > 1 && n < len(words) {
		return words[n]
	}
	return num(n)
}

// shortName is a machine in a sentence: the part before the first dot.
func shortName(name string) string {
	short, _, _ := strings.Cut(name, ".")
	return core.Visible(short, 60)
}

// duration is how long something took, in its largest unit.
func duration(d time.Duration) string {
	switch d = d.Round(time.Second); {
	case d < 0:
		return ""
	case d < 100*time.Second:
		return num(int(d/time.Second)) + " s"
	case d < 100*time.Minute:
		return num(int((d+30*time.Second)/time.Minute)) + " min"
	}
	return num(int((d+30*time.Minute)/time.Hour)) + " h"
}

// longDuration is the same in a sentence.
func longDuration(d time.Duration) string {
	switch d = d.Round(time.Second); {
	case d < 100*time.Second:
		return count(max(int(d/time.Second), 0), "second", "seconds")
	case d < 100*time.Minute:
		return count(int((d+30*time.Second)/time.Minute), "minute", "minutes")
	}
	return count(int((d+30*time.Minute)/time.Hour), "hour", "hours")
}
