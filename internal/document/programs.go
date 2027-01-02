package document

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"provaset/internal/model"
	"provaset/internal/windows"
)

// Programs beside Windows itself. The recorder has a closed table of names and passes over
// every other program (scripts/windows, $PvsPrograms). Here each of them gets the name that
// the rows have, and its version the form of their scheme. What does not fit is unknown
// with a reason, and never the nearest version that fits.

// program is one program of the table.
type program struct {
	// name is what rows and the table of things without support call it.
	name string
	// form makes the version of the rows from the one in the list of installed programs, or
	// says why that is not possible. nil: they are the same.
	form func(string) (version, why string)
	// alone: a person can install it without an administrator, and then only the list of
	// that person has it.
	alone bool
}

// programs has the ids of $PvsPrograms. A test compares the two.
var programs = map[string]program{
	"7-zip": {name: "7-zip"}, "backup-exec": {name: "backup-exec", form: backupExec}, "backup-exec-agent": {name: "backup-exec-agent", form: backupExec},
	"acrobat": {name: "acrobat", form: years(2000)}, "acrobat-9": {name: "acrobat-9"}, "acrobat-10": {name: "acrobat-10"}, "acrobat-11": {name: "acrobat-11"},
	"acrobat-2015": {name: "acrobat-2015", form: years(2000)}, "acrobat-2017": {name: "acrobat-2017", form: years(2000)}, "acrobat-2020": {name: "acrobat-2020", form: years(2000)}, "acrobat-2024": {name: "acrobat-2024", form: years(2000)},
	"centrestack": {name: "centrestack"}, "cisco-anyconnect": {name: "cisco-anyconnect"}, "citrix-session-recording": {name: "citrix-session-recording"},
	"citrix-storage-zones": {name: "citrix-storage-zones"}, "citrix-storefront": {name: "citrix-storefront"}, "citrix-workspace-app": {name: "citrix-workspace-app", alone: true},
	"firefox": {name: "firefox", alone: true}, "firefox-esr": {name: "firefox-esr", alone: true}, "flash-player": {name: "flash-player"},
	"forticlient-ems": {name: "forticlient-ems"}, "google-chrome": {name: "google-chrome", alone: true}, "kaseya-vsa": {name: "kaseya-vsa", form: kaseya},
	"magicinfo-server": {name: "magicinfo-server"}, "mdaemon": {name: "mdaemon"}, "microsoft-edge": {name: "microsoft-edge"}, "mivoice-connect": {name: "mivoice-connect"},
	"moveit-transfer": {name: "moveit-transfer", form: years(2008)}, "notepad-plus-plus": {name: "notepad-plus-plus"},
	"office-xp": {name: "office-xp"}, "office-2003": {name: "office-2003"}, "office-2007": {name: "office-2007"}, "office-2010": {name: "office-2010"},
	"office-2013": {name: "office-2013"}, "office-2016": {name: "office-2016"}, "office-2019": {name: "office-2019-ended"}, "office-2021": {name: "office-2021"},
	"output-messenger": {name: "output-messenger"}, "plex-media-server": {name: "plex-media-server"}, "prtg": {name: "prtg"}, "qlik-sense": {name: "qlik-sense"},
	"screenconnect": {name: "screenconnect"}, "screenconnect-client": {name: "screenconnect-client"}, "serv-u": {name: "serv-u"}, "silverlight": {name: "silverlight"},
	"smartermail": {name: "smartermail", form: smarterMail}, "sonicwall-email-security": {name: "sonicwall-email-security"}, "teamviewer": {name: "teamviewer"},
	"telerik-report-server": {name: "telerik-report-server"}, "triofox": {name: "triofox"}, "trueconf-client": {name: "trueconf-client", alone: true}, "trueconf-server": {name: "trueconf-server"},
	"veeam-backup-replication": {name: "veeam-backup-replication"}, "veeam-spc": {name: "veeam-spc"}, "vmware-workstation": {name: "vmware-workstation"},
	"whatsup-gold": {name: "whatsup-gold", form: years(2000)}, "wing-ftp-server": {name: "wing-ftp-server"}, "winrar": {name: "winrar"}, "wps-office": {name: "wps-office", alone: true},
	"ws-ftp-server": {name: "ws-ftp-server"},
}

// years: MOVEit Transfer 2023.0 is 15.0, and WhatsUp Gold 2024.0 is 24.0. The rows have the short one.
func years(minus int) func(string) (string, string) {
	return func(v string) (string, string) {
		year, rest, _ := strings.Cut(v, ".")
		if n, err := strconv.Atoi(year); err == nil && n > 2000 && n < 2100 {
			return strings.TrimSuffix(fmt.Sprintf("%d.%s", n-minus, rest), "."), ""
		}
		return v, ""
	}
}

// acrobatLine: the last number of a version tells the lines of Acrobat apart. From 30000 on it is of a line that is named
// after its year, and the versions of two lines are never compared: 20.005.30516 is repaired where 21.001.20150 is not.
func acrobatLine(v string) string {
	part := strings.Split(v, ".")
	if n, err := strconv.Atoi(part[len(part)-1]); err == nil && len(part) == 3 && n >= 30000 && n < 40000 {
		if line := "acrobat-20" + part[0]; programs[line].name != "" {
			return line
		}
	}
	return "acrobat"
}

// smarterMail: "build 9511" and 100.0.9511 are the same version.
func smarterMail(v string) (string, string) {
	if n, err := strconv.Atoi(v); err == nil && n > 1000 {
		return "100.0." + v, ""
	}
	return v, ""
}

// backupExec: 21.1, 21.2 and 21.3 all begin with 21.0.1200, and only the last number tells them apart.
func backupExec(v string) (string, string) {
	if v == "21.0.1200" || v == "21.0" || v == "21" {
		return "", "the list of installed programs shows " + v + " for every Backup Exec 21, and only the build number tells 21.1 and 21.2 apart"
	}
	return v, ""
}

// kaseya: "after upgrading to R8 or R9 Add/Remove Programs still showed 7.0.0.0", says the maker:
// helpdesk.kaseya.com/hc/en-gb/articles/229026948
func kaseya(string) (string, string) {
	return "", "the list of installed programs shows a wrong version, by the words of Kaseya. The page System, License Manager of VSA shows the right one"
}

// --- the forms of the answers ------------------------------------------------------------

type listedProgram struct {
	Program string `json:"program"`
	Version string `json:"version,omitempty"`
	Why     string `json:"why,omitempty"`
}

type programList struct {
	Programs []listedProgram `json:"programs"`
	Unread   int             `json:"unread"`
	// Away is the number of people whose list is not loaded. Only in the list of people.
	Away int `json:"away,omitempty"`
}

type sqlInstance struct {
	Instance int    `json:"instance"`
	Line     string `json:"line,omitempty"`
	Version  string `json:"version,omitempty"`
	Why      string `json:"why,omitempty"`
}

type defender struct {
	Engine   string `json:"engine,omitempty"`
	Platform string `json:"platform,omitempty"`
	On       bool   `json:"on"`
}

type dotnet struct {
	Versions []string `json:"versions"`
	Unread   int      `json:"unread"`
}

type webApplication struct {
	Application int    `json:"application"`
	Version     string `json:"version,omitempty"`
	Patched     *bool  `json:"patched,omitempty"`
	Why         string `json:"why,omitempty"`
}

type telerik struct {
	Applications []webApplication `json:"applications"`
	Unread       int              `json:"unread"`
}

const maxEntries = 10_000

var (
	programVersionRE = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,5}$`)
	fileVersionRE    = regexp.MustCompile("^" + fileVersion + "$")
	runtimeRE        = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,5}){2}$`)
	sqlLineRE        = regexp.MustCompile(`^MSSQL[0-9]{1,2}$`)
)

// answered checks the two halves of an entry: a version or a reason, and not both.
func answered(version, why string, form *regexp.Regexp) error {
	if (version == "") == (why == "") || version != "" && !form.MatchString(version) || why != "" && !wordRE.MatchString(why) {
		return errors.New("an entry has no usable version and no reason")
	}
	return nil
}

func within(n int) bool { return n >= 0 && n <= maxEntries }

func installed(v jsontext.Value) error {
	return decode(v, func(l programList) error {
		if len(l.Programs) > maxEntries || !within(l.Unread) || !within(l.Away) {
			return errors.New("the list is too long")
		}
		for _, p := range l.Programs {
			if _, ok := programs[p.Program]; !ok {
				return errors.New("the list names a program that this version does not know")
			}
			if err := answered(p.Version, p.Why, programVersionRE); err != nil {
				return err
			}
		}
		return nil
	})
}

func sqlInstances(v jsontext.Value) error {
	return decode(v, func(l []sqlInstance) error {
		for _, i := range l {
			if !within(i.Instance) || i.Line != "" && !sqlLineRE.MatchString(i.Line) {
				return errors.New("an instance has no usable line")
			}
			if err := answered(i.Version, i.Why, fileVersionRE); err != nil {
				return err
			}
		}
		return nil
	})
}

func webApplications(v jsontext.Value) error {
	return decode(v, func(t telerik) error {
		if len(t.Applications) > maxEntries || !within(t.Unread) {
			return errors.New("the list is too long")
		}
		for _, a := range t.Applications {
			if err := answered(a.Version, a.Why, fileVersionRE); err != nil || !within(a.Application) || (a.Patched == nil) != (a.Version == "") {
				return errors.New("a web application has no usable version")
			}
		}
		return nil
	})
}

func defenderState(v jsontext.Value) error {
	return decode(v, func(d defender) error {
		for _, version := range []string{d.Engine, d.Platform} {
			if version != "" && !fileVersionRE.MatchString(version) {
				return errors.New("Defender has no usable version")
			}
		}
		return nil
	})
}

func runtimes(v jsontext.Value) error {
	return decode(v, func(d dotnet) error { return usableList(d.Versions, runtimeRE, d.Unread) })
}

// words is a list of texts of one form.
func words(pattern string) func(jsontext.Value) error {
	re := regexp.MustCompile("^(" + pattern + ")$")
	return func(v jsontext.Value) error {
		return decode(v, func(list []string) error { return usableList(list, re, 0) })
	}
}

func usableList(list []string, re *regexp.Regexp, unread int) error {
	if len(list) > maxEntries || !within(unread) || slices.ContainsFunc(list, func(s string) bool { return !re.MatchString(s) }) {
		return errors.New("the list has an entry that is not usable")
	}
	return nil
}

// officePrograms are the programs of Office 2016 with an installer, each with its file.
var officePrograms = []string{"access", "excel", "onenote", "outlook", "powerpoint", "project", "publisher", "visio", "word"}

func programQuestions(t map[string]question) {
	for _, list := range []string{"list_64", "list_32", "list_users"} {
		t["programs."+list] = question{installed}
	}
	for _, file := range []string{"exchange", "sharepoint", "office_c2r", "internet_explorer", "backup_exec_agent", "equation_editor", "driver_iqvw64", "driver_dbutil"} {
		t["programs."+file] = question{text(fileVersion)}
	}
	for _, app := range officePrograms {
		t["programs.office_"+app] = question{text(fileVersion)}
	}
	t["programs.office_c2r_kinds"] = question{words(`subscription|other|(volume|retail)-(2016|2019|2021|2024)`)}
	t["programs.sharepoint_wizard_due"] = question{boolean}
	t["programs.net_framework_35"] = question{number(dword)}
	t["programs.apex_one"] = question{setting}
	t["programs.sql_server"] = question{sqlInstances}
	t["programs.defender"] = question{defenderState}
	t["programs.dotnet"] = question{runtimes}
	t["programs.visual_studio"] = question{words(`[0-9]{1,8}(\.[0-9]{1,8}){0,5}`)}
	t["programs.telerik_ui"] = question{webApplications}
	t["programs.app_installer"] = question{words(fileVersion)}
	t["programs.flash_files"] = question{boolean}
}

// --- from the answers to the facts -------------------------------------------------------

const (
	list64    = "the list of installed programs, 64 bit"
	list32    = "the list of installed programs, 32 bit"
	listUsers = "the list of installed programs of a person"
)

// programs fills facts.Parts. Without one answer about programs the fact stays nil: nobody looked.
func (r reader) programs() {
	if !slices.ContainsFunc(slices.Collect(maps.Keys(r.d.Answers)), func(id string) bool { return strings.HasPrefix(id, "programs.") }) {
		return
	}
	r.f.Parts = []model.Part{}
	r.installed()
	r.microsoft()
	r.office()
	r.single()
}

// part adds one program. Exactly one of version and why is not empty.
func (r reader) part(p model.Part) {
	p.Kind = model.PartWindowsProgram
	if p.Version == "" && p.Why == "" {
		p.Why = "the machine does not say it"
	}
	same := func(x model.Part) bool {
		return x.Name == p.Name && x.Version == p.Version && x.Place == p.Place && x.Instance == p.Instance
	}
	if !slices.ContainsFunc(r.f.Parts, same) {
		r.f.Parts = append(r.f.Parts, p)
	}
}

func (r reader) has(name string) bool {
	return slices.ContainsFunc(r.f.Parts, func(p model.Part) bool { return p.Name == name })
}

// unseen notes that nobody can say whether a program is there, or everything about it.
func (r reader) unseen(name, why string) {
	r.f.AddUnknown(model.UnknownParts(model.PartWindowsProgram, name), why)
}

func (r reader) installed() {
	for _, list := range []struct{ id, place string }{{"programs.list_64", list64}, {"programs.list_32", list32}} {
		var l programList
		switch r.get(list.id, &l) {
		case StateOK:
			r.entries(l.Programs, list.place)
			if l.Unread > 0 {
				r.unseen("", fmt.Sprintf("%d entries of %s could not be read", l.Unread, list.place))
			}
		case StateMissing: // a Windows for 32 bit has only one list
		default:
			r.unseen("", list.place+": "+r.why(list.id))
		}
	}
	var l programList
	why := ""
	switch s := r.get("programs.list_users", &l); {
	case s != StateOK:
		why = listUsers + ": " + r.why("programs.list_users")
	case l.Away+l.Unread > 0:
		why = fmt.Sprintf("the lists of %d people on this machine could not be read, because they are not signed in or refused it. A person can install this program without an administrator", l.Away+l.Unread)
	}
	r.entries(l.Programs, listUsers)
	if why != "" {
		for _, id := range slices.Sorted(maps.Keys(programs)) {
			if programs[id].alone {
				r.unseen(programs[id].name, why)
			}
		}
	}
}

func (r reader) entries(list []listedProgram, place string) {
	for _, e := range list {
		known := programs[e.Program]
		p := model.Part{Name: known.name, Version: e.Version, Place: place, Found: "registry"}
		switch {
		case e.Why == "NoVersion":
			p.Why = "its entry has no version"
		case e.Why != "":
			p.Why = "the version of its entry could not be read: " + e.Why
		case known.form != nil:
			p.Version, p.Why = known.form(e.Version)
		}
		if p.Name == "acrobat" {
			p.Name = acrobatLine(p.Version)
		}
		r.part(p)
	}
}

// file adds a program whose version stands in one file. convert may bring it into another form or say why not.
func (r reader) file(id, name, place string, convert func(string) (string, string)) {
	var v string
	switch r.get(id, &v) {
	case StateOK:
		p := model.Part{Name: name, Version: v, Place: place, Found: "file-version"}
		if convert != nil {
			p.Version, p.Why = convert(v)
		}
		r.part(p)
	case StateMissing:
	default:
		r.unseen(name, r.why(id))
	}
}

// sqlYears is the line of versions of each release of SQL Server.
var sqlYears = map[string]string{"10": "2008", "11": "2012", "12": "2014", "13": "2016", "14": "2017", "15": "2019", "16": "2022", "17": "2025"}

func (r reader) microsoft() {
	// 15.02.1748.037 is written 15.2.1748.37, and each of the three lines has rows of its own.
	var v string
	switch r.get("programs.exchange", &v) {
	case StateOK:
		line := strings.Join(strings.SplitN(v, ".", 3)[:2], ".")
		r.part(model.Part{Name: "exchange-" + line, Version: v, Place: `Exchange, Bin\ExSetup.exe`, Found: "file-version"})
	case StateMissing:
	default:
		for _, line := range []string{"15.0", "15.1", "15.2"} {
			r.unseen("exchange-"+line, r.why("programs.exchange"))
		}
	}

	var sql []sqlInstance
	switch r.get("programs.sql_server", &sql) {
	case StateOK:
		for _, i := range sql {
			year, ok := sqlYears[strings.TrimPrefix(i.Line, "MSSQL")]
			place := fmt.Sprintf("SQL Server, instance %d in the order of their names", i.Instance)
			if !ok {
				for _, y := range sqlYears {
					r.unseen("mssql-"+y, place+": its release is not known")
				}
				continue
			}
			p := model.Part{Name: "mssql-" + year, Place: place, Instance: fmt.Sprintf("instance %d", i.Instance), Found: "file-version"}
			if i.Version != "" {
				p.Version, p.Why = sqlVersion(i.Version)
			} else {
				p.Why = "sqlservr.exe could not be read: " + i.Why
			}
			r.part(p)
		}
	case StateMissing:
	default:
		for _, y := range sqlYears {
			r.unseen("mssql-"+y, r.why("programs.sql_server"))
		}
	}
	r.sharePoint()

	var d defender
	switch r.get("programs.defender", &d) {
	case StateOK:
		place := "Defender"
		if !d.On {
			place += ", switched off"
		}
		for _, x := range [][2]string{{"defender-engine", d.Engine}, {"defender-platform", d.Platform}} {
			p := model.Part{Name: x[0], Version: x[1], Place: place, Found: "file-version"}
			if p.Version == "" {
				p.Why = "Defender does not say it. It does so when it is switched off"
			}
			r.part(p)
		}
	case StateMissing:
	default:
		r.unseen("defender-engine", r.why("programs.defender"))
		r.unseen("defender-platform", r.why("programs.defender"))
	}

	var n dotnet
	switch r.get("programs.dotnet", &n) {
	case StateOK:
		for _, version := range n.Versions {
			r.part(model.Part{Name: "dotnet-runtime", Version: version, Place: "the common folder of .NET", Found: "file-name"})
		}
		if n.Unread > 0 {
			r.unseen("dotnet-runtime", fmt.Sprintf("%d folders of .NET have no version of a release as a name, for example a preview", n.Unread))
		}
	case StateMissing:
	default:
		r.unseen("dotnet-runtime", r.why("programs.dotnet"))
	}
	r.framework()

	var studios []string
	switch r.get("programs.visual_studio", &studios) {
	case StateOK:
		for _, version := range studios {
			p := model.Part{Name: "visual-studio", Version: version, Place: "Visual Studio " + version, Found: "configuration"}
			// The rows count 17.14.3. The installer also has numbers such as 17.14.36203.30, and a comparison of
			// the two would call every machine repaired.
			if part := strings.Split(version, "."); len(part) != 3 || len(part[2]) > 3 {
				p.Version, p.Why = "", "Visual Studio gives the number "+version+", and Microsoft names repairs by another one"
			}
			r.part(p)
		}
	case StateMissing:
	default:
		r.unseen("visual-studio", r.why("programs.visual_studio"))
	}
}

// sqlVersion: sqlservr.exe calls itself 2019.150.4420.2, and the rows 15.0.4420.2.
func sqlVersion(v string) (version, why string) {
	part := strings.Split(v, ".")
	year, _ := strconv.Atoi(part[0])
	line, err := strconv.Atoi(part[1])
	if year < 100 {
		return v, ""
	}
	if err != nil || line < 100 || line > 990 || line%10 != 0 {
		return "", "sqlservr.exe has the version " + v + ", which has another form than expected"
	}
	return fmt.Sprintf("%d.0.%s.%s", line/10, part[2], part[3]), ""
}

func (r reader) sharePoint() {
	all := []string{"sharepoint-2016", "sharepoint-2019", "sharepoint-se"}
	var v string
	switch r.get("programs.sharepoint", &v) {
	case StateMissing:
		return
	case StateOK:
	default:
		for _, name := range all {
			r.unseen(name, r.why("programs.sharepoint"))
		}
		return
	}
	// All three are 16.0, and the third number tells them apart: learn.microsoft.com/officeupdates/sharepoint-updates
	build, _ := strconv.Atoi(strings.Split(v, ".")[2])
	name := all[0]
	switch {
	case !strings.HasPrefix(v, "16.0.") || build < 4000:
		for _, name := range all {
			r.unseen(name, "Microsoft.SharePoint.dll has the version "+v+", which belongs to no release that Provaset knows")
		}
		return
	case build >= 14000:
		name = all[2]
	case build >= 10000:
		name = all[1]
	}
	r.part(model.Part{Name: name, Version: v, Place: `SharePoint, ISAPI\Microsoft.SharePoint.dll`, Found: "file-version"})
	// The files are new and the databases old until the wizard has run. Then the update is not in place.
	var due bool
	switch r.get("programs.sharepoint_wizard_due", &due) {
	case StateOK:
		if due {
			r.unseen(name, "the configuration wizard of SharePoint has not run since the last update, so the update is not in place. Run it, and record again")
		}
	default:
		r.unseen(name, "it is not known whether the configuration wizard of SharePoint ran after the last update")
	}
}

// releases of .NET Framework 4 by the value "Release", the newest first:
// learn.microsoft.com/dotnet/framework/install/how-to-determine-which-versions-are-installed
var frameworks = []struct {
	release int
	version string
}{{533320, "4.8.1"}, {528040, "4.8"}, {461808, "4.7.2"}, {461308, "4.7.1"}, {460798, "4.7"}, {394802, "4.6.2"}}

// frameworkBranches are the branches that the rows have for each Windows, by the versions that one
// package of Microsoft repairs. "3.5+4.8" is one package for both, and it is the same one on a
// machine without 3.5. A branch that is not here would be named as unknown on every machine.
var frameworkBranches = map[string][]string{
	"windows-client 10-1607":   {"3.5", "3.5+4.6.2/4.7/4.7.1/4.7.2", "3.5+4.7.2", "3.5+4.8", "4.6.2", "4.6.2/4.7", "4.6.2/4.7/4.7.1", "4.6.2/4.7/4.7.1/4.7.2", "4.7.2", "4.8"},
	"windows-client 10-1809":   {"3.5", "3.5+4.7.2", "3.5+4.8", "4.7.2", "4.8"},
	"windows-client 10-21h2":   {"3.5+4.8", "3.5+4.8.1", "4.8", "4.8.1"},
	"windows-client 10-22h2":   {"3.5+4.8", "3.5+4.8.1", "4.8", "4.8.1"},
	"windows-client 11-21h2":   {"3.5+4.8", "3.5+4.8.1", "4.8", "4.8.1"},
	"windows-client 11-22h2":   {"3.5+4.8.1", "4.8", "4.8.1"},
	"windows-client 11-23h2":   {"3.5+4.8.1"},
	"windows-client 11-24h2":   {"3.5+4.8.1"},
	"windows-client 11-25h2":   {"3.5+4.8.1"},
	"windows-client 11-26h1":   {"3.5", "3.5+4.8.1", "4.8.1"},
	"windows-client 11-26h2":   {"3.5+4.8.1"},
	"windows-server 2016":      {"3.5", "3.5+4.6.2/4.7/4.7.1/4.7.2", "3.5+4.7.2", "3.5+4.8", "4.6.2", "4.6.2/4.7", "4.6.2/4.7/4.7.1", "4.6.2/4.7/4.7.1/4.7.2", "4.7.2", "4.8"},
	"windows-server 2019":      {"3.5", "3.5+4.7.2", "3.5+4.8", "4.7.2", "4.8"},
	"windows-server 2022":      {"3.5+4.8", "3.5+4.8.1", "4.8", "4.8.1"},
	"windows-server 2022-23h2": {"3.5+4.8.1"},
	"windows-server 2025":      {"3.5+4.8.1"},
}

// framework names the branches of .NET Framework on this machine. The rows have one for each package on each
// Windows, and the updates that the machine lists decide in it.
func (r reader) framework() {
	const name = "dotnet-framework"
	var release, old int
	state := r.get("rights.net_framework", &release)
	has35 := r.get("programs.net_framework_35", &old) == StateOK && old == 1
	if state != StateOK && state != StateMissing {
		r.unseen(name, r.why("rights.net_framework"))
		return
	}
	if state == StateMissing && !has35 {
		return
	}
	kind, ok := windows.Kind(r.f.OS)
	branches := frameworkBranches[r.f.OS.ID+" "+r.f.OS.VersionID]
	if !ok || branches == nil {
		r.unseen(name, "nobody has data about .NET Framework on this Windows")
		return
	}
	version := ""
	for _, f := range frameworks {
		if release >= f.release {
			version = f.version
			break
		}
	}
	if version == "" && state == StateOK {
		r.unseen(name, fmt.Sprintf("the version with the number %d is older than every one that Provaset knows", release))
	}
	for _, b := range branches {
		_, four, both := strings.Cut(b, "+")
		if !both {
			four = b
		}
		if b == "3.5" && has35 || version != "" && slices.Contains(strings.Split(four, "/"), version) {
			r.part(model.Part{Name: name, Version: strings.TrimPrefix(b, "3.5+"), Place: "branch " + b, Instance: r.f.OS.ID + "-" + r.f.OS.VersionID + " " + kind + " " + b, Found: "registry"})
		}
	}
	if version != "" && !r.has(name) {
		r.unseen(name, "nobody has data about .NET Framework "+version+" on this Windows")
	}
}

func (r reader) office() {
	const suite = "microsoft-365-apps"
	place := "Office that updates itself"
	var v string
	switch r.get("programs.office_c2r", &v) {
	case StateOK:
		var kinds []string
		if r.get("programs.office_c2r_kinds", &kinds) != StateOK {
			r.part(model.Part{Name: suite, Place: place, Why: "the machine does not say which kind of Office it is", Found: "registry"})
			break
		}
		build, _ := strconv.Atoi(strings.Split(v, ".")[2])
		name := suite
		// The editions with a volume licence have builds of their own. With a subscription on the same machine all
		// programs have the build of the subscription.
		for _, volume := range []struct {
			kind, name  string
			first, last int
		}{{"volume-2019", "office-2019", 10000, 10999}, {"volume-2021", "office-ltsc-2021", 14326, 14399}, {"volume-2024", "office-ltsc-2024", 17900, 17999}} {
			if slices.Contains(kinds, volume.kind) && build >= volume.first && build <= volume.last {
				name = volume.name
			}
		}
		r.part(model.Part{Name: name, Version: v, Place: place, Found: "registry"})
	case StateMissing:
	default:
		for _, name := range []string{suite, "office-2019", "office-ltsc-2021", "office-ltsc-2024"} {
			r.unseen(name, r.why("programs.office_c2r"))
		}
	}
	// The list names Office 2016 with an installer, and the registry does not say where its programs are. That happens.
	var none string
	lost := r.has("office-2016") && r.get("programs.office_c2r", &none) == StateMissing
	for _, app := range officePrograms {
		if lost && r.get("programs.office_"+app, &none) == StateMissing {
			r.unseen("office-2016-"+app, "Office 2016 is installed, and the machine does not say where this program lies or whether it is there")
		}
		r.file("programs.office_"+app, "office-2016-"+app, "Office with an installer, "+app, func(v string) (string, string) {
			// Office that updates itself has numbers from 6000 on, and one from the installer stays below.
			if part := strings.Split(v, "."); part[0] != "16" || len(part[2]) > 4 {
				return "", "the file has the version " + v + ", which is none of Office 2016 with an installer"
			}
			return v, ""
		})
	}
}

func (r reader) single() {
	r.file("programs.backup_exec_agent", "backup-exec-agent", "Backup Exec, beremote.exe", backupExec)
	r.file("programs.driver_iqvw64", "intel-iqvw64", `System32\drivers`, nil)
	// The file with this name is the flaw, whatever its version resource says.
	r.file("programs.driver_dbutil", "dell-dbutil", `dbutil_2_3.sys`, func(string) (string, string) { return "2.3", "" })
	r.file("programs.equation_editor", "office-equation-editor", `EQUATION\EQNEDT32.EXE`, nil)

	var build any
	switch r.get("programs.apex_one", &build) {
	case StateOK:
		number := ""
		switch x := build.(type) {
		case string:
			number = x
		case float64:
			number = strconv.FormatInt(int64(x), 10)
		}
		r.part(model.Part{Name: "apex-one", Version: "14.0.0." + number, Place: "Trend Micro, Server_Build", Found: "registry"})
	case StateMissing:
	default:
		r.unseen("apex-one", r.why("programs.apex_one"))
	}

	var apps []string
	switch r.get("programs.app_installer", &apps) {
	case StateOK:
		for _, version := range apps {
			r.part(model.Part{Name: "app-installer", Version: version, Place: "the apps of the account that recorded this", Found: "registry"})
		}
	case StateMissing:
	default:
		r.unseen("app-installer", r.why("programs.app_installer"))
	}

	var t telerik
	switch r.get("programs.telerik_ui", &t) {
	case StateOK:
		for _, a := range t.Applications {
			p := model.Part{Name: "telerik-ui", Version: a.Version, Place: fmt.Sprintf(`folder %d of the web server, bin\Telerik.Web.UI.dll`, a.Application), Found: "file-version"}
			if p.Version == "" {
				p.Why = "the file could not be read: " + a.Why
			}
			// "Patch" in the description does not say which of the two patches it is. Without it there is none.
			if a.Patched != nil && !*a.Patched {
				p.Patches = []string{}
			}
			r.part(p)
		}
		if t.Unread > 0 {
			r.unseen("telerik-ui", fmt.Sprintf("%d folders of the web server lie on another computer or have a name that cannot be used", t.Unread))
		}
	case StateMissing:
	default:
		r.unseen("telerik-ui", r.why("programs.telerik_ui"))
	}

	var flash bool
	if r.get("programs.flash_files", &flash) == StateOK {
		if flash && !r.has("flash-player") {
			r.part(model.Part{Name: "flash-player", Place: `Macromed\Flash`, Why: "only its files were found", Found: "file-name"})
		}
	} else {
		r.unseen("flash-player", r.why("programs.flash_files"))
	}
	// Internet Explorer 11 gets its repairs with those of Windows. The older ones get none.
	var ie string
	if r.get("programs.internet_explorer", &ie) == StateOK && strings.HasPrefix(ie, "10.") {
		r.part(model.Part{Name: "internet-explorer-10", Version: ie, Place: "Windows", Found: "registry"})
	}
}
