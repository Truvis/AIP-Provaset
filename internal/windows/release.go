package windows

import (
	"fmt"
	"slices"
	"strings"

	"provaset/internal/model"
)

// Values of OSFact.Installation, as Windows writes InstallationType.
const (
	InstallServer = "Server"
	InstallCore   = "Server Core"
	InstallClient = "Client"
)

// hotpatch says which machines of a release can get hotpatches.
type hotpatch uint8

const (
	hotpatchNever hotpatch = iota
	hotpatchAzure          // only the edition for Azure
	hotpatchAny
)

type release struct {
	id, version string
	name        string
	build       int    // third number of the build line
	display     string // DisplayVersion, "" where Windows had none yet
	hotpatch    hotpatch
}

// releases are told apart by the build, the kind of installation and, where
// it exists, the display version. Build 26100 stands twice.
var releases = []release{
	{model.WindowsServer, "2016", "Windows Server 2016", 14393, "", hotpatchNever},
	{model.WindowsServer, "2019", "Windows Server 2019", 17763, "", hotpatchNever},
	{model.WindowsServer, "2022", "Windows Server 2022", 20348, "21H2", hotpatchAzure},
	{model.WindowsServer, "2022-23h2", "Windows Server, version 23H2", 25398, "23H2", hotpatchNever},
	{model.WindowsServer, "2025", "Windows Server 2025", 26100, "24H2", hotpatchAny},
	{model.WindowsClient, "10-1607", "Windows 10, version 1607", 14393, "", hotpatchNever},
	{model.WindowsClient, "10-1809", "Windows 10, version 1809", 17763, "", hotpatchNever},
	{model.WindowsClient, "10-21h2", "Windows 10, version 21H2", 19044, "21H2", hotpatchNever},
	{model.WindowsClient, "10-22h2", "Windows 10, version 22H2", 19045, "22H2", hotpatchNever},
	{model.WindowsClient, "11-21h2", "Windows 11, version 21H2", 22000, "21H2", hotpatchNever},
	{model.WindowsClient, "11-22h2", "Windows 11, version 22H2", 22621, "22H2", hotpatchNever},
	{model.WindowsClient, "11-23h2", "Windows 11, version 23H2", 22631, "23H2", hotpatchNever},
	{model.WindowsClient, "11-24h2", "Windows 11, version 24H2", 26100, "24H2", hotpatchAny},
	{model.WindowsClient, "11-25h2", "Windows 11, version 25H2", 26200, "25H2", hotpatchAny},
	{model.WindowsClient, "11-26h1", "Windows 11, version 26H1", 28000, "26H1", hotpatchAny},
	{model.WindowsClient, "11-26h2", "Windows 11, version 26H2", 26300, "26H2", hotpatchAny},
}

// ended are releases that get no repairs any more, or only for customers who pay for them. There
// are no rows about them. They have a name so that the table of support dates can speak about
// them (content/platforms.json). The build lines are those of
// learn.microsoft.com/windows/release-health/release-information and
// learn.microsoft.com/windows/win32/sysinfo/operating-system-version.
var ended = []struct {
	id, version, name string
	line              [3]int
}{
	{model.WindowsServer, "2008-r2", "Windows Server 2008 R2", [3]int{6, 1, 7601}},
	{model.WindowsServer, "2012", "Windows Server 2012", [3]int{6, 2, 9200}},
	{model.WindowsServer, "2012-r2", "Windows Server 2012 R2", [3]int{6, 3, 9600}},
	{model.WindowsServer, "1709", "Windows Server, version 1709", [3]int{10, 0, 16299}},
	{model.WindowsServer, "1803", "Windows Server, version 1803", [3]int{10, 0, 17134}},
	{model.WindowsServer, "1903", "Windows Server, version 1903", [3]int{10, 0, 18362}},
	{model.WindowsServer, "1909", "Windows Server, version 1909", [3]int{10, 0, 18363}},
	{model.WindowsServer, "2004", "Windows Server, version 2004", [3]int{10, 0, 19041}},
	{model.WindowsServer, "20h2", "Windows Server, version 20H2", [3]int{10, 0, 19042}},
	{model.WindowsClient, "7", "Windows 7", [3]int{6, 1, 7601}},
	{model.WindowsClient, "8", "Windows 8", [3]int{6, 2, 9200}},
	{model.WindowsClient, "8.1", "Windows 8.1", [3]int{6, 3, 9600}},
	{model.WindowsClient, "10-1507", "Windows 10, version 1507", [3]int{10, 0, 10240}},
	{model.WindowsClient, "10-1511", "Windows 10, version 1511", [3]int{10, 0, 10586}},
	{model.WindowsClient, "10-1703", "Windows 10, version 1703", [3]int{10, 0, 15063}},
	{model.WindowsClient, "10-1709", "Windows 10, version 1709", [3]int{10, 0, 16299}},
	{model.WindowsClient, "10-1803", "Windows 10, version 1803", [3]int{10, 0, 17134}},
	{model.WindowsClient, "10-1903", "Windows 10, version 1903", [3]int{10, 0, 18362}},
	{model.WindowsClient, "10-1909", "Windows 10, version 1909", [3]int{10, 0, 18363}},
	{model.WindowsClient, "10-2004", "Windows 10, version 2004", [3]int{10, 0, 19041}},
	{model.WindowsClient, "10-20h2", "Windows 10, version 20H2", [3]int{10, 0, 19042}},
	{model.WindowsClient, "10-21h1", "Windows 10, version 21H1", [3]int{10, 0, 19043}},
}

// servedWith names the build line in the system files of a release that is an
// older one with a small package that switches it on. The files, the kernel and
// the store keep the old line, and only the registry has the new one. The number
// of the update is the same in both. Seen on a Windows 11 26H2
// (docs/PLATFORMS.md section 2.5).
var servedWith = map[int]int{19044: 19041, 19045: 19041, 22631: 22621, 26200: 26100, 26300: 26100}

// UpdateOf returns the number of the update in a build that a file, the store or
// the log of a machine names. ok is false when the build is of another release.
func UpdateOf(os *model.OSFact, build string) (number int, ok bool) {
	b, err := ParseBuild(build)
	r, known := find(os)
	if err != nil || !known {
		return 0, false
	}
	older, shared := servedWith[r.build]
	return b.Update, b.Line == [3]int{10, 0, r.build} || shared && b.Line == [3]int{10, 0, older}
}

// Identify fills the fields of os that name the release, from its build line,
// installation and the display version that the machine reports ("" when it has
// none). It returns the reason when the three do not name a release of the
// table. The version is then left empty: a machine that is not understood is
// compared with nothing.
func Identify(os *model.OSFact, line [3]int, display string) (reason string) {
	os.Family = model.FamilyWindows
	switch os.Installation {
	case InstallServer, InstallCore:
		os.ID = model.WindowsServer
	case InstallClient:
		os.ID = model.WindowsClient
	default:
		os.ID, os.PrettyName = model.FamilyWindows, "Windows"
		return "the machine does not say whether it is a server or a client"
	}
	os.PrettyName = "Windows"
	i := slices.IndexFunc(releases, func(r release) bool { return r.id == os.ID && line == [3]int{10, 0, r.build} })
	if i < 0 {
		for _, r := range ended {
			if r.id == os.ID && r.line == line {
				os.VersionID, os.PrettyName = r.version, r.name
				return ""
			}
		}
		return fmt.Sprintf("the build line %d.%d.%d is no release of this kind that Provaset knows", line[0], line[1], line[2])
	}
	r := releases[i]
	if !strings.EqualFold(display, r.display) {
		return fmt.Sprintf("the build line belongs to %s, and the machine calls itself %.20q", r.name, display)
	}
	os.VersionID, os.PrettyName = r.version, r.name
	return ""
}

func find(os *model.OSFact) (release, bool) {
	i := slices.IndexFunc(releases, func(r release) bool { return r.id == os.ID && r.version == os.VersionID })
	if i < 0 {
		return release{}, false
	}
	return releases[i], true
}

// mayHotpatch reports whether a machine can have the build of a hotpatch.
// An edition that is not known counts as one that can.
func mayHotpatch(os *model.OSFact) bool {
	r, ok := find(os)
	if !ok {
		return true
	}
	switch r.hotpatch {
	case hotpatchNever:
		return false
	case hotpatchAzure:
		return os.Edition == "" || strings.HasPrefix(os.Edition, "ServerTurbine")
	}
	return true
}

// SupportRelease returns the name under which a table of support dates has to
// list a machine. The editions for long-term servicing are supported for years
// longer than the others, and those for companies and schools for a year longer
// than Home and Pro. Each has a line of its own. An edition that is not known
// counts as one of the companies: nobody is told too early that the repairs are over.
func SupportRelease(os *model.OSFact) *model.OSFact {
	c := *os
	if os.ID != model.WindowsClient || !strings.HasPrefix(os.VersionID, "10-") && !strings.HasPrefix(os.VersionID, "11-") {
		return &c
	}
	switch e := os.Edition; {
	case slices.Contains([]string{"EnterpriseS", "EnterpriseSN", "EnterpriseSEval", "EnterpriseSNEval", "IoTEnterpriseS", "IoTEnterpriseSK"}, e):
		c.VersionID += "-ltsc"
	case e == "", strings.HasPrefix(e, "Enterprise"), strings.HasPrefix(e, "Education"), strings.HasPrefix(e, "IoTEnterprise"), e == "ServerRdsh":
		c.VersionID += "-enterprise"
	}
	return &c
}
