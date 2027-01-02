package model

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// This file has the shapes and rules of the fact "instances": every place that
// runs one program, or can start it. The packaged service of a program says
// nothing about a second one that runs from another unit, under another name
// or with another configuration file, so a condition that ends in "not exposed"
// has to look at all of them.

// Program is a server that the fact instances can be asked for.
type Program struct {
	// Name is the name in a request.
	Name string
	// Fact and Format say whose rules read the configuration of an instance:
	// "ini" and "samba" for smb.conf. Both are empty for a program whose
	// configuration no fact reads. A request then has no keys.
	Fact   string
	Format string
	// What is the program in words, for messages and the guide.
	What string
}

// programs is the closed list, in the order of the guide.
var programs = []Program{
	{"sshd", FactSSHD, "", "the OpenSSH server"},
	{"nginx", FactNginx, "", "nginx"},
	{"httpd", FactHTTPD, "", "the Apache HTTP Server, also as apache2"},
	{"smbd", FactIni, IniSamba, "the file server of Samba"},
	{"nmbd", FactIni, IniSamba, "the NetBIOS name server of Samba"},
	{"winbindd", FactIni, IniSamba, "the domain client of Samba"},
	{"samba", FactIni, IniSamba, "the domain controller of Samba"},
	{"php-fpm", "", "", "the FastCGI server of PHP"},
	{"squid", FactDirectives, DirectivesSquid, "Squid"},
	{"redis-server", FactDirectives, DirectivesRedis, "Redis and Valkey, also as a sentinel"},
	{"postfix", FactDirectives, DirectivesPostfix, "the master daemon of Postfix"},
	{"named", "", "", "BIND"},
	{"mongod", FactYAMLConf, YAMLMongod, "MongoDB"},
	{"tomcat", "", "", "Apache Tomcat"},
	{"telnetd", "", "", "telnetd of GNU inetutils"},
	{"miniserv", FactDirectives, DirectivesMiniserv, "miniserv.pl, the server of Webmin and Usermin"},
}

// Programs returns the programs of the fact instances.
func Programs() []Program { return slices.Clone(programs) }

// ProgramNames returns their names.
func ProgramNames() []string {
	out := make([]string, len(programs))
	for i, p := range programs {
		out[i] = p.Name
	}
	return out
}

// ProgramByName finds a program by the name a request uses.
func ProgramByName(name string) (Program, bool) {
	for _, p := range programs {
		if p.Name == name {
			return p, true
		}
	}
	return Program{}, false
}

// validateProgram checks the name and the keys of an instances request. The
// keys have the form that the fact with the same reader wants.
func validateProgram(r FactRequest) error {
	p, ok := ProgramByName(r.Name)
	if !ok {
		return fmt.Errorf("program %q is not one of %v", r.Name, ProgramNames())
	}
	if r.Keys == "" {
		return nil
	}
	if p.Fact == "" {
		return fmt.Errorf("no fact reads the configuration of %s, so the request takes no keys", p.Name)
	}
	return validateKeys(FactRequest{Fact: p.Fact, Format: p.Format, Keys: r.Keys})
}

// Ways an instance starts: the values of Instance.Start.
const (
	// StartProcess is a running process that no other entry accounts for.
	StartProcess = "process"
	StartSystemd = "systemd" // a service unit
	StartSocket  = "socket"  // a socket unit, which starts the program for a connection
	StartOpenRC  = "openrc"
	StartSysV    = "sysv"    // a script in /etc/init.d
	StartUpstart = "upstart" // a job in /etc/init
	StartInetd   = "inetd"
	StartXinetd  = "xinetd"
	StartCron    = "cron"
	StartScript  = "script" // rc.local, inittab, a start script or the file of a supervisor
)

// StartKinds returns the values of Instance.Start.
func StartKinds() []string {
	return []string{StartProcess, StartSystemd, StartSocket, StartOpenRC, StartSysV, StartUpstart, StartInetd,
		StartXinetd, StartCron, StartScript}
}

// Instance is one place that runs a program or can start it. A field that could
// not be collected is left out and stands in Unknown under its own name.
type Instance struct {
	Start string `json:"start"`
	// Name is the unit, the job or the file that starts it. For a process
	// without one it is the name of the process.
	Name string `json:"name,omitempty"`
	// Enabled says whether it starts on its own: at boot, for a connection or
	// at a time. A unit that an administrator has to start by hand is not
	// enabled.
	Enabled *bool `json:"enabled,omitempty"`
	// Running says whether a process of it runs, or whether something listens
	// for it now that starts it for a connection.
	Running *bool `json:"running,omitempty"`
	// Exe is the program file with every link followed.
	Exe string `json:"exe,omitempty"`
	// Replaced is true when the program file is gone or another one stands in
	// its place since the process started: an update without a restart.
	Replaced *bool `json:"replaced,omitempty"`
	// Args holds the arguments. An argument that the engine does not know to be
	// harmless is Redacted.
	Args []string `json:"args,omitzero"`
	// Config holds the main configuration files.
	Config []string `json:"config,omitzero"`
	// Listen holds the sockets that a running instance listens on.
	Listen []Listener `json:"listen,omitzero"`
	// Settings holds the settings that the request named, from the
	// configuration of this instance with its own options.
	Settings Settings `json:"settings,omitzero"`
	// Unknown lists what is not known about this instance, by the paths of
	// InstanceUnknown.
	Unknown []UnknownFact `json:"unknown,omitempty"`
}

// Parts of an instance that can be unknown. The first group says how the program
// is started. When one of them is unknown the instance is not understood, and
// every helper of the expression language is unknown about it.
const (
	InstanceArgs        = "args"        // the arguments
	InstanceEnvironment = "environment" // variables that the program reads
	InstanceConfig      = "config"      // which configuration file it reads
	InstanceExe         = "exe"

	InstanceEnabled  = "enabled"
	InstanceRunning  = "running"
	InstanceReplaced = "replaced"
	InstanceListen   = "listen"
	InstanceSettings = "settings"
)

// InstanceParts returns every part that Unknown can name, apart from single
// settings, which are "settings#<key>".
func InstanceParts() []string {
	return []string{InstanceArgs, InstanceEnvironment, InstanceConfig, InstanceExe, InstanceEnabled, InstanceRunning,
		InstanceReplaced, InstanceListen, InstanceSettings}
}

// InstanceSetting returns the path of one setting in Instance.Unknown.
func InstanceSetting(key string) string { return InstanceSettings + "#" + key }

// WhyUnknown returns the reason why a part of the instance is not known, or "".
func (i *Instance) WhyUnknown(part string) string {
	for _, u := range i.Unknown {
		if u.Path == part {
			return u.Reason
		}
	}
	return ""
}

// NotUnderstood returns why it is not known in full how the instance is
// started, or "" when it is.
func (i *Instance) NotUnderstood() string {
	for _, part := range []string{InstanceArgs, InstanceEnvironment, InstanceConfig, InstanceExe} {
		if why := i.WhyUnknown(part); why != "" {
			return why
		}
	}
	return ""
}

// InUse says whether the instance runs or starts on its own, nil when that is
// not known.
func (i *Instance) InUse() *bool {
	for _, v := range []*bool{i.Enabled, i.Running} {
		if v != nil && *v {
			return Bool(true)
		}
	}
	if i.Enabled == nil || i.Running == nil {
		return nil
	}
	return Bool(false)
}

// PackagedFile reports whether a program file stands where the packages of a
// distribution put theirs. A file in /usr/local or in /opt does not.
func PackagedFile(exe string) bool {
	dir := path.Dir(exe)
	return slices.Contains([]string{"/bin", "/sbin", "/usr/bin", "/usr/sbin"}, dir) ||
		slices.ContainsFunc([]string{"/usr/lib", "/lib", "/usr/libexec", "/usr/share"}, func(top string) bool {
			return strings.HasPrefix(dir+"/", top) && !strings.HasPrefix(dir, "/usr/local")
		})
}

// UnknownInstances returns "instances.<program>": nothing is known.
func UnknownInstances(program string) string { return FactInstances + "." + program }

// UnknownInstancesComplete returns "instances.<program>.complete": the listed
// instances are there, and there may be more of them.
func UnknownInstancesComplete(program string) string {
	return FactInstances + "." + program + "." + instancesComplete
}

const instancesComplete = "complete"

// parseInstancesPath splits what follows "instances." in an unknown path.
func parseInstancesPath(rest string) UnknownRef {
	name, field, _ := strings.Cut(rest, ".")
	return UnknownRef{Fact: FactInstances, Param: name, Field: field}
}
