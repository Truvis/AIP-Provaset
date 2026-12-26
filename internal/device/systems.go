package device

import (
	"fmt"

	"provaset/internal/model"
)

// system is what is the same for every way of asking one kind of device.
type system struct {
	vendor, name string // "Fortinet", "FortiOS"
	kind         string // one of model.DeviceKinds
	scheme       string // how the rows about it write a version, "" when there are none
}

// systems are the names that a reader can give, as the rows have them: the "distro" of
// rows/<name>-all.jsonl.gz.
var systems = map[string]system{
	"vcenter":               {"VMware", "vCenter Server", "virtualisation", "vsphere"},
	"esxi":                  {"VMware", "ESXi", "virtualisation", "vsphere"},
	"fortios":               {"Fortinet", "FortiOS", "firewall", "fortios"},
	"fortimanager":          {"Fortinet", "FortiManager", "management", "fortios"},
	"fortianalyzer":         {"Fortinet", "FortiAnalyzer", "management", "fortios"},
	"fortimail":             {"Fortinet", "FortiMail", "firewall", "fortios"},
	"fortiweb":              {"Fortinet", "FortiWeb", "firewall", "fortios"},
	"fortiadc":              {"Fortinet", "FortiADC", "network", "fortios"},
	"fortiauthenticator":    {"Fortinet", "FortiAuthenticator", "management", "fortios"},
	"fortivoice":            {"Fortinet", "FortiVoice", "phone", "fortios"},
	"fortisandbox":          {"Fortinet", "FortiSandbox", "firewall", "fortios"},
	"netscaler":             {"NetScaler", "ADC", "network", "netscaler"},
	"panos":                 {"Palo Alto Networks", "PAN-OS", "firewall", "panos"},
	"bigip":                 {"F5", "BIG-IP", "network", "bigip"},
	"asa":                   {"Cisco", "ASA Software", "firewall", "asa"},
	"ftd":                   {"Cisco", "Secure Firewall Threat Defense", "firewall", "ftd"},
	"fmc":                   {"Cisco", "Secure Firewall Management Center", "management", "fmc"},
	"ios":                   {"Cisco", "IOS", "network", "ios"},
	"iosxe":                 {"Cisco", "IOS XE", "network", "iosxe"},
	"iosxr":                 {"Cisco", "IOS XR", "network", "iosxr"},
	"nxos":                  {"Cisco", "NX-OS", "network", "nxos"},
	"cisco-secure-email":    {"Cisco", "Secure Email", "firewall", "cisco"},
	"sdwan-manager":         {"Cisco", "Catalyst SD-WAN Manager", "management", "cisco"},
	"sdwan-controller":      {"Cisco", "Catalyst SD-WAN Controller", "management", "cisco"},
	"ise":                   {"Cisco", "Identity Services Engine", "management", "ise"},
	"junos":                 {"Juniper", "Junos OS", "network", "junos"},
	"junos-evo":             {"Juniper", "Junos OS Evolved", "network", "junos-evo"},
	"eos":                   {"Arista", "EOS", "network", "eos"},
	"sonicos":               {"SonicWall", "SonicOS", "firewall", "sonicos"},
	"sma100":                {"SonicWall", "SMA 100", "firewall", "sma100"},
	"sma1000":               {"SonicWall", "SMA 1000", "firewall", "sma1000"},
	"ivanti-connect-secure": {"Ivanti", "Connect Secure", "firewall", "ivanti"},
	"ivanti-policy-secure":  {"Ivanti", "Policy Secure", "network", "ivanti"},
	"ivanti-epmm":           {"Ivanti", "Endpoint Manager Mobile", "management", "ivanti"},
	"gaia":                  {"Check Point", "Gaia", "firewall", "gaia"},
	"sfos":                  {"Sophos", "Firewall", "firewall", "sfos"},
	"dsm":                   {"Synology", "DSM", "storage", "dsm"},
	"qts":                   {"QNAP", "QTS", "storage", "qts"},
	"quts-hero":             {"QNAP", "QuTS hero", "storage", "qts"},
	"routeros":              {"MikroTik", "RouterOS", "network", "routeros"},
	"vyos":                  {"VyOS", "VyOS", "network", ""},
}

// reading is what a reader made of the words of a device.
type reading struct {
	system  string
	version string // in the form of the scheme, "" when it is not known
	said    string // the version as a person knows it, when it differs: "7.4.13" and "build 2933"
	build   string
	model   string
	why     string // why the version is not known
	// hotfixes are repairs that leave the version as it was. Nil: nobody could look, and
	// noHotfixes says why.
	hotfixes   []string
	noHotfixes string
}

// facts makes the document. A version that does not have the form of its rows is not known:
// the nearest one that would fit is somebody else's version.
func (r reading) facts(id, transport, read string, approved bool) (*model.Facts, error) {
	s, ok := systems[r.system]
	if !ok {
		return nil, fmt.Errorf("the reader named a system that is in no table: %q", r.system)
	}
	d := model.DeviceFact{Kind: s.kind, Vendor: s.vendor, System: r.system, Version: r.said, Build: clean(r.build, 40), Model: clean(r.model, 100), Hotfixes: r.hotfixes, Read: read, Approved: approved}
	if d.Version == "" {
		d.Version = r.version
	}
	if r.version != "" && s.scheme != "" && !fits(s.scheme, r.version) {
		r.why = fmt.Sprintf("the device calls its version %q, and the versions of %s %s have another form", clean(r.version, 60), s.vendor, s.name)
		r.version, d.Version = "", ""
	}
	if r.version == "" {
		d.Version = "" // half a version would look like a whole one. The reason has what the device said
	}
	f := &model.Facts{Target: &model.TargetInfo{ID: id, Transport: transport, CollectedAt: now().UTC().Truncate(second)}}
	f.SetDevice(d, r.version)
	f.OS.PrettyName = s.vendor + " " + s.name
	if s.vendor == s.name {
		f.OS.PrettyName = s.name
	}
	if d.Version != "" {
		f.OS.PrettyName += " " + d.Version
	}
	if r.version == "" {
		f.AddUnknown("device.version", r.why)
	}
	if d.Model == "" {
		f.AddUnknown("device.model", "the device does not tell it on this way")
	}
	if r.hotfixes == nil && r.noHotfixes != "" {
		f.AddUnknown("device.hotfixes", r.noHotfixes)
	}
	return f, nil
}
