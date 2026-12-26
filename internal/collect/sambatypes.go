package collect

import "strings"

// Which values Samba takes for a parameter that is a switch or a choice, asked
// of testparm of Samba 4.17 with the words of its manual page. Names and
// values are written without white space and in lower case.
//
// A value that is not one of them does not count: Samba up to 4.3 goes on with
// the default or with what it had before, and a later one does not load the
// file. A comment behind a value is a part of the value, so
// "server schannel = yes # see the wiki" is one of these.

var sambaBools = wordSet(
	"accessbasedshareenum", "aclallowexecutealways", "aclcheckpermissions", "aclflaginheritedcanonicalization", "aclgroupcontrol",
	"aclmapfullcontrol", "administrativeshare", "afsshare", "allowdcerpcauthlevelconnect", "allowinsecurewidelinks",
	"allownt4crypto", "allowtrusteddomains", "allowunsafeclusterupgrade", "applygrouppolicies", "asyncsmbechohandler",
	"autheventnotification", "available", "bindinterfacesonly", "blockinglocks", "browseable", "browselist", "changenotify",
	"checkparentdirectorydeleteonclose", "clientlanmanauth", "clientntlmv2auth", "clientplaintextauth", "clientusespnego",
	"clientusespnegoprincipal", "clustering", "createkrb5conf", "debugclass", "debugencryption", "debughirestimestamp", "debugpid",
	"debugprefixtimestamp", "debugsyslogformat", "debuguid", "defaultdevmode", "defersharingviolations", "deletereadonly",
	"deletevetofiles", "disablenetbios", "disablespoolss", "dmapisupport", "dnsproxy", "dnszonescavenging", "domainlogons",
	"dosfilemode", "dosfiletimeresolution", "dosfiletimes", "dsdbeventnotification", "dsdbgroupchangenotification",
	"dsdbpasswordeventnotification", "durablehandles", "easupport", "enableasusupport", "enablecorefiles", "enableprivileges",
	"encryptpasswords", "enhancedbrowsing", "fakedirectorycreatetimes", "fakeoplocks", "followsymlinks", "forceprintername",
	"forceunknownacluser", "getwdcache", "guestok", "guestonly", "hidedotfiles", "hidespecialfiles", "hideunreadable",
	"hideunwriteablefiles", "honorchangenotifyprivilege", "hostmsdfs", "hostnamelookups", "includesystemkrb5conf", "inheritacls",
	"inheritpermissions", "kdcenablefast", "kdcforceenablerc4weaksessionkeys", "kernelchangenotify", "kerneloplocks",
	"kernelsharemodes", "lanmanauth", "largereadwrite", "ldapdeletedn", "level2oplocks", "loadprinters", "localmaster", "locking",
	"logwriteablefilesonexit", "lsaovernetlogon", "mapaclinherit", "maparchive", "maphidden", "mapsystem", "msdfsroot",
	"msdfsshufflereferrals", "multicastdnsregister", "neutralizent4emulation", "nmbdbindexplicitbroadcast", "ntaclsupport",
	"ntpipesupport", "ntstatussupport", "nullpasswords", "obeypamrestrictions", "oplocks", "pampasswordchange",
	"passdbexpandexplicit", "passwdchatdebug", "posixlocking", "preexecclose", "preservecase", "printable",
	"printnotifybackchannel", "rawntlmv2auth", "readonly", "readraw", "registryshares", "rejectmd5clients", "rejectmd5servers",
	"requirestrongkey", "resetonzerovc", "rootpreexecclose", "rpcbigendian", "rpcstartondemandhelpers", "servermultichannelsupport",
	"serverschannelrequireseal", "shortpreservecase", "showaddprinterwizard", "smb1unixextensions",
	"smb2disablelocksequencechecking", "smb2disableoplockbreakretry", "smb2leases", "smbdasyncdosmode", "smbdforceprocesslocks",
	"smbdgetinfoasksharemode", "smbdsearchasksharemode", "spotlight", "statcache", "storedosattributes", "strictallocate",
	"strictrename", "strictsync", "syncalways", "syslogonly", "timeserver", "timestamplogs", "tlsenabled", "unicode",
	"unixpasswordsync", "useclientdriver", "usemmap", "usershareallowguests", "usershareowneronly", "usesendfile", "utmp",
	"widelinks", "winbinddebugtraceid", "winbindenumgroups", "winbindenumusers", "winbindnestedgroups", "winbindnormalizenames",
	"winbindofflinelogon", "winbindrefreshtickets", "winbindrpconly", "winbindscantrusteddomains", "winbindsealedpipes",
	"winbindusedefaultdomain", "winbindusekrb5enterpriseprincipals", "winsproxy", "winssupport", "writeraw",
)

// sambaChoices maps a parameter to the words that it takes, each with the one
// that testparm prints for it, in lower case: "dc" is "active directory domain
// controller".
var sambaChoices = func() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, group := range []struct {
		params  string
		choices map[string]string // printed word -> words that mean it
	}{
		{"allowdnsupdates", map[string]string{
			"disabled":             "0 disabled false no off",
			"nonsecure and secure": "nonsecure nonsecureandsecure",
			"secure only":          "secure secureonly",
		}},
		{"casesensitive clientschannel cupsencrypt domainmaster ldapfollowreferral lmannounce preferredmaster serverschannel strictlocking", map[string]string{
			"auto": "auto",
			"no":   "0 false no",
			"yes":  "1 true yes",
		}},
		{"clientipcmaxprotocol clientipcminprotocol clientmaxprotocol clientminprotocol servermaxprotocol serverminprotocol", map[string]string{
			"core":     "core",
			"coreplus": "coreplus",
			"default":  "default",
			"lanman1":  "lanman1",
			"lanman2":  "lanman2",
			"nt1":      "nt1",
			"smb2":     "smb2 smb2_10",
			"smb2_02":  "smb2_02",
			"smb3":     "smb3 smb3_11",
			"smb3_00":  "smb3_00",
			"smb3_02":  "smb3_02",
		}},
		{"clientipcsigning clientsigning clientsmbencrypt serversigning serversmbencrypt", map[string]string{
			"default":     "default",
			"desired":     "desired",
			"if_required": "1 auto enabled if_required on true yes",
			"no":          "0 disabled false no off",
			"required":    "force forced mandatory required",
		}},
		{"clientldapsaslwrapping", map[string]string{
			"plain": "plain",
			"seal":  "seal",
			"sign":  "sign",
		}},
		{"clientprotection", map[string]string{
			"default": "default",
			"plain":   "plain",
			"sign":    "sign",
		}},
		{"clientusekerberos", map[string]string{
			"desired": "auto desired",
			"no":      "disabled no off",
			"yes":     "required yes",
		}},
		{"cscpolicy", map[string]string{
			"disable":   "disable",
			"documents": "documents",
			"manual":    "manual",
			"programs":  "programs",
		}},
		{"defaultcase", map[string]string{
			"lower": "lower",
			"upper": "upper",
		}},
		{"inheritowner", map[string]string{
			"no":               "no",
			"unix only":        "unixonly",
			"windows and unix": "windowsandunix yes",
		}},
		{"kerberosencryptiontypes", map[string]string{
			"all":    "all",
			"legacy": "legacy",
			"strong": "strong",
		}},
		{"kerberosmethod", map[string]string{
			"dedicated keytab":   "dedicatedkeytab",
			"default":            "default secretsonly",
			"secrets and keytab": "secretsandkeytab",
			"system keytab":      "systemkeytab",
		}},
		{"ldapderef", map[string]string{
			"always":    "always",
			"auto":      "auto",
			"finding":   "finding",
			"never":     "never",
			"searching": "searching",
		}},
		{"ldappasswdsync", map[string]string{
			"no":   "no off",
			"only": "only",
			"yes":  "on yes",
		}},
		{"ldapserverrequirestrongauth", map[string]string{
			"allow_sasl_over_tls": "allow_sasl_over_tls",
			"no":                  "0 false no",
			"yes":                 "1 true yes",
		}},
		{"ldapssl", map[string]string{
			"no":        "no off",
			"start tls": "start_tls starttls",
		}},
		{"manglednames", map[string]string{
			"illegal": "illegal",
			"no":      "0 false no",
			"yes":     "1 true yes",
		}},
		{"mapreadonly", map[string]string{
			"no":          "0 false no",
			"permissions": "permissions",
			"yes":         "1 true yes",
		}},
		{"maptoguest", map[string]string{
			"bad password": "badpassword",
			"bad uid":      "baduid",
			"bad user":     "baduser",
			"never":        "never",
		}},
		{"mdnsname", map[string]string{
			"mdns":    "mdns",
			"netbios": "netbios",
		}},
		{"nthashstore", map[string]string{
			"always": "always",
			"auto":   "auto",
			"never":  "never",
		}},
		{"ntlmauth", map[string]string{
			"disabled":                 "disabled",
			"mschapv2-and-ntlmv2-only": "mschapv2-and-ntlmv2-only",
			"ntlmv1-permitted":         "1 ntlmv1-permitted true yes",
			"ntlmv2-only":              "0 false no ntlmv2-only",
		}},
		{"printing", map[string]string{
			"aix":    "aix",
			"bsd":    "bsd",
			"cups":   "cups",
			"hpux":   "hpux",
			"iprint": "iprint",
			"lprng":  "lprng",
			"plp":    "plp",
			"qnx":    "qnx",
			"sysv":   "sysv",
		}},
		{"security", map[string]string{
			"ads":    "ads",
			"auto":   "auto",
			"domain": "domain",
			"user":   "user",
		}},
		{"serverrole", map[string]string{
			"active directory domain controller": "activedirectorydomaincontroller dc domaincontroller",
			"auto":                               "auto",
			"classic backup domain controller":   "classicbackupdomaincontroller",
			"classic primary domain controller":  "classicprimarydomaincontroller",
			"ipa primary domain controller":      "ipaprimarydomaincontroller",
			"member server":                      "member memberserver",
			"standalone server":                  "standalone standaloneserver",
		}},
		{"tlsverifypeer", map[string]string{
			"as_strict_as_possible":    "as_strict_as_possible",
			"ca_and_name":              "ca_and_name",
			"ca_and_name_if_available": "ca_and_name_if_available",
			"ca_only":                  "ca_only",
			"no_check":                 "no_check",
		}},
	} {
		words := map[string]string{}
		for printed, list := range group.choices {
			for _, word := range strings.Fields(list) {
				words[word] = printed
			}
		}
		for _, param := range strings.Fields(group.params) {
			out[param] = words
		}
	}
	return out
}()

// sambaValue returns the value that Samba makes of a text. ok is false when it
// does not take it. For a parameter that is no switch and no choice any text
// is a value.
func sambaValue(param, value string) (string, bool) {
	if sambaBools[param] {
		return value, isSambaSwitch(sambaName(value))
	}
	choices, choice := sambaChoices[param]
	if !choice {
		return value, true
	}
	printed, ok := choices[sambaName(value)]
	return printed, ok
}
