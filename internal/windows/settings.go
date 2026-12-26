package windows

import (
	"strings"

	"provaset/internal/model"
)

// Three flaws of Windows that the update alone does not end. Each needs a setting, and the
// facts have it. docs/PLATFORMS.md section 5.2, stage 16.
//
// A setting that is missing is as good as a proof that the flaw is open: the words of
// Microsoft say that the protection is off without it. A setting that is there is held back
// like a build until the release is proven, because nobody has seen it on a real machine.

// setting is one of the three.
type setting struct {
	// step says what has to be done, for a machine that lacks the update too.
	step string
	// look says whether the setting is made. unknown means that nobody can say, or that it
	// is made in part, and why says which it is. It holds for a machine that has the update.
	look func(*model.Facts) (a answer, why string)
	// paths are the facts that it looks at.
	paths []string
}

// evidence returns the settings as the machine has them. One that is missing is empty.
func (s setting) evidence(facts *model.Facts) (out []model.FactValue) {
	for _, path := range s.paths {
		group, name, _ := strings.Cut(path, ".")
		switch {
		case group == model.FactWinReg:
			if v, known := reg(facts, name); known {
				out = append(out, model.FactValue{Path: path, Value: v})
			}
		case group == model.FactWinRole:
			out = append(out, model.FactValue{Path: path + ".installed", Value: facts.WinRole[name].Installed})
		case facts.SecureBoot != nil && facts.SecureBoot.Enabled != nil && name == "enabled":
			out = append(out, model.FactValue{Path: path, Value: *facts.SecureBoot.Enabled})
		case facts.SecureBoot != nil && facts.SecureBoot.CA2011Revoked != nil && name == "ca2011_revoked":
			out = append(out, model.FactValue{Path: path, Value: *facts.SecureBoot.CA2011Revoked})
		}
	}
	return out
}

var settings = map[string]setting{
	// api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2013-3900: "Microsoft does not plan to enforce
	// the stricter verification behavior as a default functionality", and removing the value or a
	// value of 0 switches it off. A Windows for 64 bit needs both places. No update repairs it.
	"CVE-2013-3900": {
		"no update ends it: the value EnableCertPaddingCheck = 1 has to be set below HKLM\\Software\\Microsoft\\Cryptography\\Wintrust\\Config, on a Windows for 64 bit also below HKLM\\Software\\Wow6432Node\\Microsoft\\Cryptography\\Wintrust\\Config",
		paddingCheck, []string{"winreg.wintrust_padding_check", "winreg.wintrust_padding_check_32"},
	},
	// support.microsoft.com/help/4034879: 0 "disabled", also when it is absent, 1 "enabled, when supported",
	// 2 "enabled, always". On machines with the role of a domain controller, or AD LDS.
	"CVE-2017-8563": {
		"the update alone does not end it: LdapEnforceChannelBinding = 2 has to be set below HKLM\\System\\CurrentControlSet\\Services\\NTDS\\Parameters at every domain controller, after every client has the update",
		channelBinding, []string{"winrole.ad-ds", "winreg.ldap_channel_binding"},
	},
	// support.microsoft.com/help/5025885: the protections are "not enabled by default". They are in place when the
	// list of the firmware holds "Microsoft Windows Production PCA 2011".
	"CVE-2023-24932": {
		"the update alone does not end it: an old certificate for Secure Boot has to be revoked, in the order of the steps in KB5025885",
		oldCertificate, []string{"secureboot.enabled", "secureboot.ca2011_revoked"},
	},
}

// needsStep returns the words about the step of a flaw, "" for one that needs none.
func needsStep(id string) string { return settings[id].step }

func reg(facts *model.Facts, name string) (value string, known bool) {
	v, ok := facts.WinReg[name]
	return v.Value, ok
}

func paddingCheck(facts *model.Facts) (answer, string) {
	names := []string{"wintrust_padding_check", "wintrust_padding_check_32"}
	if facts.OS.Arch == "x86" {
		names = names[:1]
	}
	open, doubt := []string{}, ""
	for _, n := range names {
		v, known := reg(facts, n)
		where := "in the settings for 64 bit"
		if n == names[len(names)-1] && len(names) > 1 {
			where = "in the settings for 32 bit"
		} else if len(names) == 1 {
			where = "in the settings"
		}
		switch {
		case !known:
			doubt = "nobody could read EnableCertPaddingCheck " + where + because(facts, "winreg."+n)
		case v == "1": // as a number and as a text: Windows reads both
		case v == "" || strings.Trim(v, "0") == "":
			open = append(open, where)
		default:
			doubt = "EnableCertPaddingCheck has the value " + v + " " + where + ", and Microsoft names only 0 and 1"
		}
	}
	if len(open) > 0 {
		return affected, "EnableCertPaddingCheck is not switched on " + strings.Join(open, " and ")
	}
	if doubt != "" {
		return unknown, doubt
	}
	return repaired, ""
}

func channelBinding(facts *model.Facts) (answer, string) {
	role, known := facts.WinRole["ad-ds"]
	if !known {
		return unknown, "nobody could see whether this is a domain controller" + because(facts, "winrole.ad-ds")
	}
	if !role.Installed {
		return unknown, "this is no domain controller, so the update is enough, unless AD LDS runs here. Nobody has looked for that"
	}
	v, known := reg(facts, "ldap_channel_binding")
	switch {
	case !known:
		return unknown, "nobody could read LdapEnforceChannelBinding" + because(facts, "winreg.ldap_channel_binding")
	case v == "" || v == "0":
		return affected, "LdapEnforceChannelBinding is not switched on at this domain controller"
	case v == "1":
		return unknown, "LdapEnforceChannelBinding is 1. That is an intermediate step, by the words of Microsoft: clients without the update are still accepted without protection. 2 ends it"
	case v == "2":
		return repaired, ""
	}
	return unknown, "LdapEnforceChannelBinding has the value " + v + ", and Microsoft names only 0, 1 and 2"
}

func oldCertificate(facts *model.Facts) (answer, string) {
	s := facts.SecureBoot
	switch {
	case s == nil || s.Enabled == nil:
		return unknown, "nobody could see whether Secure Boot is on" + because(facts, "secureboot.enabled")
	case !*s.Enabled:
		return unknown, "Secure Boot is off on this machine. The flaw is about a way around Secure Boot, and Microsoft does not say what holds without it"
	case s.CA2011Revoked == nil:
		return unknown, "nobody could see whether the old certificate is revoked" + because(facts, "secureboot.ca2011_revoked") + ". It needs an administrator"
	case !*s.CA2011Revoked:
		return affected, "Secure Boot is on, and the certificate Microsoft Windows Production PCA 2011 is not revoked"
	}
	return repaired, ""
}
