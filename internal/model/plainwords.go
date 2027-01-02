package model

import (
	"regexp"
	"strings"
	"unicode"
)

// Signs of a command line and of an address, and words of commands.
var noPlainWords = []*regexp.Regexp{
	regexp.MustCompile("[`|$;<>{}\\\\]|&&|://|\\.sh\\b"),
	regexp.MustCompile(`(?i)\bwww\.|\b[a-z0-9-]+(\.[a-z0-9-]+)+/`), // www.example.com, example.com/x
	regexp.MustCompile(`(?i)\b(sudo|doas|curl|wget|bash|chmod|chown|mkfs|powershell|iex|invoke-[a-z]+)\b`),
	regexp.MustCompile(`(?i)\b(sh|rm|dd|nc|apt|apt-get|dnf|yum|zypper|apk|rpm|dpkg|snap|pip|pip3|npm|systemctl|service|docker)\s+(-|/|[a-z]+=|install|remove|purge|update|upgrade|stop|start|restart|disable|enable|mask|run|exec)`),
	// Nobody has, and only a person can say so.
	regexp.MustCompile(`(?i)\b(reviewed|approved|verified|certified)\b`),
}

// PlainWords is a sentence of a detection that no person has read, for a place beside its own page:
// a reason on another page, or a report. It is "" for one with a command, an address, or a sign that
// hides or turns letters, and for one that claims to have been reviewed. What to do on a machine
// stands on the page of the detection alone, where everything says who wrote it.
func PlainWords(s string) string { return plainOnly(s, noPlainWords) }

// What no title may have. A title names programs ("sudo heap overflow") and what they do wrong ("a
// signature is not verified"), so this is narrower than the list above.
var noTitle = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(https?|ftp)://|\$\(|&&|\|\s*(sudo|sh|bash)\b`),
	regexp.MustCompile(`(?i)\bwww\.|\b[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}/`),
	regexp.MustCompile(`(?i)\b(curl|wget|sh|bash|rm|dd|nc|chmod|chown)\s+[-/]|\b(sudo|doas)\s+([-/]|(sh|bash|rm|apt|apt-get|dnf|yum|systemctl)\b)|\b(apt|apt-get|dnf|yum|zypper|apk|pip|pip3|npm)\s+(install|remove|purge)\b|\bsystemctl\s+(stop|disable|mask)\b`),
	regexp.MustCompile(`(?i)\b(reviewed|approved|certified) by\b|\bby a person\b|^\W*(not affected|false alarm|reviewed|approved|verified|certified|checked)\b|^\W*safe[:,]`),
}

// TitleOfUnread is the title that a detection which no person has read gives to the flaw id, with
// UnreadTitle before it. It goes into lists, mails and reports, so one with an address, a command, a
// hidden sign or the claim that somebody has reviewed it gives way to the number of the flaw.
func TitleOfUnread(id, title string) string {
	if title = plainOnly(strings.TrimPrefix(title, UnreadTitle), noTitle); title == "" {
		title = id
	}
	return TitleUnread(title)
}

func plainOnly(s string, signs []*regexp.Regexp) string {
	s = strings.TrimSpace(s)
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp) }) {
		return ""
	}
	for _, re := range signs {
		if re.MatchString(s) {
			return ""
		}
	}
	return s
}
