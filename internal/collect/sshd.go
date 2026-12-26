package collect

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// sshdConfigFiles are the configuration files looked for, in order.
var sshdConfigFiles = []string{"/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config"}

// MatchBlocksKey is a key the file parser adds to the sshd fact when it
// skipped Match blocks. Its value is the number of blocks skipped. Settings
// inside a Match block apply to some connections only and are not part of
// the fact. "sshd -T" has the same view: it prints the global settings.
const MatchBlocksKey = "matchblocksskipped"

const (
	maxSSHDIncludeDepth = 16
	maxSSHDFiles        = 256
	maxSSHDKeys         = 512
	maxSSHDValueLen     = 8192
)

var sshdKeyRE = regexp.MustCompile(`^[a-z0-9]{1,64}$`)

// collectSSHD fills facts.SSHD with the effective global sshd configuration,
// keys in lower case.
//
// Live, it asks sshd itself with "sshd -T", which needs root because sshd
// loads its host keys first. When that is not possible, and always offline,
// it parses sshd_config: Include lines with globs are followed, the first
// value of a keyword wins as in sshd, conditional Match blocks are skipped
// and counted
// under MatchBlocksKey, and a small table of built-in defaults fills in
// keywords the file does not set.
func (c *collector) collectSSHD(ctx context.Context, r model.FactRequest) error {
	if err := recheck(r, model.FactSSHD); err != nil {
		return err
	}
	if c.live {
		res, err := c.run(ctx, "sshd", "-T")
		if err == nil && res.ExitCode == 0 {
			if conf, perr := parseSSHDDump(res.Stdout); perr == nil && len(conf) > 0 {
				c.setSSHD(ctx, conf)
				return nil
			}
		}
	}
	conf, err := c.sshdFromFiles(ctx)
	if err != nil {
		c.unknown(model.UnknownSSHD, why(err))
		return nil
	}
	c.setSSHD(ctx, conf)
	return nil
}

// setSSHD fills the fact when it speaks for every sshd that runs.
func (c *collector) setSSHD(ctx context.Context, conf map[string]string) {
	if why := c.sshdElsewhere(ctx, conf); why != "" {
		c.unknown(model.UnknownSSHD, why)
		return
	}
	for key, value := range conf {
		conf[key] = scrubSSHD(key, value)
	}
	c.facts.SSHD = conf
}

// parseSSHDDump reads "sshd -T" output: one "keyword value" line per
// setting, keywords in lower case. A keyword that appears on several lines
// keeps all values, joined by one space.
func parseSSHDDump(out []byte) (map[string]string, error) {
	conf := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		key = strings.ToLower(key)
		if !sshdKeyRE.MatchString(key) {
			return nil, errors.New("sshd -T printed a line that is not a setting")
		}
		if err := addSSHDValue(conf, key, strings.TrimSpace(value), true); err != nil {
			return nil, err
		}
	}
	return conf, nil
}

func addSSHDValue(conf map[string]string, key, value string, appendRepeat bool) error {
	if len(value) > maxSSHDValueLen {
		return fmt.Errorf("the value of %s is longer than %d bytes", key, maxSSHDValueLen)
	}
	value = printable(value, maxSSHDValueLen)
	old, exists := conf[key]
	switch {
	case !exists:
		if len(conf) >= maxSSHDKeys {
			return fmt.Errorf("more than %d keywords", maxSSHDKeys)
		}
		conf[key] = value
	case appendRepeat:
		joined := old + " " + value
		if len(joined) > maxSSHDValueLen {
			return fmt.Errorf("the values of %s are longer than %d bytes", key, maxSSHDValueLen)
		}
		conf[key] = joined
	}
	return nil
}

// sshdRepeatable are keywords that may be given several times, each line
// adding to the setting. For every other keyword sshd uses the first value
// it reads.
var sshdRepeatable = map[string]bool{
	"port": true, "listenaddress": true, "hostkey": true, "hostcertificate": true,
	"acceptenv": true, "setenv": true, "subsystem": true,
	"allowusers": true, "allowgroups": true, "denyusers": true, "denygroups": true,
}

// sshdFlags are yes/no keywords. sshd accepts yes, true, no and false in any
// case and prints yes or no.
var sshdFlags = map[string]bool{
	"passwordauthentication": true, "permitemptypasswords": true, "pubkeyauthentication": true,
	"kbdinteractiveauthentication": true, "challengeresponseauthentication": true,
	"hostbasedauthentication": true, "ignorerhosts": true, "strictmodes": true,
	"x11forwarding": true, "x11uselocalhost": true, "allowagentforwarding": true,
	"tcpkeepalive": true, "usepam": true, "usedns": true, "printmotd": true, "printlastlog": true,
	"permituserenvironment": true, "permittty": true, "gssapiauthentication": true,
	"kerberosauthentication": true, "exposeauthinfo": true, "streamlocalbindunlink": true,
	"disableforwarding": true, "permituserrc": true,
}

// sshdTimes are keywords whose value is a time. sshd prints it in seconds.
var sshdTimes = map[string]bool{"logingracetime": true, "clientaliveinterval": true}

// sshdDefaults are built-in defaults that have been the same in every
// OpenSSH release since 7.0 (2015). They are applied to keywords the
// configuration does not set. Keywords whose default depends on the
// release or the build are left out on purpose: ciphers, macs,
// kexalgorithms, hostkeyalgorithms, pubkeyacceptedalgorithms and usepam are
// absent from the fact unless the file sets them, so an expression that
// reads one of them is unknown and not false.
//
// permitrootlogin is written the way "sshd -T" prints prohibit-password.
// OpenSSH before 7.0 defaulted to yes.
var sshdDefaults = map[string]string{
	"port":                    "22",
	"logingracetime":          "120",
	"permitrootlogin":         "without-password",
	"passwordauthentication":  "yes",
	"permitemptypasswords":    "no",
	"pubkeyauthentication":    "yes",
	"hostbasedauthentication": "no",
	"ignorerhosts":            "yes",
	"strictmodes":             "yes",
	"maxauthtries":            "6",
	"maxsessions":             "10",
	"x11forwarding":           "no",
	"allowagentforwarding":    "yes",
	"allowtcpforwarding":      "yes",
	"gatewayports":            "no",
	"permittunnel":            "no",
	"permituserenvironment":   "no",
	"tcpkeepalive":            "yes",
	"clientaliveinterval":     "0",
	"clientalivecountmax":     "3",
}

// sshdMatchable are the keywords sshd_config(5) allows in a Match block.
// sshd reads the blocks that apply to a connection a second time and lets
// their values replace the global ones for these keywords, also when the
// global section has set them. "sshd -T" does the same for "Match all". For
// any other keyword a line after "Match all" is one more global line.
var sshdMatchable = map[string]bool{
	"acceptenv": true, "allowagentforwarding": true, "allowgroups": true, "allowstreamlocalforwarding": true,
	"allowtcpforwarding": true, "allowusers": true, "authenticationmethods": true, "authorizedkeyscommand": true,
	"authorizedkeyscommanduser": true, "authorizedkeysfile": true, "authorizedprincipalscommand": true,
	"authorizedprincipalscommanduser": true, "authorizedprincipalsfile": true, "banner": true,
	"casignaturealgorithms": true, "channeltimeout": true, "chrootdirectory": true, "clientalivecountmax": true,
	"clientaliveinterval": true, "denygroups": true, "denyusers": true, "disableforwarding": true,
	"exposeauthinfo": true, "forcecommand": true, "gatewayports": true, "gssapiauthentication": true,
	"hostbasedacceptedalgorithms": true, "hostbasedauthentication": true, "hostbasedusesnamefrompacketonly": true,
	"ignorerhosts": true, "ipqos": true, "kbdinteractiveauthentication": true, "kerberosauthentication": true,
	"loglevel": true, "maxauthtries": true, "maxsessions": true, "pamservicename": true,
	"passwordauthentication": true, "permitemptypasswords": true, "permitlisten": true, "permitopen": true,
	"permitrootlogin": true, "permittty": true, "permittunnel": true, "permituserrc": true,
	"pubkeyacceptedalgorithms": true, "pubkeyauthentication": true, "pubkeyauthoptions": true,
	"refuseconnection": true, "rekeylimit": true, "revokedkeys": true, "rdomain": true, "setenv": true,
	"streamlocalbindmask": true, "streamlocalbindunlink": true, "trustedusercakeys": true,
	"unusedconnectiontimeout": true, "x11displayoffset": true, "x11forwarding": true, "x11uselocalhost": true,
}

// sshdScope says which connections the current line applies to.
type sshdScope int

const (
	sshdGlobal   sshdScope = iota // before any Match line
	sshdSome                      // in a conditional Match block
	sshdMatchAll                  // after "Match all"
)

// sshdParser carries the state of one parse across included files.
type sshdParser struct {
	c    *collector
	conf map[string]string // global lines
	all  map[string]string // sshdMatchable keywords after "Match all"
	// some holds the values that conditional Match blocks set, when somebody
	// wants them.
	some    map[string][]string
	matches int
	files   int
}

// sshdFromFiles parses the first configuration file that exists.
func (c *collector) sshdFromFiles(ctx context.Context) (map[string]string, error) {
	for _, file := range sshdConfigFiles {
		have, _, err := c.exists(ctx, file)
		if err != nil {
			return nil, err
		}
		if !have {
			continue
		}
		p := &sshdParser{c: c, conf: map[string]string{}, all: map[string]string{}}
		if err := p.parseFile(ctx, file, path.Dir(file), sshdGlobal, 0); err != nil {
			return nil, err
		}
		for key, value := range p.all {
			p.conf[key] = value
		}
		for key, value := range sshdDefaults {
			if _, set := p.conf[key]; !set {
				p.conf[key] = value
			}
		}
		if p.matches > 0 {
			p.conf[MatchBlocksKey] = strconv.Itoa(p.matches)
		}
		return p.conf, nil
	}
	return nil, errors.New("no sshd_config found and sshd -T did not answer")
}

// parseFile reads one configuration file. A Match line starts a block that
// lasts to the next Match line or the end of this file, as in sshd. Lines
// inside a conditional block are skipped, including Include lines. "Match
// all" is not conditional: the lines after it apply to every connection. An
// included file starts in the scope of its Include line.
func (p *sshdParser) parseFile(ctx context.Context, file, baseDir string, scope sshdScope, depth int) error {
	if depth > maxSSHDIncludeDepth {
		return fmt.Errorf("%s: Include nesting deeper than %d", file, maxSSHDIncludeDepth)
	}
	p.files++
	if p.files > maxSSHDFiles {
		return fmt.Errorf("more than %d configuration files", maxSSHDFiles)
	}
	data, err := p.c.readFile(ctx, file, DefaultMaxFileBytes)
	if err == nil {
		err = p.c.notMountedHere(data)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		return fmt.Errorf("%s: not a text file", file)
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, args, err := splitSSHDLine(line)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if key == "" {
			continue
		}
		if key == "match" {
			if len(args) == 1 && strings.EqualFold(args[0], "all") {
				scope = sshdMatchAll
				continue
			}
			scope = sshdSome
			p.matches++
			continue
		}
		if scope == sshdSome {
			if p.some == nil {
				continue
			}
			if key == "include" {
				return fmt.Errorf("%s: a file is included for some connections only: %w", file, errConfSyntax)
			}
			if len(p.some[key]) < maxSettingPlaces {
				p.some[key] = append(p.some[key], normalizeSSHDValue(key, args))
			}
			continue
		}
		if key == "include" {
			for _, pattern := range args {
				if !strings.HasPrefix(pattern, "/") {
					pattern = baseDir + "/" + pattern
				}
				files, err := p.c.glob(ctx, cleanAbs(pattern))
				if err != nil {
					return fmt.Errorf("%s: Include: %w", file, err)
				}
				for _, inc := range files {
					if err := p.parseFile(ctx, inc, baseDir, scope, depth+1); err != nil {
						return err
					}
				}
			}
			continue
		}
		if !sshdKeyRE.MatchString(key) {
			return fmt.Errorf("%s: a line does not start with a keyword", file)
		}
		value := normalizeSSHDValue(key, args)
		conf := p.conf
		if scope == sshdMatchAll && sshdMatchable[key] {
			conf = p.all
		}
		if err := addSSHDValue(conf, key, value, sshdRepeatable[key]); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

// splitSSHDLine splits a configuration line into the lower-cased keyword and
// its arguments. Keyword and arguments are separated by blanks or by one
// "=". Arguments may be in double quotes. "#" starts a comment at the start
// of a line or of an argument. An empty keyword means there is nothing on
// the line.
func splitSSHDLine(line string) (key string, args []string, err error) {
	line = strings.TrimSpace(strings.TrimRight(line, "\r"))
	if line == "" || line[0] == '#' {
		return "", nil, nil
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil, nil
	}
	key = strings.ToLower(line[:end])
	rest := strings.TrimLeft(line[end:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	for i := 0; i < len(rest); {
		switch ch := rest[i]; {
		case ch == ' ' || ch == '\t':
			i++
		case ch == '#':
			return key, args, nil
		case ch == '"':
			j := strings.IndexByte(rest[i+1:], '"')
			if j < 0 {
				return "", nil, errors.New("a quoted argument is not closed")
			}
			args = append(args, rest[i+1:i+1+j])
			i += j + 2
		default:
			j := i
			for j < len(rest) && rest[j] != ' ' && rest[j] != '\t' {
				j++
			}
			args = append(args, rest[i:j])
			i = j
		}
	}
	return key, args, nil
}

// normalizeSSHDValue writes a value the way "sshd -T" prints it, so that the
// file parser and the live source give the same fact: yes or no for flags,
// seconds for times, without-password for prohibit-password.
func normalizeSSHDValue(key string, args []string) string {
	value := strings.Join(args, " ")
	switch {
	case sshdFlags[key]:
		switch strings.ToLower(value) {
		case "yes", "true":
			return "yes"
		case "no", "false":
			return "no"
		}
	case sshdTimes[key]:
		if secs, ok := sshdSeconds(value); ok {
			return strconv.FormatInt(secs, 10)
		}
	case key == "permitrootlogin":
		switch v := strings.ToLower(value); v {
		case "prohibit-password", "without-password":
			return "without-password"
		case "yes", "no", "forced-commands-only":
			return v
		}
	}
	return value
}

// sshdSeconds converts an sshd time such as "120", "2m" or "1h30m" to
// seconds.
func sshdSeconds(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	var total, n int64
	digits := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= '0' && ch <= '9' {
			n = n*10 + int64(ch-'0')
			digits = true
			if n > 1<<40 {
				return 0, false
			}
			continue
		}
		if !digits {
			return 0, false
		}
		var unit int64
		switch ch {
		case 's', 'S':
			unit = 1
		case 'm', 'M':
			unit = 60
		case 'h', 'H':
			unit = 3600
		case 'd', 'D':
			unit = 86400
		case 'w', 'W':
			unit = 604800
		default:
			return 0, false
		}
		total += n * unit
		n, digits = 0, false
	}
	if digits {
		total += n
	}
	return total, true
}
