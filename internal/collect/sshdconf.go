package collect

import (
	"fmt"
	"path"
	"strings"

	"provaset/internal/model"
)

// matchContext is the context of a setting that stands in a conditional Match
// block. It counts for some connections only. The condition itself can hold the
// name of an account and is not returned.
const matchContext = "match"

// sshdLists are the keywords whose value may begin with "+", "-" or "^" and is
// then a change to the default of the build.
var sshdLists = wordSet("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
	"hostbasedacceptedalgorithms", "hostbasedacceptedkeytypes", "casignaturealgorithms")

// sshdSettings returns settings of one sshd: what sshd itself prints for this
// configuration file and these options where it can be asked, else what the
// files say, with the defaults that are the same in every release. A setting
// that is not set and whose default depends on the release or the build is then
// unknown: an empty list would read as "no cipher at all".
func (d *discovery) sshdSettings(sp *startPoint, file string, keys []string) (*confAnswer, error) {
	out := newConfAnswer()
	p := &sshdParser{c: d.c, conf: map[string]string{}, all: map[string]string{}, some: map[string][]string{}}
	parseErr := p.parseFile(d.ctx, file, path.Dir(file), sshdGlobal, 0)
	if dump := d.sshdDump(sp, file); dump != nil {
		for _, key := range keys {
			for _, value := range dump[key] {
				out.add(key, model.Setting{Value: scrubSSHD(key, value)})
			}
		}
	} else {
		if parseErr != nil {
			return nil, parseErr
		}
		given, err := sshdOptions(sp.start)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			value, set := p.all[key]
			if !set {
				value, set = p.conf[key]
			}
			// sshd reads its command line before the file, and the first
			// value counts.
			if line, ok := given[key]; ok {
				_, byOption := sp.start.last("p")
				if sshdRepeatable[key] && set && !(key == "port" && byOption) { // with -p the ports of the file do not count
					out.setUnknown(key, "it is set on the command line and in the file")
					continue
				}
				value, set = line, true
			}
			if set && sshdLists[key] && value != "" && strings.IndexByte("+-^", value[0]) >= 0 {
				out.setUnknown(key, "its value is a change to the default of the build, which is not known")
				continue
			}
			if !set {
				value, set = sshdDefaults[key]
			}
			if !set {
				out.setUnknown(key, "it is not set, and the default of this build is not known")
				continue
			}
			out.add(key, model.Setting{Value: scrubSSHD(key, value)})
		}
	}
	for _, key := range keys {
		if !sshdMatchable[key] {
			continue
		}
		if parseErr != nil {
			out.setUnknown(key, "whether a Match block sets it cannot be read: "+confReason(parseErr))
			continue
		}
		for i, value := range p.some[key] {
			out.add(key, model.Setting{Value: scrubSSHD(key, value), Context: matchContext, Block: i + 1})
		}
	}
	return out, nil
}

// sshdDump asks sshd for its settings. nil means that it cannot be asked: the
// target is offline, the account is not root, or the instance is another build
// or one that was not started by the account that runs the services. No other
// program than the one the shell would find is ever run.
func (d *discovery) sshdDump(sp *startPoint, file string) map[string][]string {
	if !d.c.live || d.program("sshd") != sp.build || sp.build == "" {
		return nil
	}
	if sp.process {
		for _, p := range sp.procs {
			if owner := d.c.owner(d.ctx, fmt.Sprint(p.pid)); owner == "" || owner != d.c.owner(d.ctx, "1") {
				return nil
			}
		}
	}
	argv := []string{"sshd", "-T"}
	if file != "/etc/ssh/sshd_config" {
		argv = append(argv, "-f", file)
	}
	for _, o := range sp.start.options {
		switch o.name {
		case "o", "p", "h", "c", "g", "u", "b", "k":
			argv = append(argv, "-"+o.name, o.value)
		case "4", "6":
			argv = append(argv, "-"+o.name)
		}
	}
	line := strings.Join(argv, "\x00")
	if out, asked := d.dumps[line]; asked {
		return out
	}
	d.dumps[line] = nil
	res, err := d.c.run(d.ctx, argv...)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	out := map[string][]string{}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if key = strings.ToLower(key); key == "" {
			continue
		}
		if !sshdKeyRE.MatchString(key) || len(value) > maxSettingLen {
			return nil
		}
		out[key] = append(out[key], strings.TrimSpace(value))
	}
	if len(out) == 0 {
		return nil
	}
	d.dumps[line] = out
	return out
}

// sshdOptions returns the keywords that a command line sets.
func sshdOptions(start serverStart) (map[string]string, error) {
	out := map[string]string{}
	set := func(key, value string) {
		if _, ok := out[key]; !ok || sshdRepeatable[key] {
			out[key] = strings.TrimSpace(strings.Join([]string{out[key], value}, " "))
		}
	}
	for _, o := range start.options {
		switch o.name {
		case "o":
			key, args, err := splitSSHDLine(o.value)
			if err != nil || !sshdKeyRE.MatchString(key) {
				return nil, fmt.Errorf("an option on its command line is not a setting: %w", errConfSyntax)
			}
			if key == "include" || key == "match" {
				return nil, fmt.Errorf("its command line has the keyword %s: %w", key, errConfSyntax)
			}
			set(key, normalizeSSHDValue(key, args))
		case "p":
			set("port", o.value)
		case "h":
			set("hostkey", o.value)
		case "g":
			set("logingracetime", normalizeSSHDValue("logingracetime", []string{o.value}))
		}
	}
	return out, nil
}
