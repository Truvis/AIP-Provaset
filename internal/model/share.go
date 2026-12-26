package model

import (
	"regexp"
	"strings"
)

// LeftOut stands in place of a value that was left out.
const LeftOut = "<left out>"

var (
	// plainName matches what the name of a setting or of an option looks like.
	plainName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:/ -]{0,63}$`)
	plainFlag = regexp.MustCompile(`^--?[A-Za-z][A-Za-z-]{0,30}$`)
	// chosenNames are the blocks of nginx in which the first word of a line is a value
	// that somebody chose: "map $http_x_api_key $ok { <the key> 1; }".
	chosenNames = regexp.MustCompile(`(?:^|/)(?:map|geo|split_clients|types|match|charset_map|[a-z_]*lua[a-z_]*)$`)
)

// LeaveOutValues removes the values of all settings, so that the facts can be given to
// others. The collectors mask what they know to be a secret, and they cannot know all of
// them: a header of any name can hold one. What stays is which settings there are and
// where they stand, and the values that say no more than on or off.
func (f *Facts) LeaveOutValues() {
	value := func(v string) string {
		if v == "" || PlainSetting(v) || v == KVAmbiguous {
			return v
		}
		return LeftOut
	}
	values := func(list []string, keep *regexp.Regexp) []string {
		if list == nil {
			return nil
		}
		out := make([]string, len(list))
		for i, v := range list {
			if out[i] = value(v); keep != nil && keep.MatchString(v) {
				out[i] = v
			}
		}
		return out
	}
	name := func(s string) string {
		if plainName.MatchString(s) {
			return s
		}
		return LeftOut
	}
	if f.Nginx != nil {
		for i, d := range f.Nginx.Directives {
			if d.Args = values(d.Args, nil); chosenNames.MatchString(d.Context) || !plainName.MatchString(d.Name) {
				d.Name = LeftOut
			}
			f.Nginx.Directives[i] = d
		}
	}
	for key, v := range f.SSHD {
		f.SSHD[key] = value(v)
	}
	for file, keys := range f.KV {
		out := make(map[string][]string, len(keys))
		for key, list := range keys {
			out[name(key)] = values(list, nil)
		}
		f.KV[file] = out
	}
	for _, byKey := range f.Ini {
		for key, list := range byKey {
			for i, s := range list { // a section that somebody named, such as a share of Samba
				if s.Context != "" && !strings.HasPrefix(key, s.Context+"/") {
					list[i].Context = LeftOut
				}
			}
		}
	}
	for _, group := range f.settingGroups() {
		for _, list := range group {
			for i := range list {
				list[i].Value, list[i].Args = value(list[i].Value), values(list[i].Args, nil)
				parts := strings.Split(list[i].Context, "/")
				for j, p := range parts {
					// The context of some programs has the argument of a block in it.
					if word, _, more := strings.Cut(p, " "); more {
						parts[j] = name(word)
					}
				}
				list[i].Context = strings.Join(parts, "/")
			}
		}
	}
	for _, list := range f.Instances {
		for i := range list {
			list[i].Args = values(list[i].Args, plainFlag)
		}
	}
}

// LeftOut reports whether LeaveOutValues was here before: an answer that depends on a
// setting can be another one then.
func (f *Facts) LeftOut() bool {
	found := false
	see := func(list ...string) {
		for _, v := range list {
			found = found || v == LeftOut
		}
	}
	if f.Nginx != nil {
		for _, d := range f.Nginx.Directives {
			see(d.Name)
			see(d.Args...)
		}
	}
	for _, v := range f.SSHD {
		see(v)
	}
	for _, keys := range f.KV {
		for key, list := range keys {
			see(key)
			see(list...)
		}
	}
	for _, group := range f.settingGroups() {
		for _, list := range group {
			for _, s := range list {
				see(s.Value)
				see(s.Args...)
			}
		}
	}
	for _, list := range f.Instances {
		for _, x := range list {
			see(x.Args...)
		}
	}
	return found
}
