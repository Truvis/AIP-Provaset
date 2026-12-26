package console

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"provaset/internal/console/discover"
	"provaset/internal/outside/sweep"
)

// searchNetwork is an entry of network.discovery_networks: a network alone, or
// one with a name and rules of its own.
type searchNetwork struct {
	Name     string   `yaml:"name"`
	Network  string   `yaml:"network"`
	Profile  string   `yaml:"profile"`
	Hours    string   `yaml:"hours"`
	Days     []string `yaml:"days"`
	Zone     string   `yaml:"zone"`
	Firewall *bool    `yaml:"firewall_between"`
}

var searchNetworkKeys = []string{"name", "network", "profile", "hours", "days", "zone", "firewall_between"}

// UnmarshalYAML reads both forms. The decoder does not look for unknown keys
// inside of a value that reads itself, so this does.
func (n *searchNetwork) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&n.Network)
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i < len(node.Content); i += 2 {
			if key := node.Content[i]; !slices.Contains(searchNetworkKeys, key.Value) {
				return fmt.Errorf("line %d: field %s not found in network.discovery_networks", key.Line, key.Value)
			}
		}
	}
	type plain searchNetwork
	return node.Decode((*plain)(n))
}

var networkName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._/()-]{0,59}$`)

func (c *checker) searchNetworks(list []searchNetwork, allowed []netip.Prefix) []discover.Network {
	const setting = "network.discovery_networks"
	var out []discover.Network
	names := map[string]bool{}
	for i, x := range list {
		at := fmt.Sprintf("%s[%d]", setting, i)
		found := c.prefixes(at, []string{x.Network})
		if len(found) == 0 {
			continue
		}
		n := discover.Network{Name: strings.TrimSpace(x.Name), Prefix: found[0], Profile: sweep.Careful}
		switch {
		case n.Name == "":
			n.Name = n.Prefix.String()
		case !networkName.MatchString(n.Name):
			c.problem("%s.name must have 1 to 60 letters, digits, spaces, dots, hyphens, slashes or brackets", at)
		}
		if names[strings.ToLower(n.Name)] {
			c.problem("%s: the name %s is used twice", at, n.Name)
		}
		names[strings.ToLower(n.Name)] = true
		if x.Profile != "" {
			n.Profile = sweep.Profile(x.Profile)
		}
		if !slices.Contains(sweep.Profiles(), n.Profile) {
			c.problem("%s.profile must be lists-only, careful or normal", at)
		}
		if n.Profile != sweep.ListsOnly && !covered(n.Prefix, allowed) {
			c.problem("%s: %s is not inside one of network.allowed_networks", setting, n.Prefix)
		}
		if n.NoFirewall = x.Firewall != nil && !*x.Firewall; n.NoFirewall && n.Profile != sweep.Normal {
			c.problem("%s.firewall_between has a meaning only with the profile normal", at)
		}
		n.Hours = c.hours(at, x)
		if n.Hours != nil && n.Profile == sweep.ListsOnly {
			c.problem("%s: a network with lists only is never searched, so it has no hours", at)
		}
		out = append(out, n)
	}
	for i, a := range out {
		for j, b := range out {
			switch {
			case i < j && a.Prefix == b.Prefix:
				c.problem("%s: %s stands twice", setting, a.Prefix)
			// Somebody wants "nothing is sent there" to mean all of it.
			case a.Profile == sweep.ListsOnly && b.Profile != sweep.ListsOnly && a.Prefix != b.Prefix && covered(b.Prefix, []netip.Prefix{a.Prefix}):
				c.problem("%s: %s lies inside of %s, which is marked lists-only. Nothing is ever sent there", setting, b.Prefix, a.Prefix)
			}
		}
	}
	return out
}

var hoursForm = regexp.MustCompile(`^([01][0-9]|2[0-4]):([0-5][0-9])-([01][0-9]|2[0-4]):([0-5][0-9])$`)

func (c *checker) hours(at string, x searchNetwork) *discover.Hours {
	if x.Hours == "" && len(x.Days) == 0 {
		if x.Zone != "" {
			c.problem("%s.zone has a meaning only with hours or days", at)
		}
		return nil
	}
	h := &discover.Hours{Zone: time.UTC}
	if x.Hours != "" {
		m := hoursForm.FindStringSubmatch(strings.ReplaceAll(x.Hours, " ", ""))
		clock := func(hour, minute string) time.Duration {
			a, _ := strconv.Atoi(hour)
			b, _ := strconv.Atoi(minute)
			return time.Duration(a)*time.Hour + time.Duration(b)*time.Minute
		}
		if m == nil || clock(m[1], m[2]) > 24*time.Hour || clock(m[3], m[4]) > 24*time.Hour {
			c.problem("%s.hours must be like \"19:00-06:00\"", at)
			return nil
		}
		h.From, h.To = clock(m[1], m[2])%(24*time.Hour), clock(m[3], m[4])%(24*time.Hour)
	}
	for _, d := range x.Days {
		day := slices.IndexFunc([]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}, func(s string) bool { return strings.EqualFold(s, d) })
		if day < 0 {
			c.problem("%s.days: %q is not one of mon, tue, wed, thu, fri, sat, sun", at, d)
		} else if !slices.Contains(h.Days, time.Weekday(day)) {
			h.Days = append(h.Days, time.Weekday(day))
		}
	}
	if x.Zone != "" {
		zone, err := time.LoadLocation(x.Zone)
		if err != nil || x.Zone == "Local" {
			c.problem("%s.zone: %q is not a time zone such as Europe/Berlin", at, x.Zone)
		} else {
			h.Zone = zone
		}
	}
	return h
}
