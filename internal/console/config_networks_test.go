package console

import (
	"strings"
	"testing"
	"time"

	"provaset/internal/outside/sweep"
)

func networksOf(t *testing.T, list string) (*Config, string) {
	t.Helper()
	text := strings.Replace(string(Example), "\n  discovery_networks: []\n", "\n  discovery_networks:\n"+list+"\n", 1)
	if text == string(Example) {
		t.Fatal("the example has another form")
	}
	c, err := ParseConfig([]byte(text))
	if err != nil {
		return nil, err.Error()
	}
	return c, ""
}

func TestSearchNetworks(t *testing.T) {
	c, problem := networksOf(t, `    - 10.20.0.0/24
    - {name: Office, network: 10.30.0.0/16, profile: normal, hours: "19:00-06:00", days: [mon, Fri], zone: Europe/Berlin, firewall_between: false}
    - {name: Plant 2, network: 100.64.0.0/16, profile: lists-only}
    - {network: 10.30.9.0/24, days: [sun]}`)
	if problem != "" {
		t.Fatal(problem)
	}
	d := c.Network.Discovery
	if len(d) != 4 || d[0].Name != "10.20.0.0/24" || d[0].Profile != sweep.Careful || d[0].Hours != nil {
		t.Fatalf("%+v", d)
	}
	if o := d[1]; o.Name != "Office" || o.Profile != sweep.Normal || !o.NoFirewall || o.Hours.String() != "19:00 to 06:00 Europe/Berlin, on Mon, Fri" {
		t.Errorf("%+v %s", o, o.Hours)
	}
	// Nothing is sent to it, so it does not have to be an allowed network.
	if d[2].Profile != sweep.ListsOnly {
		t.Errorf("%+v", d[2])
	}
	if open, end := d[3].Hours.Open(time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)); !open || end.Day() != 28 {
		t.Errorf("%v %s", open, end)
	}
}

func TestWrongSearchNetworks(t *testing.T) {
	for list, want := range map[string]string{
		`    - {name: A, netwrok: 10.0.0.0/24}`:                                         "netwrok",
		`    - {name: A}`:                                                               "is not a network",
		`    - {name: "a\u202eb", network: 10.0.0.0/24}`:                                "name must have",
		`    - {name: A, network: 10.0.0.0/24, profile: fast}`:                          "profile must be",
		`    - {name: A, network: 10.0.0.0/24, hours: "7-9"}`:                           "hours must be like",
		`    - {name: A, network: 10.0.0.0/24, hours: "24:30-06:00"}`:                   "hours must be like",
		`    - {name: A, network: 10.0.0.0/24, days: [monday]}`:                         "is not one of mon",
		`    - {name: A, network: 10.0.0.0/24, days: [mon], zone: Mars}`:                "is not a time zone",
		`    - {name: A, network: 10.0.0.0/24, zone: UTC}`:                              "only with hours",
		`    - {name: A, network: 10.0.0.0/24, firewall_between: false}`:                "only with the profile normal",
		`    - {name: A, network: 10.0.0.0/24, profile: lists-only, days: [mon]}`:       "so it has no hours",
		"    - {name: A, network: 10.0.0.0/24}\n    - {name: a, network: 10.0.1.0/24}":  "is used twice",
		"    - 10.0.0.0/24\n    - {name: a, network: 10.0.0.0/24}":                      "stands twice",
		"    - {name: P, network: 10.0.0.0/16, profile: lists-only}\n    - 10.0.9.0/24": "Nothing is ever sent there",
		`    - 198.51.100.0/24`:                                                         "is not inside one of network.allowed_networks",
	} {
		if _, problem := networksOf(t, list); !strings.Contains(problem, want) {
			t.Errorf("%s\ngot  %s\nwant %s", list, problem, want)
		}
	}
}

// What the comment of the example shows is a configuration that works.
func TestTheExampleOfNetworks(t *testing.T) {
	_, text, _ := strings.Cut(string(Example), "  #   discovery_networks:\n")
	text, _, _ = strings.Cut(text, "  # careful: 20")
	c, problem := networksOf(t, strings.TrimRight(strings.ReplaceAll(text, "  #  ", " "), "\n"))
	if problem != "" || len(c.Network.Discovery) != 3 || c.Network.Discovery[2].Profile != sweep.ListsOnly {
		t.Errorf("%s\n%+v", problem, c)
	}
}
