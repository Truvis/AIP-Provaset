package demo

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"time"

	"provaset/internal/console/core"
	"provaset/internal/outside/sweep"
)

// Devices of every kind, as a search of the profile normal finds them, for the
// pages that show what stands on a network. Every name in it is invented.

func said(text, source, rule string) core.DeviceValue {
	return core.DeviceValue{Text: text, Grade: "said", Source: source, Rule: rule}
}

func derived(text, source, rule string) core.DeviceValue {
	return core.DeviceValue{Text: text, Grade: "derived", Source: source, Rule: rule}
}

func (w *World) addDevices() {
	started := at(2026, 11, 30, 19, 4)
	d := core.Discovery{ID: ID("discovery", "office floor"), Network: "10.50.3.0/24", Ports: []int{}, State: core.DiscoveryCompleted, RequestedBy: w.person("m.okafor"), Total: 254, Done: 254,
		CreatedAt: started, StartedAt: started, FinishedAt: started.Add(74 * time.Second)}
	const ssh = "the SSH greeting on port 22"
	add := func(last, name string, ports []int, details core.DeviceDetails) {
		w.hosts[d.ID] = append(w.hosts[d.ID], core.DiscoveredHost{DiscoveryID: d.ID, Address: "10.50.3." + last, Name: name, OpenPorts: ports, SeenAt: started.Add(20 * time.Second), DeviceDetails: details})
		d.Found++
		d.New++
		if details.Known {
			d.Recognised++
		}
	}
	add("4", "", nil, core.DeviceDetails{Signs: []string{"neighbour"}, Card: "00:00:5e:00:01:04", CardNote: "shared", Ending: "errors"})
	add("11", "build-07.example.internal", []int{22, 80}, core.DeviceDetails{Known: true, Kind: derived("server", ssh, "openssh-debian-deb"), Maker: derived("Debian", ssh, "openssh-debian-deb"), Product: derived("Debian", ssh, "openssh-debian-deb"), Version: derived("12", ssh, "openssh-debian-deb"),
		Signs: []string{"ping", "port"}, Card: "3c:d9:2b:00:00:11",
		Programs: []core.DeviceProgram{{Port: 22, Service: "ssh", Product: "OpenSSH", Maker: "OpenBSD", Version: "9.2p1", Package: "openssh", PackageVersion: "9.2p1-2+deb12u3", Rule: "openssh-debian-deb"},
			{Port: 80, Service: "http", Product: "nginx", Maker: "F5", Version: "1.22.1", Rule: "nginx-version"}},
		Answers: []core.DeviceAnswer{{Port: 22, Service: "ssh", Fields: map[string]string{"line": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"}}, {Port: 80, Service: "http", Fields: map[string]string{"status": "200", "server": "nginx/1.22.1", "title": "Build server"}}}})
	printer := "the printer answer on port 631"
	add("20", "printer-3.example.internal", []int{631}, core.DeviceDetails{Known: true, Kind: said("printer", printer, "printer-id"), Maker: said("Example Maker", printer, "printer-id"), Product: said("LaserThing 400", printer, "printer-id"), Version: said("2.7.1", printer, "printer-id"),
		Signs: []string{"ping", "port"}, Card: "00:80:77:00:00:20", Answers: []core.DeviceAnswer{{Port: 631, Service: "ipp", Fields: map[string]string{"status": "200, 0x0000", "make_and_model": "Example Maker LaserThing 400", "firmware_version": "2.7.1"}}}})
	add("31", "", []int{502}, core.DeviceDetails{Known: true, Kind: core.DeviceValue{Text: "industrial", Grade: "port", Source: "open port 502"}, Signs: []string{"ping", "port"}, Card: "00:1c:06:00:00:31", Ending: "industrial"})
	add("45", "", []int{80, 554}, core.DeviceDetails{Known: true, Kind: core.DeviceValue{Text: "camera", Grade: "port", Source: "open port 554"}, Signs: []string{"ping", "port"}, Card: "ec:71:db:00:00:45",
		Answers: []core.DeviceAnswer{{Port: 80, Service: "http", Fields: map[string]string{"status": "401", "realm": "IP camera"}}}})
	add("60", "", []int{22}, core.DeviceDetails{Signs: []string{"ping", "port"}, Card: "b8:27:eb:00:00:60", Programs: []core.DeviceProgram{},
		Answers: []core.DeviceAnswer{{Port: 22, Service: "ssh", Fields: map[string]string{"line": "SSH-2.0-Gateway_7"}}}})
	add("77", "", []int{443}, core.DeviceDetails{Signs: []string{"port"}, Ending: "silent", Answers: []core.DeviceAnswer{{Port: 443, Service: "tls", Fields: map[string]string{"version": "1.2", "subject": "device", "self_signed": "yes", "not_after": "2023-04-01"}}}})
	add("90", "", nil, core.DeviceDetails{Signs: []string{"refused"}})
	d.DiscoveryDetails = core.DiscoveryDetails{Name: "Office floor", Profile: core.CareNormal, Contacts: 742, Silent: 1, Recognised: d.Recognised, Ping: true, OwnSegment: true, Rules: 14, Seconds: 62}
	w.discoveries = append(w.discoveries, d)
	for i := range w.discoveries {
		x := &w.discoveries[i]
		x.Name, x.Profile = cmp.Or(x.Name, x.Network), cmp.Or(x.Profile, core.CareCareful)
		if x.State == core.DiscoveryCancelled {
			x.Stop = core.StopPerson
		}
	}
}

// NamedNetworks implements core.Discoveries.
func (s discoveries) NamedNetworks(ctx context.Context, p core.Principal) ([]core.SearchNetwork, error) {
	w, done := s.open(ctx)
	defer done()
	if err := p.Require(core.RoleOperator); err != nil {
		return nil, err
	}
	if w.opts.Size == Small || w.opts.Size == Empty {
		return []core.SearchNetwork{}, nil
	}
	return []core.SearchNetwork{
		{Name: "Data centre", Network: "10.20.0.0/16", Profile: core.CareCareful, Hours: "19:00 to 06:00 Europe/Berlin, on Mon, Tue, Wed, Thu", OpensAt: at(2026, 12, 28, 18, 0), Addresses: 4094, TooLarge: true, Seconds: 1062},
		{Name: "Office floor", Network: "10.50.3.0/24", Profile: core.CareNormal, Open: true, Addresses: 254, OwnSegment: true, Seconds: 62},
		{Name: "192.168.8.0/24", Network: "192.168.8.0/24", Profile: core.CareCareful, Open: true, Addresses: 254, Seconds: 79},
		{Name: "Plant 2", Network: "10.90.0.0/16", Profile: core.CareListsOnly},
	}, nil
}

// Record implements core.Discoveries: a ping and a connection for each device.
func (s discoveries) Record(ctx context.Context, p core.Principal, id string, out io.Writer) error {
	w, done := s.open(ctx)
	defer done()
	_, err := find(w.discoveries, "search", func(d core.Discovery) bool { return d.ID == id })
	if err = cmp.Or(p.Require(core.RoleOperator), err); err != nil {
		return err
	}
	e, n := json.NewEncoder(out), 0
	line := func(h core.DiscoveredHost, port int, what, result string, bytes int) error {
		n++
		return e.Encode(sweep.Contact{N: n, At: h.SeenAt, To: h.Address, Port: port, What: what, Result: result, Bytes: bytes})
	}
	for _, h := range w.hosts[id] {
		if err := line(h, 0, "ping", "answer", 8); err != nil {
			return err
		}
		for _, port := range h.OpenPorts {
			if err := line(h, port, "connect", "open", 0); err != nil {
				return err
			}
		}
	}
	return nil
}

// whole gives a device the lists that the store never leaves out.
func whole(h core.DiscoveredHost) core.DiscoveredHost {
	if h.OpenPorts == nil {
		h.OpenPorts = []int{}
	}
	if h.Programs == nil {
		h.Programs = []core.DeviceProgram{}
	}
	if h.Answers == nil {
		h.Answers = []core.DeviceAnswer{}
	}
	if h.Signs == nil {
		h.Signs = []string{"port"}
	}
	return h
}
