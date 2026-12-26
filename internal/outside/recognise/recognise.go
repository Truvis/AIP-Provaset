package recognise

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"provaset/internal/outside/greet"
	"provaset/internal/outside/sweep"
)

// Value is a statement about a device with its proof.
type Value struct {
	Text  string `json:"text"`
	Grade Grade  `json:"grade"`
	// Source is a half sentence for people: "the SSH greeting on port 22".
	Source string `json:"source"`
	// Rule is the id of the rule, empty for a kind that follows from a port.
	Rule string `json:"rule,omitempty"`
}

// Running is a program that answered on a port.
type Running struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Product string `json:"product"`
	Maker   string `json:"maker,omitempty"`
	Version string `json:"version,omitempty"`
	// Package and PackageVersion are those of the distribution, when the
	// answer names them.
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	Rule           string `json:"rule"`
}

// Verdict is what is known about a device. A Text that is empty is not known.
type Verdict struct {
	Kind, Maker, Product, Version Value
	Programs                      []Running
	// Disagree says that two answers speak of different systems. Behind one
	// address there can be several machines.
	Disagree string
}

// Known reports whether the device has a kind or a product. Any other is
// "found, not known".
func (v Verdict) Known() bool { return v.Kind.Text != "" || v.Product.Text != "" }

// Rules are ready for use. The zero value knows nothing.
type Rules struct{ products []Product }

// NewRules takes products that ParseSet or ParseProduct has read.
func NewRules(products []Product) *Rules { return &Rules{products} }

// Len is how many products there are.
func (r *Rules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.products)
}

// weight orders the services by how close they are to the device itself. A web
// page often comes from another machine behind it.
var weight = map[string]int{greet.IPP: 9, greet.SSH: 8, greet.Telnet: 7, greet.FTP: 6, greet.SMTP: 5, greet.MySQL: 4, greet.POP3: 3, greet.IMAP: 3, greet.VNC: 3, greet.HTTP: 2, greet.TLS: 1}

var called = map[string]string{greet.SSH: "SSH greeting", greet.FTP: "FTP greeting", greet.SMTP: "mail greeting", greet.POP3: "mail greeting", greet.IMAP: "mail greeting", greet.MySQL: "database greeting", greet.VNC: "VNC greeting",
	greet.Telnet: "Telnet greeting", greet.TLS: "certificate", greet.HTTP: "web answer", greet.IPP: "printer answer"}

type claim struct {
	Device
	port    int
	service string
	rule    string
}

func (c claim) value(text string) Value {
	return Value{text, c.Grade, fmt.Sprintf("the %s on port %d", called[c.service], c.port), c.rule}
}

// Recognise looks at the answers of a device.
func (r *Rules) Recognise(h sweep.Host) Verdict {
	var v Verdict
	var claims []claim
	if r != nil {
		for _, a := range h.Answers {
			for i := range r.products {
				p := &r.products[i]
				for j := range p.Rules {
					rule := &p.Rules[j]
					with, ok := rule.fits(a.Answer)
					if !ok {
						continue
					}
					if g := rule.Program; g != nil {
						run := Running{Port: a.Port, Service: a.Service, Product: p.Name, Maker: p.Maker, Version: fill(g.Version, with), Rule: rule.ID}
						if run.PackageVersion = fill(g.PackageVersion, with); run.PackageVersion != "" {
							run.Package = fill(g.Package, with)
						}
						v.Programs = append(v.Programs, run)
					}
					if d := rule.Device; d != nil {
						claims = append(claims, claim{Device{d.Kind, fill(d.Maker, with), fill(d.Product, with), fill(d.Version, with), d.Grade}, a.Port, a.Service, rule.ID})
					}
					break // the first rule of a product counts
				}
			}
		}
	}
	slices.SortStableFunc(v.Programs, func(a, b Running) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Product, b.Product))
	})
	v.Programs = slices.CompactFunc(v.Programs, func(a, b Running) bool { return a == b })
	// The closest service first, and what is said before what is derived.
	slices.SortStableFunc(claims, func(a, b claim) int {
		return cmp.Or(cmp.Compare(weight[b.service], weight[a.service]), strings.Compare(string(b.Grade), string(a.Grade)), cmp.Compare(a.port, b.port))
	})
	for _, c := range claims {
		if c.Kind != sweep.Unknown && v.Kind.Text == "" {
			v.Kind = c.value(string(c.Kind))
		}
		switch {
		case c.Product == "":
		case v.Product.Text == "":
			v.Product = c.value(c.Product)
			if c.Maker != "" {
				v.Maker = c.value(c.Maker)
			}
			if c.Version != "" {
				v.Version = c.value(c.Version)
			}
		case v.Product.Text != c.Product:
			if v.Disagree == "" {
				v.Disagree = fmt.Sprintf("%s says %s, and %s says %s", v.Product.Source, v.Product.Text, c.value("").Source, c.Product)
			}
		case v.Version.Text == "" && c.Version != "":
			v.Version = c.value(c.Version)
		case c.Version != "" && v.Version.Text != c.Version && v.Disagree == "":
			v.Disagree = fmt.Sprintf("%s says %s %s, and %s says %s %s", v.Version.Source, v.Product.Text, v.Version.Text, c.value("").Source, c.Product, c.Version)
		}
	}
	for _, c := range claims { // a maker without a product, from a certificate for example
		if v.Maker.Text == "" && v.Product.Text == "" && c.Maker != "" {
			v.Maker = c.value(c.Maker)
		}
	}
	if v.Kind.Text == "" || h.Kind == sweep.Industrial {
		if h.Kind != sweep.Unknown && h.KindFrom != "answers" {
			v.Kind = Value{Text: string(h.Kind), Grade: FromPort, Source: "open " + h.KindFrom}
		}
	}
	return v
}

// Kind is what package sweep asks during a run.
func (r *Rules) Kind(h sweep.Host) sweep.Kind {
	h.Kind, h.KindFrom = sweep.Unknown, ""
	return sweep.Kind(r.Recognise(h).Kind.Text)
}
