package device

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"provaset/internal/model"
	"provaset/internal/snmp"
)

// SNMPv3, with a checksum and with encryption and never without. Package snmp has the
// client, which has no code to write. This file has the one closed table of objects.
//
// The order on one device: ask for its engine id, which needs no login. Compare it with
// the approved one, and stop when it is another. Then log in, ask what it is, and ask for
// the version where its maker keeps it.
var snmpWay = Way{
	Prefix: "snmp://", Transport: model.TransportSNMP,
	Check: func(text string) error { _, err := parseTarget(text, "snmp", true, "161"); return err },
	Uses:  Uses{SNMP: true},
	Read:  readSNMP,
}

// snmpTime is how long one device may take in all.
const snmpTime = 90 * time.Second

// The objects that every device has, of SNMPv2-MIB (RFC 3418) and ENTITY-MIB (RFC 6933).
var (
	sysDescr      = snmp.MustOID("1.3.6.1.2.1.1.1.0")
	sysObjectID   = snmp.MustOID("1.3.6.1.2.1.1.2.0")
	physicalClass = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.5")
	physicalModel = snmp.MustOID("1.3.6.1.2.1.47.1.1.1.1.13")
)

const (
	classChassis = 3 // PhysicalClass, RFC 6933 section 3
	maxPhysical  = 200
	enterprises  = "1.3.6.1.4.1."
)

func readSNMP(ctx context.Context, text string, o Options) (*model.Facts, error) {
	ctx, cancel := context.WithTimeout(ctx, snmpTime)
	defer cancel()
	to, err := parseTarget(text, "snmp", true, "161")
	if err != nil {
		return nil, err
	}
	access, err := o.access(text)
	if err != nil {
		return nil, err
	}
	conn, err := o.dial(ctx, "udp", to.hostPort())
	if err != nil {
		return nil, errors.New(clean(err.Error(), 300))
	}
	defer conn.Close()
	c, err := snmp.Discover(ctx, conn)
	if err != nil {
		return nil, err
	}
	// Whoever answers here is compared before anything is made with a secret.
	switch engine := snmp.EngineText(c.Engine()); {
	case len(access.Engine) == 0:
		return nil, &IdentityError{ErrNotApproved, whatEngine, engine}
	case !bytes.Equal(access.Engine, c.Engine()):
		return nil, &IdentityError{ErrChanged, whatEngine, engine}
	}
	if access.AuthSecret.Empty() || access.PrivacySecret.Empty() {
		return nil, errors.New("the two secrets of the SNMPv3 user are not stored for this device")
	}
	if err := c.Login(snmp.User{Name: to.user, Auth: access.Auth, Privacy: access.Privacy, AuthSecret: access.AuthSecret.bytes(), PrivacySecret: access.PrivacySecret.bytes()}); err != nil {
		return nil, err
	}
	r, err := askSNMP(ctx, c)
	if err != nil {
		if errors.Is(err, snmp.ErrRefused) {
			return nil, fmt.Errorf("%w: %s. It is not tried again in this scan", ErrRefused, strings.TrimPrefix(err.Error(), snmp.ErrRefused.Error()+": "))
		}
		return nil, err
	}
	// The answer has a checksum that only the approved engine and this scanner can make.
	return r.facts(to.id("161"), model.TransportSNMP, model.ReadSNMP, true)
}

// askSNMP finds out what the device is and which version it has.
func askSNMP(ctx context.Context, c *snmp.Client) (reading, error) {
	first, err := c.Get(ctx, sysDescr, sysObjectID)
	if err != nil {
		return reading{}, err
	}
	s := said{descr: string(first[0].Text), objects: map[string]string{}}
	if first[1].Kind == snmp.Name {
		s.id = first[1].OID
	}
	for _, f := range s.families() {
		if len(f.objects) > 0 {
			got, err := c.Get(ctx, f.names()...)
			if err != nil {
				return reading{}, err
			}
			for i, v := range got {
				if v.Kind == snmp.Text {
					s.objects[f.objects[i].name] = strings.TrimSpace(string(v.Text))
				}
			}
		}
		r, ok := f.read(&s)
		if !ok {
			continue
		}
		if r.model == "" && f.entity {
			if r.model, err = chassis(ctx, c); err != nil && ctx.Err() != nil {
				return reading{}, err
			}
		}
		return r, nil
	}
	return reading{}, fmt.Errorf("the device answers over SNMPv3, and Provaset does not know its kind. Its sysObjectID is %q", s.id)
}

// chassis reads the model of the housing from ENTITY-MIB. A device without it, or with a
// table that has no end, has no model here. That is no reason to lose the version.
func chassis(ctx context.Context, c *snmp.Client) (string, error) {
	var at uint32
	err := c.Walk(ctx, physicalClass, maxPhysical, func(v snmp.Var) bool {
		if v.Kind == snmp.Number && v.Num == classChassis {
			at = v.Name[len(v.Name)-1]
		}
		return at == 0
	})
	if err != nil || at == 0 {
		return "", err
	}
	got, err := c.Get(ctx, append(slices.Clone(physicalModel), at))
	if err != nil {
		return "", err
	}
	return strings.Trim(strings.TrimSpace(string(got[0].Text)), `"`), nil
}

// said is what a device told about itself. descr can hold what a person typed, the name of
// the machine and its serial number: it is read here and never passed on.
type said struct {
	descr   string
	id      snmp.OID
	objects map[string]string
}

// object is one entry of the table: a name in the MIB of the maker, and its number.
type object struct{ name, number string }

// family is one maker, or one line of products of a maker.
type family struct {
	under   []string // the numbers below which its sysObjectID stands, behind 1.3.6.1.4.1
	begins  string   // or its description begins with this, where the number is not right
	generic bool     // a device on the base of Linux, which can name the number of Net-SNMP
	objects []object
	entity  bool // the model stands in ENTITY-MIB
	read    func(*said) (reading, bool)
}

func (f *family) names() (out []snmp.OID) {
	for _, o := range f.objects {
		out = append(out, snmp.MustOID(enterprises+o.number))
	}
	return out
}

// netSNMP is what a Linux system names when its maker has not set a number of his own:
// NET-SNMP-TC, netSnmpAgentOIDs, http://www.net-snmp.org/docs/mibs/NET-SNMP-TC.txt.
const netSNMP = "8072.3.2"

func (s *said) under(number string) bool { return s.id.Under(snmp.MustOID(enterprises + number)) }

// families are the entries that fit the device, the best one first. One that names only
// the number of Net-SNMP is asked for the objects of the makers whose devices do that.
func (s *said) families() (out []*family) {
	for i := range snmpFamilies {
		f := &snmpFamilies[i]
		if slices.ContainsFunc(f.under, s.under) || f.generic && s.under(netSNMP) || f.begins != "" && strings.HasPrefix(s.descr, f.begins) {
			out = append(out, f)
		}
	}
	return out
}

func match(re *regexp.Regexp, text string) []string { return re.FindStringSubmatch(text) }

// unreadable is the reason when a version has another form than the documentation says.
func unreadable(text string) string {
	if text == "" {
		return "the device does not show its version to this user"
	}
	return fmt.Sprintf("the device says %q for its version, and Provaset does not know this form", clean(text, 80))
}
