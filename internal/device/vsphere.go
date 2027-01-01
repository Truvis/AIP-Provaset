package device

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"provaset/internal/model"
	"provaset/internal/scheme"
)

// VMware vCenter Server and ESXi tell their version without a login. The first call that
// every client makes, RetrieveServiceContent, needs only the right System.Anonymous:
//
//	https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html
//	https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.AboutInfo.html
//
// It is one POST, and the maker defines it as a read. Nothing else is ever asked here.
//
// Who answers is not known without a login. So the version is a full answer only when a
// person has approved the certificate. Without that nothing is called "not affected", and
// what the version has is "possible".
var vsphereWay = Way{
	Prefix: "api+vsphere://", Transport: model.TransportAPI,
	Check: func(text string) error { _, err := parseTarget(text, "api+vsphere", false, "443"); return err },
	Uses:  Uses{Certificate: true},
	Read:  readVSphere,
}

// serviceContent is the question. The path and the form of the header are those of the
// maker's own client: https://github.com/vmware/govmomi/blob/v0.56.2/vim25/client.go and
// vim25/soap/client.go. It says the newest version of the interface to old servers too.
var serviceContent = question{
	method: "POST", path: "/sdk", kind: `text/xml; charset="utf-8"`,
	header: map[string]string{"SOAPAction": "urn:vim25/9.1.0.0"},
	body: `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body>` +
		`<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>` +
		`</Body></Envelope>`,
}

// aboutInfo has the fields that are used. The others, among them the id of the
// installation, are not taken.
type aboutInfo struct {
	Version       string `xml:"version"`       // "8.0.3", up to 6.7 without the update: "6.7.0"
	Build         string `xml:"build"`         // "24262322"
	ProductLineID string `xml:"productLineId"` // "vpx" for vCenter, "embeddedEsx", "esx" or "esxio" for ESXi
	APIType       string `xml:"apiType"`       // "VirtualCenter" or "HostAgent"
}

func readVSphere(ctx context.Context, text string, o Options) (*model.Facts, error) {
	to, err := parseTarget(text, "api+vsphere", false, "443")
	if err != nil {
		return nil, err
	}
	access, err := o.access(text)
	if err != nil {
		return nil, err
	}
	w := openWeb(to, access, o)
	defer w.close()
	a, err := w.ask(ctx, serviceContent, nil)
	if err != nil {
		return nil, err
	}
	if a.status != 200 && a.status != 500 { // SOAP sends its refusals with 500
		return nil, fmt.Errorf("the device has no vSphere interface: it answered with status %d", a.status)
	}
	about, err := parseAbout(a.body)
	if err != nil {
		return nil, err
	}
	r, err := about.device()
	if err != nil {
		return nil, err
	}
	if !w.approved {
		fmt.Fprintf(o.Warn, "warning: nobody has approved the certificate of %s. Its key is %s. What was read there is only possible, and nothing is called \"not affected\".\n", to.id("443"), w.pin)
	}
	return r.facts(to.id("443"), model.TransportAPI, model.ReadAPI, w.approved)
}

var errNoAbout = errors.New("the answer of the vSphere interface has another form than its documentation says")

func parseAbout(body []byte) (aboutInfo, error) {
	var envelope struct {
		Body struct {
			Response *struct {
				Value struct {
					About *aboutInfo `xml:"about"`
				} `xml:"returnval"`
			} `xml:"RetrieveServiceContentResponse"`
			Fault *struct{} `xml:"Fault"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(body, &envelope); err != nil {
		return aboutInfo{}, errNoAbout
	}
	if envelope.Body.Fault != nil {
		return aboutInfo{}, errors.New("the vSphere interface refused the question about its version")
	}
	if envelope.Body.Response == nil || envelope.Body.Response.Value.About == nil {
		return aboutInfo{}, errNoAbout
	}
	return *envelope.Body.Response.Value.About, nil
}

var (
	// The documentation of the field: "Dot-separated product version string. For example,
	// "10.0.2.0"". Version 9 has a fourth number in its name, and the rows have three.
	vsphereVersion = regexp.MustCompile(`^([0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})(?:\.[0-9]{1,5})?$`)
	vsphereBuild   = regexp.MustCompile(`^(?:[0-9.]+-)?([0-9]{5,10})$`)
)

// device makes the device out of the answer. The update of the release counts before the
// build, because 8.0 Update 1e has a higher build than 8.0 Update 2d: the scheme compares
// "8.0.1-24005165" and "8.0.2-23929136" in this order.
func (a aboutInfo) device() (r reading, err error) {
	switch line := strings.TrimSpace(a.ProductLineID); {
	case line == "vpx" && a.APIType == "VirtualCenter":
		r.system = "vcenter"
	case (line == "embeddedEsx" || line == "esx" || line == "esxio") && a.APIType == "HostAgent":
		r.system = "esxi"
	default:
		return r, fmt.Errorf("the vSphere interface belongs to a product that Provaset does not know: %q", clean(line, 40))
	}
	number, build := vsphereVersion.FindStringSubmatch(strings.TrimSpace(a.Version)), vsphereBuild.FindStringSubmatch(strings.TrimSpace(a.Build))
	if number == nil || build == nil {
		r.why = fmt.Sprintf("the device calls its version %q and its build %q, and that is no version of VMware", clean(a.Version, 40), clean(a.Build, 40))
		return r, nil
	}
	r.version, r.said, r.build = number[1]+"-"+build[1], number[1], build[1]
	return r, nil
}

// fits checks that a version has the form of the rows of its system. What does not fit is
// not known, and never the nearest version that would.
func fits(schemeName, version string) bool {
	s, ok := scheme.Get(schemeName)
	if !ok {
		return false
	}
	_, ok = s.Parse(version)
	return ok
}
