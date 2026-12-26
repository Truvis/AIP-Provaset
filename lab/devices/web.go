package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"

	"provaset/internal/device"
)

// serve starts a device with an interface over HTTPS and a certificate of its own.
func serve(scheme, user string, answer http.HandlerFunc) *played {
	s := httptest.NewUnstartedServer(answer)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	return &played{
		target: scheme + "://" + user + strings.TrimPrefix(s.URL, "https://"),
		access: []string{"certificate: " + device.KeyPin(s.Certificate())},
	}
}

func playVSphere(m machine) (*played, error) {
	name, line, kind := "VMware vCenter Server", "vpx", "VirtualCenter"
	switch m.System {
	case "vcenter":
	case "esxi":
		name, line, kind = "VMware ESXi", "embeddedEsx", "HostAgent"
	default:
		return nil, nil
	}
	version, build, _ := strings.Cut(m.Version, "-")
	return serve("api+vsphere", "", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>`+
			`<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about><name>%s</name><version>%s</version><build>%s</build><productLineId>%s</productLineId><apiType>%s</apiType></about></returnval></RetrieveServiceContentResponse>`+
			`</soapenv:Body></soapenv:Envelope>`, name, version, build, line, kind)
	}), nil
}
