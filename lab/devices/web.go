package main

import (
	"encoding/hex"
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

// playWeb plays the two devices that need a password, with the answers of their documentation.
func playWeb(m machine) (*played, error) {
	password := hex.EncodeToString(random(16))
	in := func(r *http.Request) bool {
		user, given, ok := r.BasicAuth()
		return ok && user == "provaset" && given == password
	}
	var p *played
	switch m.System {
	case "ivanti-epmm":
		p = serve("api+epmm", "provaset@", func(w http.ResponseWriter, r *http.Request) {
			if !in(r) || r.URL.Path != "/api/v2/ping" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"results":{"apiVersion":2,"vspVersion":"VSP %s Build 1 "}}`, m.Version)
		})
	case "fmc":
		token := hex.EncodeToString(random(16))
		p = serve("api+fmc", "provaset@", func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/fmc_platform/v1/auth/generatetoken" && r.Method == "POST" && in(r):
				w.Header().Set("X-auth-access-token", token)
				w.WriteHeader(http.StatusNoContent)
			case r.URL.Path == "/api/fmc_platform/v1/info/serverversion" && r.Header.Get("X-auth-access-token") == token:
				fmt.Fprintf(w, `{"items":[{"serverVersion":"%s (build 1)","type":"ServerVersion"}]}`, m.Version)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		})
	default:
		return nil, nil
	}
	p.access = append(p.access, "password_file: password-{n}")
	p.files = map[string]string{"password-{n}": password}
	return p, nil
}
