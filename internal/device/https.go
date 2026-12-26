package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"provaset/internal/model"
)

// Devices that tell their version over an interface of their maker, after a login. Both of
// them offer no key, no client certificate and no token that a person could make ahead:
// what remains is a password (docs/PLATFORMS.md section 3.1). So it is sent once per scan,
// only to a device whose certificate a person has approved, and every device has its own.
//
// Ivanti Connect Secure and Policy Secure, SMA 1000 and QNAP offer SNMPv3, which sends no
// secret at all. They are asked there (snmptable.go), and no password is ever stored for one.

// webSystem is one of these devices.
type webSystem struct {
	// steps are the questions in their order. The login goes with the first one. When token
	// names a header, the answer to the first one has a token there, which the later ones
	// carry in the place of the password.
	steps []question
	token string
	read  func(body []byte) (reading, error)
}

var webWays = map[string]webSystem{
	// Endpoint Manager Mobile, formerly MobileIron Core. "Get V2 API status", any admin role:
	// https://help.ivanti.com/mi/help/en_us/CORE/11.x/api2/APIv2/APIv2Ping.htm
	"api+epmm": {
		steps: []question{{method: "GET", path: "/api/v2/ping", header: jsonOnly}},
		read:  readEPMM,
	},
	// Secure Firewall Management Center. The login is a POST without a body that gives a
	// token for 30 minutes, and the version is a GET:
	// https://cisco.com/c/en/us/support/docs/security/firepower-ngfw/217884-verify-firepower-software-versions.pdf
	// https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/215918-how-to-generate-authentication-token-for.html
	"api+fmc": {
		steps: []question{
			{method: "POST", path: "/api/fmc_platform/v1/auth/generatetoken", header: jsonOnly},
			{method: "GET", path: "/api/fmc_platform/v1/info/serverversion", header: jsonOnly},
		},
		token: "X-auth-access-token",
		read:  readFMC,
	},
}

var jsonOnly = map[string]string{"Accept": "application/json"}

// webWay makes the entry of the table.
func webWay(scheme string) Way {
	return Way{
		Prefix: scheme + "://", Transport: model.TransportAPI,
		Check: func(text string) error { _, err := parseTarget(text, scheme, true, "443"); return err },
		Uses:  Uses{Certificate: true, Password: true},
		Read: func(ctx context.Context, text string, o Options) (*model.Facts, error) {
			return readWeb(ctx, text, scheme, webWays[scheme], o)
		},
	}
}

func readWeb(ctx context.Context, text, scheme string, s webSystem, o Options) (*model.Facts, error) {
	to, err := parseTarget(text, scheme, true, "443")
	if err != nil {
		return nil, err
	}
	access, err := o.access(text)
	if err != nil {
		return nil, err
	}
	w := openWeb(to, access, o)
	defer w.close()
	if err := w.needApproval(ctx); err != nil {
		return nil, err
	}
	login, err := w.password()
	if err != nil {
		return nil, err
	}
	var got *answer
	for i, q := range s.steps {
		if got, err = w.ask(ctx, q, login); err != nil {
			return nil, err
		}
		switch {
		case got.status == http.StatusUnauthorized && i == 0:
			return nil, fmt.Errorf("%w. It is not tried again in this scan", ErrRefused)
		case got.status == http.StatusUnauthorized, got.status == http.StatusForbidden:
			return nil, errors.New("the account may not ask for the version. Its role needs the right to use the interface")
		case got.status < 200 || got.status > 299:
			return nil, fmt.Errorf("the device answered %s with status %d", q.path, got.status)
		}
		if i == 0 && s.token != "" {
			token := got.header.Get(s.token)
			if token == "" || len(token) > 4096 {
				return nil, errors.New("the device took the login and gave no token")
			}
			login = func(r *http.Request) { r.Header.Set(s.token, token) }
		}
	}
	r, err := s.read(got.body)
	if err != nil {
		return nil, err
	}
	return r.facts(to.id("443"), model.TransportAPI, model.ReadAPI, w.approved)
}

var (
	errOtherJSON   = errors.New("the answer has another form than the documentation says")
	errOtherAnswer = errors.New("the answer to the command has another form than the documentation says. Perhaps the device is another one than the target says")
)

// "VSP 8.0.0.0 Build 1 " is the example of the documentation.
var epmmVersion = regexp.MustCompile(`^(?:VSP )?([0-9]{1,2}(?:\.[0-9]{1,3}){2,3})(?: Build ([0-9]{1,6}))?$`)

func readEPMM(body []byte) (reading, error) {
	var a struct {
		Results struct {
			Version *string `json:"vspVersion"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &a); err != nil || a.Results.Version == nil {
		return reading{}, errOtherJSON
	}
	r := reading{system: "ivanti-epmm", noHotfixes: "a repair of EPMM can be a file that leaves the version as it was, and the interface does not tell it"}
	text := strings.TrimSpace(*a.Results.Version)
	if m := match(epmmVersion, text); m != nil {
		r.version, r.build = m[1], m[2]
	} else {
		r.why = unreadable(text)
	}
	return r, nil
}

// "7.1.0 (build 90)" is the example of the document of Cisco. Newer releases have
// "latestHotfix" beside it, as the schema of the cloud edition shows:
// https://developer.cisco.com/docs/cisco-security-cloud-control-firewall-manager/get-all-server-version/
var fmcVersion = regexp.MustCompile(`^([0-9]{1,2}(?:\.[0-9]{1,3}){1,3}) \(build ([0-9]{1,6})\)$`)

func readFMC(body []byte) (reading, error) {
	var a struct {
		Items []struct {
			Version string  `json:"serverVersion"`
			Hotfix  *string `json:"latestHotfix"`
			Model   string  `json:"model"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &a); err != nil || len(a.Items) != 1 {
		return reading{}, errOtherJSON
	}
	one := a.Items[0]
	r := reading{system: "fmc", model: one.Model, noHotfixes: "this release does not tell its hotfixes"}
	if one.Hotfix != nil && *one.Hotfix != "" {
		// Only the latest one is told. An earlier one can be there too, so the list is not known.
		r.noHotfixes = fmt.Sprintf("the device names only the latest hotfix: %q", clean(*one.Hotfix, 80))
	}
	if m := match(fmcVersion, strings.TrimSpace(one.Version)); m != nil {
		r.version, r.build = m[1], m[2]
	} else {
		r.why = unreadable(one.Version)
	}
	return r, nil
}
