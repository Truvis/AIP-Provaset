package device

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"provaset/internal/model"
)

// page is a device with an interface over HTTPS that plays written answers.
type page struct {
	*httptest.Server
	conns atomic.Int32
	mu    sync.Mutex
	asked []string // method, path and body
	heads []http.Header
}

func (p *page) at(scheme string) string {
	return scheme + "://" + strings.TrimPrefix(p.URL, "https://")
}
func (p *page) pin() string { return KeyPin(p.Certificate()) }
func (p *page) seen() ([]string, []http.Header) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked, p.heads
}

func serve(t *testing.T, answer http.HandlerFunc, change ...func(*httptest.Server)) *page {
	t.Helper()
	p := &page{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.asked, p.heads = append(p.asked, r.Method+" "+r.URL.RequestURI()+" "+string(body)), append(p.heads, r.Header.Clone())
		p.mu.Unlock()
		answer(w, r)
	}))
	p.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			p.conns.Add(1)
		}
	}
	for _, c := range change {
		c(p.Server)
	}
	p.StartTLS()
	t.Cleanup(p.Close)
	return p
}

// about is the answer of RetrieveServiceContent, in the form of the simulator of VMware and
// of the type definition of the maker (vsphere.go has the address).
func about(name, version, build, line, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder type="Folder">group-d1</rootFolder>
<about><name>%s</name><fullName>%s %s build-%s</fullName><vendor>VMware, Inc.</vendor><version>%s</version><build>%s</build>
<localeVersion>INTL</localeVersion><localeBuild>000</localeBuild><osType>linux-x64</osType><productLineId>%s</productLineId><apiType>%s</apiType>
<apiVersion>8.0.3.0</apiVersion><instanceUuid>PVS-MARKER-7431-of-the-installation</instanceUuid></about></returnval></RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>`,
			name, name, version, build, version, build, line, kind)
	}
}

func vcenter(version, build string) http.HandlerFunc {
	return about("VMware vCenter Server", version, build, "vpx", "VirtualCenter")
}

func readPage(ctx context.Context, t *testing.T, target string, access Access) (*model.Facts, string, error) {
	t.Helper()
	var warnings bytes.Buffer
	f, err := Read(ctx, target, Options{Warn: &warnings, Access: func(string) (Access, error) { return access, nil }})
	return f, warnings.String(), err
}

func TestVSphere(t *testing.T) {
	const esx = "VMware ESXi"
	for _, c := range []struct {
		name, title, version, build, line, kind string
		system, want                            string
	}{
		// The numbers are those of the release notes of the maker (docs/research/attacked/device.md
		// section 4). 8.0 Update 1e is a later build than 8.0 Update 2d.
		{"vCenter 8.0 U1e", "VMware vCenter Server", "8.0.1", "24005165", "vpx", "VirtualCenter", "vcenter", "8.0.1-24005165"},
		{"vCenter 8.0 U2d", "VMware vCenter Server", "8.0.2", "23929136", "vpx", "VirtualCenter", "vcenter", "8.0.2-23929136"},
		{"vCenter 7.0 U1c, the build of the server and not of the file", "VMware vCenter Server", "7.0.1", "17327586", "vpx", "VirtualCenter", "vcenter", "7.0.1-17327586"},
		{"vCenter 6.7 U3, which tells no update", "VMware vCenter Server", "6.7.0", "19832247", "vpx", "VirtualCenter", "vcenter", "6.7.0-19832247"},
		{"a version of four numbers", "VMware vCenter Server", "9.0.2.0", "25595025", "vpx", "VirtualCenter", "vcenter", "9.0.2-25595025"},
		{"ESXi 8.0 U3e", esx, "8.0.3", "24674464", "embeddedEsx", "HostAgent", "esxi", "8.0.3-24674464"},
		{"ESX on a card", esx, "8.0.3", "24674464", "esxio", "HostAgent", "esxi", "8.0.3-24674464"},
		{"a build with its version in front", esx, "8.0.3", "8.0.3-24674464", "embeddedEsx", "HostAgent", "esxi", "8.0.3-24674464"},
		{"6.7.3, which nobody ships", "VMware vCenter Server", "6.7.3", "19832247", "vpx", "VirtualCenter", "vcenter", ""},
		{"words in the place of numbers", "VMware vCenter Server", "8.0 U3b", "24262322", "vpx", "VirtualCenter", "vcenter", ""},
		{"no build", "VMware vCenter Server", "8.0.3", "", "vpx", "VirtualCenter", "vcenter", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := serve(t, about(c.title, c.version, c.build, c.line, c.kind))
			f, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{Keys: []string{p.pin()}})
			if err != nil {
				t.Fatal(err)
			}
			if f.Device.System != c.system || f.OS.VersionID != c.want || !f.Device.Approved || (c.want == "") != f.IsUnknown("device.version") {
				t.Errorf("%+v, version %q, unknown %v", f.Device, f.OS.VersionID, f.Unknown)
			}
			if text := dump(t, f); strings.Contains(text, "MARKER") {
				t.Errorf("the id of the installation came through: %s", text)
			}
			asked, heads := p.seen()
			if len(asked) != 1 || !strings.HasPrefix(asked[0], "POST /sdk ") || !strings.Contains(asked[0], "RetrieveServiceContent") || heads[0].Get("Authorization") != "" || heads[0].Get("Cookie") != "" {
				t.Errorf("asked %q", asked)
			}
		})
	}
}

func TestWhoAnswers(t *testing.T) {
	good := vcenter("8.0.3", "24262322")
	t.Run("nobody has approved it", func(t *testing.T) {
		p := serve(t, good)
		f, warnings, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{})
		if err != nil || f.Device.Approved || f.Device.Trusted() || !strings.Contains(warnings, p.pin()) {
			t.Errorf("%v, %v, %q", f, err, warnings)
		}
	})
	t.Run("another certificate than the approved one", func(t *testing.T) {
		p := serve(t, good)
		f, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{Keys: []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}})
		var who *IdentityError
		if !errors.Is(err, ErrChanged) || !errors.As(err, &who) || who.Shown != p.pin() || f != nil {
			t.Errorf("%v, %v", f, err)
		}
		if asked, _ := p.seen(); len(asked) != 0 {
			t.Errorf("asked %q", asked)
		}
	})
	ca, leaf := authority(t, "127.0.0.1")
	with := func(c tls.Certificate) func(*httptest.Server) {
		return func(s *httptest.Server) { s.TLS = &tls.Config{Certificates: []tls.Certificate{c}} }
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	t.Run("a certificate of the approved authority", func(t *testing.T) {
		p := serve(t, good, with(leaf))
		if f, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{Authority: pool}); err != nil || !f.Device.Approved {
			t.Errorf("%v, %v", f, err)
		}
	})
	t.Run("the authority, for another name", func(t *testing.T) {
		other, wrong := authority(t, "10.9.9.9")
		pool := x509.NewCertPool()
		pool.AddCert(other)
		p := serve(t, good, with(wrong))
		if _, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{Authority: pool}); !errors.Is(err, ErrChanged) {
			t.Error(err)
		}
	})
	t.Run("another authority", func(t *testing.T) {
		_, wrong := authority(t, "127.0.0.1")
		p := serve(t, good, with(wrong))
		if _, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{Authority: pool}); !errors.Is(err, ErrChanged) {
			t.Error(err)
		}
	})
}

// authority makes a certificate authority and a certificate for one address.
func authority(t *testing.T, address string) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	sign := func(c, by *x509.Certificate, key, with *ecdsa.PrivateKey) *x509.Certificate {
		raw, err := x509.CreateCertificate(rand.Reader, c, by, &key.PublicKey, with)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca := sign(root, root, caKey, caKey)
	leaf := sign(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "device"}, NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(address)}}, ca, key, caKey)
	return ca, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
}

// Whatever a device sends in the place of an answer: an error with a clean text, in time.
func TestPagesThatLie(t *testing.T) {
	forever := func(w http.ResponseWriter, r *http.Request, piece string, wait time.Duration) {
		w.WriteHeader(200)
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, piece); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(wait)
		}
	}
	for _, c := range []struct {
		name   string
		answer http.HandlerFunc
		says   string
	}{
		{"an answer without an end", func(w http.ResponseWriter, r *http.Request) { forever(w, r, strings.Repeat("<a>", 10000), 0) }, "longer than"},
		{"one byte now and then", func(w http.ResponseWriter, r *http.Request) { forever(w, r, " ", 50*time.Millisecond) }, "did not answer"},
		{"a page for people", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html><body>Hello\x1b[2J</body>") }, "another form"},
		{"nothing", func(http.ResponseWriter, *http.Request) {}, "another form"},
		{"elements in elements", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat("<a>", 300000)) }, "another form"},
		{"a page that is not there", http.NotFound, "status 404"},
		{"another place", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://192.0.2.1/", 302) }, "status 302"},
		{"a refusal", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			io.WriteString(w, `<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><Fault><faultstring>PVS-MARKER-7431 `+"\x1b"+`</faultstring></Fault></Body></Envelope>`)
		}, "another form"},
		{"a refusal with a clean text", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			io.WriteString(w, `<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><Fault><faultstring>PVS-MARKER-7431</faultstring></Fault></Body></Envelope>`)
		}, "refused the question"},
		{"another product", about("VMware Server", "2.0.0", "116503", "gsx", "HostAgent"), "does not know"},
		{"the line of one product and the interface of the other", about("VMware vCenter Server", "8.0.3", "24262322", "vpx", "HostAgent"), "does not know"},
		{"it closes the connection", func(w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := serve(t, c.answer)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			f, _, err := readPage(ctx, t, p.at("api+vsphere"), Access{Keys: []string{p.pin()}})
			if err == nil || f != nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("%v, %v", f, err)
			}
			if text := err.Error(); strings.Contains(text, "MARKER") || strings.ContainsAny(text, "\x1b\n") || len(text) > 400 {
				t.Errorf("%q", text)
			}
			if asked, _ := p.seen(); len(asked) > webConns || int(p.conns.Load()) > webConns {
				t.Errorf("%d questions over %d connections", len(asked), p.conns.Load())
			}
		})
	}
	t.Run("no encryption of today", func(t *testing.T) {
		p := serve(t, vcenter("8.0.3", "24262322"), func(s *httptest.Server) {
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
		})
		if _, _, err := readPage(t.Context(), t, p.at("api+vsphere"), Access{}); err == nil {
			t.Error("TLS 1.1 was taken")
		}
	})
	t.Run("nobody is there", func(t *testing.T) {
		p := serve(t, vcenter("8.0.3", "24262322"))
		at := p.at("api+vsphere")
		p.Close()
		if _, _, err := readPage(t.Context(), t, at, Access{}); err == nil {
			t.Error("no error")
		}
	})
}

func TestTargets(t *testing.T) {
	good := []string{"api+vsphere://vc.example.org", "api+vsphere://10.0.0.1:8443", "api+vsphere://[2001:db8::1]:443", "snmp://provaset@10.0.0.1", "snmp://a@fw:1161"}
	bad := []string{"api+vsphere://", "api+vsphere://user@host", "api+vsphere://u:" + mark + "@host", "api+vsphere://host/sdk", "api+vsphere://host?x=" + mark, "api+vsphere://host:0", "api+vsphere://ho st",
		"snmp://10.0.0.1", "snmp://u:" + mark + "@10.0.0.1", "snmp://" + strings.Repeat("u", 65) + "@h", "snmp://u@h#" + mark, "snmp://u\x1b@h"}
	for _, s := range good {
		if err := CheckTarget(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := CheckTarget(s); err == nil || strings.Contains(err.Error(), mark) {
			t.Errorf("%s: %v", s, err)
		}
	}
	to, _ := parseTarget("snmp://provaset@fw", "snmp", true, "161")
	if to.id("161") != "fw" || to.hostPort() != "fw:161" {
		t.Errorf("%+v", to)
	}
}
