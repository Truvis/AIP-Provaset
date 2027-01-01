package device

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"

	"provaset/internal/model"
)

// What a home router, a camera or a storage box tells everybody in its network about
// itself: the description of UPnP (docs/ATTACKED_FIRST.md, step model-1).
//
// It has the name of the model and no version that decides anything. So this way finds no
// flaw. It answers one question: is this a model that its maker has given up
// (content/retired.json)? Nobody can approve who answers, so the line stays "potential".
//
// One question by UDP to port 1900 of the one device (UPnP Device Architecture 2.0,
// sections 1.3.2 and 1.3.3, the search sent to one address), and one GET for the page that
// the answer names (section 2.1),
// https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf.
// That page is the only address in this package that comes from an answer. It is asked only
// when it lies on the same address as the device itself, and nothing in it is followed.
//
// Many devices hear only the question to all of their network, which this way never sends:
// it asks the one device that a person named. For them the target can have the page itself,
// "upnp://192.0.2.1:49152/rootDesc.xml", and then nothing is searched.
var upnpWay = Way{
	Prefix: "upnp://", Transport: model.TransportAPI,
	Check: func(text string) error { _, _, err := upnpTarget(text); return err },
	Read:  readUPnP,
}

var upnpPath = regexp.MustCompile(`^(upnp://[^/]+)(/[A-Za-z0-9._/-]{1,200})$`)

// upnpTarget reads the target. path is "" when the page has to be searched.
func upnpTarget(text string) (to target, path string, err error) {
	if m := upnpPath.FindStringSubmatch(text); m != nil {
		to, err = parseTarget(m[1], "upnp", false, "80")
		return to, m[2], err
	}
	to, err = parseTarget(text, "upnp", false, "1900")
	return to, "", err
}

const (
	upnpTime    = 20 * time.Second
	upnpWait    = 3 * time.Second // for an answer to one of the two questions
	upnpBytes   = 64 << 10        // of a description
	upnpAnswers = 8               // datagrams that are looked at
)

func readUPnP(ctx context.Context, text string, o Options) (*model.Facts, error) {
	ctx, cancel := context.WithTimeout(ctx, upnpTime)
	defer cancel()
	to, path, err := upnpTarget(text)
	if err != nil {
		return nil, err
	}
	page, host, usual := &url.URL{Scheme: "http", Host: to.hostPort(), Path: path}, to.host, "80"
	if path == "" {
		usual = "1900"
		if page, host, err = searchUPnP(ctx, to, o); err != nil {
			return nil, err
		}
	}
	d, err := describe(ctx, page, host, o)
	if err != nil {
		return nil, err
	}
	name := clean(d.ModelName, 100)
	if name == "" {
		return nil, errors.New("the device announces itself and names no model")
	}
	fact := model.DeviceFact{Vendor: clean(d.Manufacturer, 100), System: "announced", Model: name, Read: model.ReadAnnounce}
	if strings.Contains(d.DeviceType, ":InternetGatewayDevice:") {
		fact.Kind = "network"
	}
	f := &model.Facts{Target: &model.TargetInfo{ID: to.id(usual), Transport: model.TransportAPI, CollectedAt: now().UTC().Truncate(second)}}
	f.SetDevice(fact, "")
	f.OS.PrettyName = strings.TrimSpace(fact.Vendor + " " + name)
	f.AddUnknown("device.version", "the device announces its model to everybody, and no version that decides a flaw")
	return f, nil
}

// searchUPnP asks the device where its description lies. It returns the page and the
// address that the device was asked at.
func searchUPnP(ctx context.Context, to target, o Options) (*url.URL, string, error) {
	conn, err := o.dial(ctx, "udp", to.hostPort())
	if err != nil {
		return nil, "", errors.New(clean(err.Error(), 300))
	}
	defer conn.Close()
	at, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return nil, "", errors.New("the address of the device is not known")
	}
	question := "M-SEARCH * HTTP/1.1\r\nHOST: " + to.hostPort() + "\r\nMAN: \"ssdp:discover\"\r\nST: upnp:rootdevice\r\nUSER-AGENT: provaset/" + model.EngineVersion + " UPnP/2.0 provaset/" + model.EngineVersion + "\r\n\r\n"
	wrong, b := error(nil), make([]byte, 2048)
	for range 2 { // a datagram can get lost
		if _, err := io.WriteString(conn, question); err != nil {
			break
		}
		conn.SetReadDeadline(earlier(ctx, upnpWait))
		for range upnpAnswers {
			n, err := conn.Read(b)
			if err != nil {
				break
			}
			page, err := descriptionPage(b[:n], at.IP)
			if err == nil {
				return page, at.IP.String(), nil
			}
			wrong = err
		}
		if wrong != nil || ctx.Err() != nil {
			break
		}
	}
	if wrong != nil {
		return nil, "", wrong
	}
	return nil, "", errors.New("the device does not answer to the search of UPnP. That is usual, and says nothing about it. A target can name the page itself, as upnp://192.0.2.1:49152/rootDesc.xml")
}

func earlier(ctx context.Context, wait time.Duration) time.Time {
	at := time.Now().Add(wait)
	if end, ok := ctx.Deadline(); ok && end.Before(at) {
		return end
	}
	return at
}

// descriptionPage takes the page out of one answer. Any other host than the device itself
// is refused: an answer must not send the scanner anywhere.
func descriptionPage(answer []byte, host net.IP) (*url.URL, error) {
	in := textproto.NewReader(bufio.NewReader(bytes.NewReader(answer)))
	first, err := in.ReadLine()
	if err != nil || !strings.HasPrefix(first, "HTTP/1.") || !strings.Contains(first, " 200") {
		return nil, errors.New("the answer to the search of UPnP has another form")
	}
	header, err := in.ReadMIMEHeader()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errors.New("the answer to the search of UPnP has another form")
	}
	page, err := url.Parse(header.Get("Location"))
	if err != nil || page.Scheme != "http" || page.User != nil || page.Host == "" || len(page.RequestURI()) > 500 {
		return nil, errors.New("the device names no page with its description that can be asked")
	}
	if ip := net.ParseIP(page.Hostname()); ip == nil || !ip.Equal(host) {
		return nil, errors.New("the device names a page on another address. It was not asked")
	}
	return page, nil
}

// description is what counts of the page: UPnP Device Architecture 2.0, section 2.3.
type description struct {
	DeviceType   string `xml:"device>deviceType"`
	Manufacturer string `xml:"device>manufacturer"`
	ModelName    string `xml:"device>modelName"`
}

func describe(ctx context.Context, page *url.URL, host string, o Options) (*description, error) {
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				port := page.Port()
				if port == "" {
					port = "80"
				}
				return o.dial(ctx, network, net.JoinHostPort(host, port))
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page.String(), nil)
	if err != nil {
		return nil, errors.New("the device names no page with its description that can be asked")
	}
	req.Header.Set("User-Agent", "provaset/"+model.EngineVersion)
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("the page with the description of the device does not answer in time or breaks off")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the page with the description of the device answers with the status %d", res.StatusCode)
	}
	text, err := io.ReadAll(io.LimitReader(res.Body, upnpBytes+1))
	switch {
	case err != nil:
		return nil, errors.New("the page with the description of the device does not answer in time or breaks off")
	case len(text) > upnpBytes:
		return nil, fmt.Errorf("the description of the device is longer than %d bytes", upnpBytes)
	}
	var d description
	if err := xml.Unmarshal(text, &d); err != nil {
		return nil, errors.New("the description of the device is not in the form of UPnP")
	}
	return &d, nil
}
