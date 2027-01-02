package device

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"provaset/internal/model"
)

// The form of the page is that of UPnP Device Architecture 2.0, section 2.3. No real
// router was asked: what it writes as its model is not known from one.
const routerPage = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>` + mark + `</friendlyName><manufacturer>D-Link Corporation</manufacturer><modelDescription>Router ` + mark + `</modelDescription>
<modelName> DIR-820L </modelName><modelNumber>1</modelNumber><serialNumber>` + mark + `</serialNumber><UDN>uuid:` + mark + `</UDN>
<presentationURL>http://` + mark + `.example/</presentationURL>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><modelName>MiniUPnPd</modelName></device></deviceList></device></root>`

// home plays a router: a page with its description and an answer to the search of UPnP.
// say gets the address of the page and returns the datagrams of an answer.
func home(t *testing.T, page http.HandlerFunc, say func(page string) []string) (target string, asked func() []string) {
	t.Helper()
	s := httptest.NewServer(page)
	t.Cleanup(s.Close)
	in, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	got := make(chan string, 20)
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := in.ReadFrom(b)
			if err != nil {
				return
			}
			got <- string(b[:n])
			for _, one := range say(s.URL + "/rootDesc.xml") {
				in.WriteTo([]byte(one), from)
			}
		}
	}()
	return "upnp://" + in.LocalAddr().String(), func() (out []string) {
		for len(got) > 0 {
			out = append(out, <-got)
		}
		return out
	}
}

func at(location string) []string {
	return []string{"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: upnp:rootdevice\r\nUSN: uuid:" + mark + "\r\nEXT:\r\nSERVER: Linux UPnP/1.0 " + mark + "\r\nLOCATION: " + location + "\r\n\r\n"}
}

func says(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, text) }
}

func TestAnnouncedModel(t *testing.T) {
	var method, path string
	target, asked := home(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		io.WriteString(w, routerPage)
	}, at)
	f, warnings, err := readPage(t.Context(), t, target, Access{})
	if err != nil {
		t.Fatal(err)
	}
	d := f.Device
	if d.Model != "DIR-820L" || d.Vendor != "D-Link Corporation" || d.Kind != "network" || d.Read != model.ReadAnnounce || d.Approved || d.Trusted() || f.OS.VersionID != "" || reason(f, "device.version") == "" {
		t.Errorf("%+v, version %q, unknown %v", d, f.OS.VersionID, f.Unknown)
	}
	if text := dump(t, f) + warnings; strings.Contains(text, mark) {
		t.Errorf("a marked text came through: %s", text)
	}
	if all := asked(); len(all) != 1 || !strings.HasPrefix(all[0], "M-SEARCH * HTTP/1.1\r\n") || method != "GET" || path != "/rootDesc.xml" {
		t.Errorf("asked %q, then %s %s", all, method, path)
	}
	// The page itself, for a device that hears only the question to its whole network.
	direct := httptest.NewServer(says(routerPage))
	defer direct.Close()
	if f, _, err := readPage(t.Context(), t, "upnp://"+strings.TrimPrefix(direct.URL, "http://")+"/upnp/rootDesc.xml", Access{}); err != nil || f.Device.Model != "DIR-820L" || f.Device.Approved {
		t.Errorf("%+v, %v", f, err)
	}
	for _, bad := range []string{"upnp://", "upnp://a:b@router", "upnp://router/a?b=c", "upnp://router/a b", "upnp://router/%2e%2e", "upnp:///rootDesc.xml", "upnp://router:0/a"} {
		if err := CheckTarget(bad); err == nil || strings.Contains(err.Error(), "a:b") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// An approval has nothing to approve here.
	if err := find(target).takes(&Access{HostKeys: []string{someHost}}); err == nil {
		t.Error("a host key was taken")
	}
}

func TestAnnouncementsThatLie(t *testing.T) {
	for name, c := range map[string]struct {
		page http.HandlerFunc
		say  func(string) []string
		want string
	}{
		"a page on another machine": {says(routerPage), func(string) []string { return at("http://192.0.2.7/rootDesc.xml") }, "another address"},
		"a page of a name":          {says(routerPage), func(p string) []string { return at(strings.Replace(p, "127.0.0.1", "localhost", 1)) }, "another address"},
		"a file":                    {says(routerPage), func(string) []string { return at("file:///etc/passwd") }, "no page"},
		"a page with a login":       {says(routerPage), func(p string) []string { return at(strings.Replace(p, "http://", "http://a:b@", 1)) }, "no page"},
		"no page":                   {says(routerPage), func(string) []string { return at("") }, "no page"},
		"something else":            {says(routerPage), func(string) []string { return []string{mark, "\x00\x01\x02"} }, "another form"},
		"a page that leads away": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://192.0.2.7/", http.StatusFound)
		}, at, "status 302"},
		"a page without an end": {func(w http.ResponseWriter, _ *http.Request) {
			for range 1 << 12 {
				if _, err := io.WriteString(w, strings.Repeat(mark, 100)); err != nil {
					return
				}
			}
		}, at, "longer than"},
		"no XML":        {says("<root><device><modelName>DIR-820L"), at, "not in the form"},
		"entities":      {says(`<!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><root><device><modelName>&b;</modelName></device></root>`), at, "not in the form"},
		"no model":      {says("<root><device><modelName> \x07 </modelName></device></root>"), at, ""},
		"no page there": {http.NotFound, at, "status 404"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target, _ := home(t, c.page, c.say)
			f, _, err := readPage(t.Context(), t, target, Access{})
			if err == nil || f != nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), mark) {
				t.Errorf("%v, %v", f, err)
			}
		})
	}
	t.Run("silence", func(t *testing.T) {
		t.Parallel()
		target, asked := home(t, says(routerPage), func(string) []string { return nil })
		start := time.Now()
		_, _, err := readPage(t.Context(), t, target, Access{})
		if all := asked(); err == nil || !strings.Contains(err.Error(), "does not answer") || len(all) != 2 || time.Since(start) > 10*time.Second {
			t.Errorf("%v after %s, asked %d times", err, time.Since(start), len(all))
		}
	})
	t.Run("one letter now and then", func(t *testing.T) {
		t.Parallel()
		target, _ := home(t, func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				fmt.Fprint(w, " ")
				w.(http.Flusher).Flush()
				time.Sleep(50 * time.Millisecond)
			}
		}, at)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if _, _, err := readPage(ctx, t, target, Access{}); err == nil || !strings.Contains(err.Error(), "in time") {
			t.Error(err)
		}
	})
	t.Run("characters of a terminal", func(t *testing.T) {
		t.Parallel()
		target, _ := home(t, says("<root><device><modelName>DIR&#x9b;31m-820L&#x202e;"+strings.Repeat("A", 500)+"</modelName></device></root>"), at)
		f, _, err := readPage(t.Context(), t, target, Access{})
		if err != nil || len([]rune(f.Device.Model)) > 104 || strings.ContainsAny(f.Device.Model, "\u009b\u202e") {
			t.Errorf("%+v, %v", f, err)
		}
	})
}
