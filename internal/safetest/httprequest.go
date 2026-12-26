package safetest

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"provaset/internal/model"
)

// Page is the word of SafeRequest.VersionFrom for the text of the page.
const Page = "page"

// versionHeaders are the headers in which a program tells its version. Others can
// hold a session, an address or a name and are never read.
var versionHeaders = []string{"Server", "X-Powered-By", "X-Generator", "X-OWA-Version", "X-Jenkins"}

// pathProblem says why a path is not sent, "" when it is one of the list Pages. A GET
// should never start anything, and some devices do it all the same: /relay/0/toggle,
// /set/factory, /door/open. No list of forbidden words knows them all, so there is a
// list of allowed pages.
func pathProblem(path string) string {
	for _, p := range Pages() {
		if p.Path == path {
			return ""
		}
	}
	return fmt.Sprintf("the page %q is not on the list of pages that may be asked for", clean(path, maxName))
}

// hostHeader names the server as an ordinary client does: without the usual port, which
// some servers would take for the name of another one.
func hostHeader(service, host string, port int) string {
	whole := net.JoinHostPort(host, strconv.Itoa(port))
	if service == ServiceHTTP && port == 80 || service == ServiceHTTPS && port == 443 {
		return strings.TrimSuffix(whole, ":"+strconv.Itoa(port))
	}
	return whole
}

// askHTTP asks for one page.
func askHTTP(ctx context.Context, w *wire, ask model.SafeRequest, service, host string, port int) (Answer, error) {
	if why := pathProblem(ask.Path); why != "" || ask.Method != "GET" && ask.Method != "HEAD" && ask.Method != "OPTIONS" {
		return nil, fmt.Errorf("%w: %s", ErrUnsafe, why)
	}
	used := false
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if used { // the library would try again after a cut connection
					return nil, fmt.Errorf("a question has one connection")
				}
				used = true
				return w, nil
			},
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
			// The certificate is not proven. No secret goes out, and an answer that
			// somebody on the way has changed can only add a finding.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, SessionTicketsDisabled: true},
		},
	}
	u := &url.URL{Scheme: service, Host: hostHeader(service, host, port), Path: ask.Path}
	req, err := http.NewRequestWithContext(ctx, ask.Method, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	req.Header.Set("User-Agent", "provaset/"+model.EngineVersion)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, noAnswer(err)
	}
	defer resp.Body.Close()
	out := Answer{"status": {Text: strconv.Itoa(resp.StatusCode)}}
	if values := resp.Header.Values("Allow"); len(values) > 0 {
		list := []string{}
		for _, name := range strings.Split(strings.Join(values, ","), ",") {
			if name = strings.ToUpper(strings.TrimSpace(name)); name != "" && len(list) < maxListed {
				list = append(list, clean(name, maxName))
			}
		}
		out["allow"] = Value{List: list}
	}
	if ask.Version == "" {
		return out, nil
	}
	re, err := regexp.Compile(ask.Version)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	var texts []string
	if ask.VersionFrom == Page {
		page, _ := io.ReadAll(io.LimitReader(resp.Body, MaxRead)) // a page that is cut is read as far as it goes
		texts = []string{string(page)}
	} else {
		texts = resp.Header.Values(ask.VersionFrom)
	}
	for _, text := range texts {
		if found := re.FindStringSubmatch(text); len(found) > 1 {
			out.version(found[1]) // the one thing of a page that is kept
			break
		}
	}
	return out, nil
}
