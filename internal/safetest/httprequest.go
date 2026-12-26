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

var pathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,100}$`)

// startingWords must not stand in a path. A GET should never start anything, and
// some devices do it all the same.
var startingWords = regexp.MustCompile(`(?i)(?:log-?(?:out|off)|shut-?down|re-?(?:boot|start|set|load|move)|power|stop|kill|delete|erase|format|purge|flush|clear|install|up(?:load|grade|date)|exec|cmd|shell|cgi-bin|eval|run|debug|heapdump|dump|backup|export|passwd|password|shadow|secret|token|session|private|credential|admin-ajax)`)

// pathProblem says why a path is not sent, "" when it is a plain one.
func pathProblem(path string) string {
	switch {
	case !pathRe.MatchString(path):
		return "a path has at most 100 letters, digits, dots, dashes and slashes, and no query"
	case strings.Contains(path, "//"), strings.Contains(path, "/."), strings.Contains(path, ".."):
		return "a path has no empty part and none that begins with a dot"
	case startingWords.MatchString(path):
		return fmt.Sprintf("the word %q can start something or open something private on a device", startingWords.FindString(path))
	}
	return ""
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
	u := &url.URL{Scheme: service, Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: ask.Path}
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
