package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"provaset/internal/model"
)

// traced writes down every request that goes through a transport, the redirects
// that are followed too. Without a log it is the transport itself.
func traced(next http.RoundTripper, log *model.Tracer) http.RoundTripper {
	if !log.On(model.TraceNormal) {
		return next
	}
	if next == nil {
		next = http.DefaultTransport
	}
	return &tripper{next, log}
}

type tripper struct {
	next http.RoundTripper
	log  *model.Tracer
}

// maxHeaderNames is how many names of headers one line has. A server decides how
// many it sends.
const maxHeaderNames = 40

func (t *tripper) RoundTrip(req *http.Request) (*http.Response, error) {
	begin := time.Now()
	resp, err := t.next.RoundTrip(req)
	// The path without what follows it: a redirect of a server can have a session
	// in its query.
	e := model.TraceEvent{Stage: model.StageAsk, Event: model.TraceRequest, Result: model.TraceOK, Method: req.Method, Addr: req.URL.Host, Path: plainPath(req.URL.Path)}
	if err != nil {
		e.Result, e.Why = model.TraceFailed, whyNot(err)
		if e.Why == model.WhyTimeout {
			e.Result = model.TraceTimeout
		}
		t.log.Add(model.TraceNormal, begin, e)
		return resp, err
	}
	e.Status = resp.StatusCode
	names := slices.Sorted(maps.Keys(resp.Header))
	e.Count = len(names)
	e.Headers = names[:min(len(names), maxHeaderNames)]
	if resp.TLS != nil {
		e.TLS = tls.VersionName(resp.TLS.Version)
	}
	t.log.Add(model.TraceNormal, begin, e)
	return resp, err
}

// CloseIdleConnections passes the call of http.Client on.
func (t *tripper) CloseIdleConnections() {
	if c, ok := t.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// plainPath cuts a path at the first character that begins parameters. Some
// servers put a session behind a semicolon.
func plainPath(p string) string {
	for i := 0; i < len(p); i++ {
		if p[i] == ';' || p[i] == '?' || p[i] == '#' || p[i] == '=' {
			return p[:i]
		}
	}
	return p
}

// whyNot says why a request had no answer, as a word of the closed list.
func whyNot(err error) string {
	var own interface{ TraceWhy() string }
	var late interface{ Timeout() bool }
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var check *tls.CertificateVerificationError
	switch {
	case errors.As(err, &own) && own.TraceWhy() != "":
		return own.TraceWhy()
	case errors.As(err, &check), errors.As(err, &unknown), errors.As(err, &name), errors.As(err, &invalid):
		return model.WhyCertificate
	case errors.Is(err, context.Canceled):
		return model.WhyCancelled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &late) && late.Timeout():
		return model.WhyTimeout
	}
	return model.WhyNoAnswer
}

// traceProbe writes down what a probe made of an answer: the header by its name
// and the version that it was compared with, never the rest of the value.
func (r *runner) traceProbe(det string, pl plan, resp *response, in, out *hit, err error) {
	if !r.log.On(model.TraceNormal) {
		return
	}
	e := model.TraceEvent{Stage: model.StageDecide, Event: model.TraceProbe, Detection: det, ID: pl.probe.ID, Headers: []string{pl.header}, Msg: resp.trace.stopped}
	switch {
	case err != nil:
		e.Result, e.Why = model.TraceUnknown, model.WhyNotCompared
	case in != nil:
		e.Result, e.Have = model.TraceTrue, in.version
	case out != nil:
		e.Result, e.Have = model.TraceFalse, out.version
	default:
		e.Result, e.Why = model.TraceAbsent, model.WhyNoVersion
	}
	if a := pl.probe.Affected; a != nil && e.Have != "" {
		e.Fixed, e.From = a.Fixed, a.Introduced
	}
	r.log.Add(model.TraceNormal, time.Now(), e)
}
