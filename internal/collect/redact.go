package collect

import (
	"regexp"
	"strings"

	"provaset/internal/model"
)

// Redacted replaces a value that is likely to be a secret. The key or the
// directive stays in the fact, so a detection can still see that a value is
// set. It cannot see what the value is.
const Redacted = "<redacted>"

// urlPasswordRE matches the password of a URL with user information.
var urlPasswordRE = regexp.MustCompile(`(://[^/:@\s]+):[^/@\s]+@`)

// redactURLPassword removes the password from "scheme://user:password@host".
func redactURLPassword(s string) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlPasswordRE.ReplaceAllString(s, "${1}:"+Redacted+"@")
}

// nginxHeaderDirectives set a request or response header, or a parameter
// passed to a backend, from "name value".
var nginxHeaderDirectives = map[string]bool{
	"proxy_set_header": true, "grpc_set_header": true, "add_header": true, "add_trailer": true,
	"fastcgi_param": true, "uwsgi_param": true, "scgi_param": true, "more_set_headers": true,
	"more_set_input_headers": true, "set": true,
}

// nginxSecretDirectives carry a secret as their whole argument list.
var nginxSecretDirectives = map[string]bool{
	"secure_link_secret": true, "secure_link_md5": true, "auth_jwt_key": true,
	"ssl_session_ticket_key_value": true,
}

// secretWords mark a header, parameter or variable name as carrying a
// credential.
var secretWords = []string{
	"auth", "cookie", "token", "secret", "pass", "pwd", "credential", "private", "session",
}

// namesSecret is wider than model.SecretKey: it matches anywhere in the name.
// A header or a backend parameter is rarely what a condition looks at, so a
// value too many is no loss.
func namesSecret(name string) bool {
	name = strings.ToLower(name)
	for _, w := range secretWords {
		if strings.Contains(name, w) {
			return true
		}
	}
	return strings.HasSuffix(name, "key") || model.SecretKey(name)
}

// redactNginxArgs returns the arguments of a directive with likely secrets
// replaced. The directive name and, for header-like directives, the header
// name are kept.
func redactNginxArgs(name string, args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		// Also in the query of an address and in the words for a database: the facts of
		// a machine can be read on a page, and they can leave in a support bundle.
		out[i] = scrubPairs(redactURLPassword(a))
	}
	switch {
	case name == "if" && len(out) >= 3 && namesSecret(out[0]):
		// "if ($http_x_api_key != x)" compares with the secret itself.
		for i := 2; i < len(out); i++ {
			out[i] = Redacted
		}
	case name == "perl_set" && len(out) >= 2:
		for i := 1; i < len(out); i++ {
			out[i] = Redacted // a program, with whatever stands in it
		}
	case nginxSecretDirectives[name]:
		for i := range out {
			out[i] = Redacted
		}
	case name == "env" && len(out) >= 1:
		// "env NAME=value;" hands a variable to the worker processes.
		if variable, _, set := strings.Cut(out[0], "="); set && namesSecret(variable) {
			out[0] = variable + "=" + Redacted
			for i := 1; i < len(out); i++ {
				out[i] = Redacted
			}
		}
	case nginxHeaderDirectives[name] && len(out) >= 2 && namesSecret(out[0]):
		for i := 1; i < len(out); i++ {
			out[i] = Redacted
		}
	}
	return out
}
